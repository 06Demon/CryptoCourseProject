using Coursework;

namespace Coursework.Server;

internal sealed class FileStore(string directory)
{
    private const string FilePrefix = "f-";
    private const int BufferSize = 64 * 1024;
    private readonly Lock _fileIndex = new();

    public IReadOnlyList<StoredFile> List(Guid user)
    {
        string userDirectory = UserDirectory(user);
        lock (_fileIndex)
        {
            if (!Directory.Exists(userDirectory))
                return [];

            return new DirectoryInfo(userDirectory).EnumerateFiles(FilePrefix + "*")
                .Select(file => new StoredFile("/" + file.Name[FilePrefix.Length..], file.Length))
                .OrderBy(file => file.Path, StringComparer.Ordinal)
                .ToArray();
        }
    }

    public async Task<StoredFile?> UploadAsync(Guid user, string name, Stream input, CancellationToken cancellationToken)
    {
        string userDirectory = UserDirectory(user);
        Directory.CreateDirectory(userDirectory);
        string path = StoredPath(user, name);
        if (File.Exists(path))
            return null;

        string temporary = Path.Combine(userDirectory, $".{Guid.NewGuid():N}.upload");
        try
        {
            long size;
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                await input.CopyToAsync(output, BufferSize, cancellationToken);
                size = output.Length;
            }

            if (size == 0)
                throw new InvalidDataException("Получено пустое тело запроса.");

            cancellationToken.ThrowIfCancellationRequested();
            lock (_fileIndex)
            {
                if (File.Exists(path))
                    return null;
                File.Move(temporary, path);
            }

            return new StoredFile("/" + name, size);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    public FileStream? Open(Guid user, string name)
    {
        try
        {
            return new FileStream(StoredPath(user, name), FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete, BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
        }
        catch (IOException exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    public bool Delete(Guid user, string name)
    {
        string path = StoredPath(user, name);
        lock (_fileIndex)
        {
            if (!File.Exists(path))
                return false;

            File.Delete(path);
            return true;
        }
    }

    private string UserDirectory(Guid user) => Path.Combine(directory, user.ToString("N"));
    private string StoredPath(Guid user, string name) => Path.Combine(UserDirectory(user), FilePrefix + name);
}
