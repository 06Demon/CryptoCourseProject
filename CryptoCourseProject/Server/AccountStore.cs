using System.Security.Cryptography;
using System.Text.Json;
using Coursework;

namespace Coursework.Server;

internal sealed class AccountStore(string directory)
{
    private const int Iterations = 600_000;
    private const int HashSize = 32;
    private static readonly byte[] DummySalt = RandomNumberGenerator.GetBytes(16);
    private static readonly byte[] DummyHash = new byte[HashSize];

    public async Task<bool> RegisterAsync(Credentials credentials, CancellationToken cancellationToken)
    {
        string path = AccountPath(credentials.Login);
        if (File.Exists(path))
            return false;

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        var account = new Account(Guid.NewGuid(), salt, HashPassword(credentials.Password, salt, Iterations), Iterations);
        string temporary = Path.Combine(directory, $".{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 4096, FileOptions.Asynchronous))
            {
                await JsonSerializer.SerializeAsync(output, account, cancellationToken: cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, path);
            return true;
        }
        catch (IOException) when (File.Exists(path))
        {
            return false;
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    public async Task<Guid?> AuthenticateAsync(Credentials credentials, CancellationToken cancellationToken)
    {
        Account? account = null;
        try
        {
            await using var input = new FileStream(AccountPath(credentials.Login), FileMode.Open, FileAccess.Read,
                FileShare.Read, 4096, FileOptions.Asynchronous);
            account = await JsonSerializer.DeserializeAsync<Account>(input, cancellationToken: cancellationToken);
        }
        catch (FileNotFoundException)
        {
            
        }

        byte[] actual = HashPassword(credentials.Password, account?.Salt ?? DummySalt, account?.Iterations ?? Iterations);
        try
        {
            return CryptographicOperations.FixedTimeEquals(actual, account?.Hash ?? DummyHash) ? account?.Id : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
        }
    }

    private static byte[] HashPassword(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, HashSize);

    private string AccountPath(string login) => Path.Combine(directory, $"user-{login.ToLowerInvariant()}.json");

    private sealed record Account(Guid Id, byte[] Salt, byte[] Hash, int Iterations);
}
