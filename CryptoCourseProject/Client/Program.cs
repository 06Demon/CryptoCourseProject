using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Coursework;
using Coursework.Client;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;


string address = args.Length == 1 ? args[0] : Protocol.DefaultAddress;
if (args.Length > 1 || !Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) ||
    (uri.Scheme != Uri.UriSchemeHttps && (uri.Scheme != Uri.UriSchemeHttp || !uri.IsLoopback)) ||
    uri.AbsolutePath != "/" || uri.Query.Length != 0 || uri.Fragment.Length != 0 || uri.UserInfo.Length != 0)
{
    Console.Error.WriteLine("Укажите адрес HTTPS или локальный адрес HTTP без пути. Пример: " + Protocol.DefaultAddress);
    return 1;
}

using var api = new StorageApi(uri);
using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    shutdown.Cancel();
};

Session? session = null;
string? login = null;
Console.WriteLine($"Файловое хранилище\nСервер {uri}");
while (!shutdown.IsCancellationRequested)
{
    try
    {
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token);
        operation.CancelAfter(TimeSpan.FromMinutes(10));
        CancellationToken token = operation.Token;
        Console.WriteLine();
        if (session is null)
        {
            Console.WriteLine("1. Регистрация\n2. Вход\n0. Выход");
            switch (Read("Команда: ").Trim())
            {
                case "1":
                    await api.RegisterAsync(ReadCredentials(), token);
                    Console.WriteLine("Учётная запись создана. Войдите в систему.");
                    break;
                case "2":
                    Credentials credentials = ReadCredentials();
                    session = await api.LoginAsync(credentials, token);
                    login = credentials.Login;
                    Console.WriteLine($"Вы вошли как {login}.");
                    break;
                case "0":
                    return 0;
                default:
                    Console.WriteLine("Выберите пункт меню.");
                    break;
            }
        }
        else
        {
            Console.WriteLine($"Пользователь {login}");
            Console.WriteLine("1. Список файлов\n2. Загрузить файл\n3. Скачать файл\n4. Удалить файл\n5. Выйти из учётной записи\n0. Выход");
            switch (Read("Команда: ").Trim())
            {
                case "1":
                    StoredFile[] files = await api.ListAsync(session, token);
                    if (files.Length == 0)
                        Console.WriteLine("Хранилище пусто.");
                    else
                    {
                        Console.WriteLine("Путь в хранилище | Размер, байт");
                        foreach (StoredFile file in files)
                            Console.WriteLine($"{file.Path} | {file.SizeBytes}");
                    }
                    break;
                case "2":
                    await UploadAsync(api, session, shutdown.Token);
                    break;
                case "3":
                    await DownloadAsync(api, session, shutdown.Token);
                    break;
                case "4":
                    string name = ReadRemoteName();
                    if (Read($"Вы действительно хотите удалить /{name}? [Y/N]: ").Trim().Equals("Y", StringComparison.OrdinalIgnoreCase))
                    {
                        await api.DeleteAsync(session, name, token);
                        Console.WriteLine("Файл удалён.");
                    }
                    break;
                case "5":
                    session = null;
                    login = null;
                    break;
                case "0":
                    return 0;
                default:
                    Console.WriteLine("Выберите пункт меню.");
                    break;
            }
        }
    }
    catch (EndOfStreamException) when (Console.IsInputRedirected)
    {
        break;
    }
    catch (ApiException exception)
    {
        if (exception.StatusCode == HttpStatusCode.Unauthorized)
        {
            session = null;
            login = null;
        }
        Console.WriteLine(exception.Message);
    }
    catch (OperationCanceledException)
    {
        if (!shutdown.IsCancellationRequested)
            Console.WriteLine("Истекло время ожидания операции.");
    }
    catch (Exception exception) when (exception is HttpRequestException or IOException or UnauthorizedAccessException
        or ArgumentException or NotSupportedException or InvalidDataException or CryptographicException or JsonException)
    {
        string message = exception switch
        {
            FileNotFoundException { FileName: { Length: > 0 } path } => $"Файл {path} не найден.",
            FileNotFoundException => "Файл не найден.",
            DirectoryNotFoundException => "Указанный каталог не найден.",
            _ => exception.Message
        };
        Console.WriteLine($"Ошибка: {message}");
    }
}
return 0;

static Credentials ReadCredentials()
{
    string login = Read($"Логин {Protocol.LoginFormatHint}: ").Trim();
    if (!Protocol.IsValidLogin(login))
        throw new ArgumentException("Недопустимый логин.");
    string password = ReadSecret("Пароль (8–128 символов): ", 128);
    if (!Protocol.IsValidPassword(password))
        throw new ArgumentException("Недопустимая длина пароля.");
    return new Credentials(login, password);
}

static async Task UploadAsync(StorageApi api, Session session, CancellationToken cancellationToken)
{
    string path = ReadPath("Путь к локальному файлу: ");
    string name = Path.GetFileName(path);
    if (!Protocol.IsValidFileName(name))
        throw new ArgumentException("Имя файла содержит недопустимые символы или слишком длинное.");

    await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
        64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
    if (input.Length > Protocol.MaxPlaintextBytes)
        throw new InvalidDataException(Protocol.PlaintextSizeLimitMessage);

    Console.WriteLine("1. LOKI97\n2. RC5-32/12/16");
    FileCipher algorithm = Read("Алгоритм: ").Trim() switch
    {
        "1" => FileCipher.Loki97,
        "2" => FileCipher.Rc5,
        _ => throw new ArgumentException("Выберите алгоритм 1 или 2.")
    };

    byte[] masterKey = ReadKey(algorithm, allowGeneration: true);
    try
    {
        Console.WriteLine("Шифрование и отправка файла…");
        StoredFile file = await api.UploadAsync(session, name, input, algorithm, masterKey, cancellationToken);
        Console.WriteLine($"Файл {file.Path} загружен ({file.SizeBytes} байт на сервере).");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(masterKey);
    }
}

static async Task DownloadAsync(StorageApi api, Session session, CancellationToken cancellationToken)
{
    string name = ReadRemoteName();
    string requestedPath = Read($"Путь сохранения (Enter - ./{name}): ");
    string path = requestedPath.Length == 0 ? Path.GetFullPath(name) : FullPath(requestedPath);
    if (File.Exists(path) || Directory.Exists(path))
        throw new IOException("Этот путь уже занят. Укажите другое имя файла.");

    await using FileStream encrypted = OpenTemporaryEncryptedFile();
    Console.WriteLine("Получение файла…");
    await api.DownloadAsync(session, name, encrypted, cancellationToken);
    encrypted.Position = 0;
    FileCipher algorithm = await EncryptedFileFormat.ReadAlgorithmAsync(encrypted, cancellationToken);
    Console.WriteLine($"Алгоритм файла {EncryptedFileFormat.DisplayName(algorithm)}.");
    byte[] masterKey = ReadKey(algorithm, allowGeneration: false);
    string temporary = Path.Combine(Path.GetDirectoryName(path)!, $".cp12-{Guid.NewGuid():N}.tmp");
    try
    {
        encrypted.Position = 0;
        await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write,
            FileShare.None, 64 * 1024, FileOptions.Asynchronous))
        {
            await EncryptedFileFormat.DecryptAsync(encrypted, output, masterKey, cancellationToken);
        }
        cancellationToken.ThrowIfCancellationRequested();
        File.Move(temporary, path);
        Console.WriteLine($"Расшифрованный файл сохранён в {path}");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(masterKey);
        File.Delete(temporary);
    }
}

static FileStream OpenTemporaryEncryptedFile() =>
    new(Path.Combine(Path.GetTempPath(), $"cp12-{Guid.NewGuid():N}.tmp"), FileMode.CreateNew,
        FileAccess.ReadWrite, FileShare.None, 64 * 1024, FileOptions.Asynchronous | FileOptions.DeleteOnClose);

static string ReadRemoteName()
{
    string name = Read("Имя файла или путь из списка: ").Trim();
    if (name.StartsWith('/'))
        name = name[1..];
    if (!Protocol.IsValidFileName(name))
        throw new ArgumentException("Укажите путь из списка или имя файла.");
    return name;
}

static byte[] ReadKey(FileCipher algorithm, bool allowGeneration)
{
    int size = EncryptedFileFormat.KeySize(algorithm);
    int digits = size * 2;
    string hint = allowGeneration ? ", Enter - создать случайный ключ" : "";
    string value = Read($"Ключ ({digits} шестнадцатеричных символов{hint}): ");
    if (allowGeneration && value.Length == 0)
    {
        byte[] generated = RandomNumberGenerator.GetBytes(size);
        Console.WriteLine($"Сохраните ключ для скачивания файла: {Convert.ToHexString(generated)}");
        return generated;
    }

    if (value.Length != digits || !value.All(char.IsAsciiHexDigit))
        throw new ArgumentException($"Ключ должен содержать ровно {digits} шестнадцатеричных символов.");
    return Convert.FromHexString(value);
}

static string ReadPath(string prompt) => FullPath(Read(prompt));

static string FullPath(string input) => Path.GetFullPath(input.Trim().Trim('"'));

static string Read(string prompt)
{
    Console.Write(prompt);
    return Console.ReadLine() ?? throw new EndOfStreamException();
}

static string ReadSecret(string prompt, int maxLength)
{
    if (Console.IsInputRedirected)
        return Read(prompt);

    Console.Write(prompt);
    var value = new StringBuilder();
    while (true)
    {
        ConsoleKeyInfo key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            Console.WriteLine();
            return value.ToString();
        }
        if (key.Key == ConsoleKey.Backspace && value.Length > 0)
            value.Length--;
        else if (!char.IsControl(key.KeyChar) && value.Length <= maxLength)
            value.Append(key.KeyChar);
    }
}
