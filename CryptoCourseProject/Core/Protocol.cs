using System.Text;

namespace Coursework;

public sealed record Credentials(string Login, string Password);
public sealed record Session(string Token, DateTimeOffset ExpiresAt);
public sealed record StoredFile(string Path, long SizeBytes);

public static class Protocol
{
    public const string DefaultAddress = "http://127.0.0.1:5080";
    public const string BinaryContentType = "application/octet-stream";
    public const string LoginFormatHint = "(Длина - 3-48, A-z, 0-9, _, -)";
    public const long MaxPlaintextBytes = 5120L * 1024 * 1024;
    public const long MaxUploadBytes = MaxPlaintextBytes + EncryptedFileFormat.MaxOverhead;

    public static string PlaintextSizeLimitMessage =>
        $"Файл превышает ограничение в {MaxPlaintextBytes / (1024m * 1024):0.##} МБ.";

    public static bool IsValidLogin(string? login) =>
        login is { Length: >= 3 and <= 48 } &&
        login.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    public static bool IsValidPassword(string? password) => password is { Length: >= 8 and <= 128 };

    public static bool IsValidFileName(string? name) =>
        !string.IsNullOrWhiteSpace(name) &&
        !name.EndsWith('.') &&
        name == name.Trim() &&
        Encoding.UTF8.GetByteCount(name) <= 180 &&
        !name.Any(c => char.IsControl(c) || "<>:\"/\\|?*".Contains(c));
}
