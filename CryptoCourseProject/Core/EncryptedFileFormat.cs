using System.Security.Cryptography;
using CryptoLab;

namespace Coursework;

public enum FileCipher : byte
{
    Loki97 = 1,
    Rc5 = 2
}

internal interface IBlockCipher : ISymmetricCipher
{
    void EncryptBlock(Span<byte> block);
}

public static class EncryptedFileFormat
{
    private const byte Version = 1;
    private const int SaltSize = 16;
    private const int PrefixSize = 6 + SaltSize;
    private const int TagSize = 32;
    private const int BufferSize = 64 * 1024;
    internal const int MaxOverhead = PrefixSize + 2 * 16 + TagSize;
    private static ReadOnlySpan<byte> Magic => "CP12"u8;

    public static int KeySize(FileCipher algorithm) => algorithm switch
    {
        FileCipher.Loki97 => 32,
        FileCipher.Rc5 => 16,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };

    public static string DisplayName(FileCipher algorithm) => algorithm switch
    {
        FileCipher.Loki97 => "LOKI97",
        FileCipher.Rc5 => "RC5-32/12/16",
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };

    public static async Task<FileCipher> ReadAlgorithmAsync(Stream encryptedFile, CancellationToken cancellationToken)
    {
        try
        {
            var prefix = new byte[6];
            await encryptedFile.ReadExactlyAsync(prefix, cancellationToken);
            if (!prefix.AsSpan(0, 4).SequenceEqual(Magic) || prefix[4] != Version)
                throw new InvalidDataException("Неизвестный формат зашифрованного файла.");

            var algorithm = (FileCipher)prefix[5];
            if (algorithm is not (FileCipher.Loki97 or FileCipher.Rc5))
                throw new InvalidDataException("Неизвестный алгоритм в заголовке файла.");

            return algorithm;
        }
        catch (EndOfStreamException exception)
        {
            throw new InvalidDataException("Заголовок зашифрованного файла обрезан.", exception);
        }
    }

    public static long GetEncryptedSize(long plaintextSize, FileCipher algorithm)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextSize);
        if (plaintextSize > Protocol.MaxPlaintextBytes)
            throw new InvalidDataException(Protocol.PlaintextSizeLimitMessage);

        int blockSize = CreateCipher(algorithm).BlockSize;
        return PrefixSize + blockSize + plaintextSize + PaddingSize(plaintextSize, blockSize) + TagSize;
    }

    public static Task EncryptAsync(
        Stream plaintext, Stream encryptedFile, FileCipher algorithm, byte[] masterKey, CancellationToken cancellationToken)
        => EncryptAsync(plaintext, encryptedFile, algorithm, masterKey, null, cancellationToken);

    public static async Task EncryptAsync(
        Stream plaintext, Stream encryptedFile, FileCipher algorithm, byte[] masterKey,
        long? expectedSize, CancellationToken cancellationToken)
    {
        IBlockCipher cipher = CreateCipher(algorithm);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        using IncrementalHash mac = SetKeys(cipher, algorithm, masterKey, salt);
        var header = new byte[PrefixSize + cipher.BlockSize];
        Magic.CopyTo(header);
        header[4] = Version;
        header[5] = (byte)algorithm;
        salt.CopyTo(header, 6);
        byte[] previous = RandomNumberGenerator.GetBytes(cipher.BlockSize);
        previous.CopyTo(header, PrefixSize);
        mac.AppendData(header);
        await encryptedFile.WriteAsync(header, cancellationToken);

        var buffer = new byte[BufferSize];
        long totalBytes = 0;
        while (true)
        {
            int count = await plaintext.ReadAtLeastAsync(buffer, buffer.Length, false, cancellationToken);
            totalBytes += count;
            if (totalBytes > Protocol.MaxPlaintextBytes)
                throw new InvalidDataException(Protocol.PlaintextSizeLimitMessage);

            bool last = count < buffer.Length;
            if (expectedSize is long size && (totalBytes > size || (last && totalBytes != size)))
                throw new IOException("Размер исходного файла изменился во время загрузки.");

            if (last)
            {
                int padding = PaddingSize(count, cipher.BlockSize);
                buffer.AsSpan(count, padding).Fill((byte)padding);
                count += padding;
            }

            EncryptChunk(buffer.AsSpan(0, count), previous, cipher);
            mac.AppendData(buffer, 0, count);
            await encryptedFile.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
            if (last)
                break;
        }

        await encryptedFile.WriteAsync(mac.GetHashAndReset(), cancellationToken);
    }

    public static async Task DecryptAsync(
        Stream encryptedFile, Stream plaintext, byte[] masterKey, CancellationToken cancellationToken)
    {
        long start = encryptedFile.Position;
        FileCipher algorithm = await ReadAlgorithmAsync(encryptedFile, cancellationToken);
        ISymmetricCipher cipher = CreateCipher(algorithm);
        var header = new byte[PrefixSize + cipher.BlockSize];
        long ciphertextBytes = encryptedFile.Length - start - header.Length - TagSize;
        if (ciphertextBytes < cipher.BlockSize || ciphertextBytes % cipher.BlockSize != 0 ||
            ciphertextBytes > Protocol.MaxPlaintextBytes + cipher.BlockSize)
            throw new InvalidDataException("Недопустимая длина зашифрованного файла.");

        encryptedFile.Position = start;
        await encryptedFile.ReadExactlyAsync(header, cancellationToken);
        using IncrementalHash mac = SetKeys(cipher, algorithm, masterKey, header.AsSpan(6, SaltSize));
        mac.AppendData(header);

        var buffer = new byte[BufferSize];
        for (long remaining = ciphertextBytes; remaining > 0;)
        {
            int count = (int)Math.Min(remaining, buffer.Length);
            await encryptedFile.ReadExactlyAsync(buffer.AsMemory(0, count), cancellationToken);
            mac.AppendData(buffer, 0, count);
            remaining -= count;
        }

        var tag = new byte[TagSize];
        await encryptedFile.ReadExactlyAsync(tag, cancellationToken);
        if (!CryptographicOperations.FixedTimeEquals(mac.GetHashAndReset(), tag))
            throw new CryptographicException("Неверный ключ или файл был изменён.");

        encryptedFile.Position = start + header.Length;
        byte[] previous = header.AsSpan(PrefixSize).ToArray();
        var block = new byte[cipher.BlockSize];
        for (long remaining = ciphertextBytes; remaining > 0;)
        {
            int count = (int)Math.Min(remaining, buffer.Length);
            await encryptedFile.ReadExactlyAsync(buffer.AsMemory(0, count), cancellationToken);
            remaining -= count;

            for (int offset = 0; offset < count; offset += block.Length)
            {
                buffer.AsSpan(offset, block.Length).CopyTo(block);
                byte[] clear = cipher.DecryptBlock(block);
                Xor(clear, previous);
                clear.CopyTo(buffer, offset);
                (block, previous) = (previous, block);
            }

            if (remaining == 0)
            {
                int padding = buffer[count - 1];
                if (padding < 1 || padding > block.Length ||
                    buffer.AsSpan(count - padding, padding).ContainsAnyExcept((byte)padding) ||
                    ciphertextBytes - padding > Protocol.MaxPlaintextBytes)
                    throw new InvalidDataException("Недопустимое дополнение последнего блока.");
                count -= padding;
            }

            await plaintext.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
        }
    }

    private static void EncryptChunk(Span<byte> chunk, Span<byte> previous, IBlockCipher cipher)
    {
        int blockSize = cipher.BlockSize;
        Span<byte> chain = previous;
        for (int offset = 0; offset < chunk.Length; offset += blockSize)
        {
            Span<byte> block = chunk.Slice(offset, blockSize);
            Xor(block, chain);
            cipher.EncryptBlock(block);
            chain = block;
        }

        chain.CopyTo(previous);
    }

    private static int PaddingSize(long length, int blockSize) => blockSize - (int)(length % blockSize);

    private static IBlockCipher CreateCipher(FileCipher algorithm) => algorithm switch
    {
        FileCipher.Loki97 => new Loki97Cipher(),
        FileCipher.Rc5 => new Rc5Cipher(),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };

    private static IncrementalHash SetKeys(
        ISymmetricCipher cipher, FileCipher algorithm, byte[] masterKey, ReadOnlySpan<byte> salt)
    {
        int keySize = KeySize(algorithm);
        if (masterKey.Length != keySize)
            throw new ArgumentException($"Мастер-ключ должен содержать {keySize} байт.", nameof(masterKey));

        ReadOnlySpan<byte> info = algorithm == FileCipher.Loki97 ? "CP12/v1/LOKI97"u8 : "CP12/v1/RC5"u8;
        Span<byte> derived = stackalloc byte[keySize + TagSize];
        byte[] cipherKey = new byte[keySize];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, derived, salt, info);
            derived[..keySize].CopyTo(cipherKey);
            cipher.SetKey(cipherKey);
            return IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, derived[keySize..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
            CryptographicOperations.ZeroMemory(cipherKey);
        }
    }

    private static void Xor(Span<byte> block, ReadOnlySpan<byte> previous)
    {
        for (int i = 0; i < block.Length; i++)
            block[i] ^= previous[i];
    }
}
