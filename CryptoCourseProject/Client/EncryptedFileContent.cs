using System.Net;
using Coursework;

namespace Coursework.Client;

internal sealed class EncryptedFileContent(FileStream input, FileCipher algorithm, byte[] key) : HttpContent
{
    private readonly long _start = input.Position;
    private readonly long _plaintextSize = input.Length - input.Position;

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
        SerializeToStreamAsync(stream, context, CancellationToken.None);

    protected override Task SerializeToStreamAsync(
        Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        input.Position = _start;
        return EncryptedFileFormat.EncryptAsync(input, stream, algorithm, key, _plaintextSize, cancellationToken);
    }

    protected override bool TryComputeLength(out long length)
    {
        length = EncryptedFileFormat.GetEncryptedSize(_plaintextSize, algorithm);
        return true;
    }
}
