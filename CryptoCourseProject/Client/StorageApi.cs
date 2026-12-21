using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Coursework;

namespace Coursework.Client;

internal sealed class StorageApi(Uri address) : IDisposable
{
    private readonly HttpClient _http = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        BaseAddress = address,
        Timeout = Timeout.InfiniteTimeSpan
    };

    public void Dispose() => _http.Dispose();

    public async Task RegisterAsync(Credentials credentials, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/auth/register")
        {
            Content = JsonContent.Create(credentials)
        };
        using HttpResponseMessage response = await SendAsync(request, cancellationToken);
    }

    public async Task<Session> LoginAsync(Credentials credentials, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/auth/login")
        {
            Content = JsonContent.Create(credentials)
        };
        using HttpResponseMessage response = await SendAsync(request, cancellationToken);
        return await ReadAsync<Session>(response, cancellationToken);
    }

    public async Task<StoredFile[]> ListAsync(Session session, CancellationToken cancellationToken)
    {
        using var request = Authorized(HttpMethod.Get, "api/files", session);
        using HttpResponseMessage response = await SendAsync(request, cancellationToken);
        return await ReadAsync<StoredFile[]>(response, cancellationToken);
    }

    public async Task<StoredFile> UploadAsync(Session session, string name, FileStream input,
        FileCipher algorithm, byte[] key, CancellationToken cancellationToken)
    {
        using var request = Authorized(HttpMethod.Post, FileRoute(name), session);
        request.Headers.ExpectContinue = true;
        request.Content = new EncryptedFileContent(input, algorithm, key);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(Protocol.BinaryContentType);
        using HttpResponseMessage response = await SendAsync(request, cancellationToken);
        return await ReadAsync<StoredFile>(response, cancellationToken);
    }

    public async Task DownloadAsync(Session session, string name, Stream encryptedFile, CancellationToken cancellationToken)
    {
        using var request = Authorized(HttpMethod.Get, FileRoute(name), session);
        using HttpResponseMessage response = await SendAsync(request, cancellationToken);
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, Protocol.BinaryContentType,
                StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Сервер вернул ответ неожиданного формата.");
        if (response.Content.Headers.ContentLength > Protocol.MaxUploadBytes)
            throw new InvalidDataException("Сервер вернул файл больше допустимого размера.");

        await using Stream input = await response.Content.ReadAsStreamAsync(cancellationToken);
        var buffer = new byte[64 * 1024];
        long total = 0;
        int count;
        while ((count = await input.ReadAsync(buffer, cancellationToken)) != 0)
        {
            total += count;
            if (total > Protocol.MaxUploadBytes)
                throw new InvalidDataException("Сервер вернул файл больше допустимого размера.");
            await encryptedFile.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
        }
    }

    public async Task DeleteAsync(Session session, string name, CancellationToken cancellationToken)
    {
        using var request = Authorized(HttpMethod.Delete, FileRoute(name), session);
        using HttpResponseMessage response = await SendAsync(request, cancellationToken);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
            cancellationToken);
        if (response.IsSuccessStatusCode)
            return response;

        using (response)
        {
            string message = $"Сервер вернул HTTP {(int)response.StatusCode}.";
            string? mediaType = response.Content.Headers.ContentType?.MediaType;
            if (mediaType is "application/problem+json" or "application/json")
            {
                try
                {
                    var problem = await response.Content.ReadFromJsonAsync<ApiProblem>(cancellationToken);
                    message = problem?.Detail ?? message;
                }
                catch (JsonException)
                {
                    
                }
            }
            throw new ApiException(response.StatusCode, message);
        }
    }

    private static async Task<T> ReadAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken) =>
        await response.Content.ReadFromJsonAsync<T>(cancellationToken)
        ?? throw new InvalidDataException("Сервер вернул пустой ответ.");

    private static HttpRequestMessage Authorized(HttpMethod method, string path, Session session)
    {
        var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session.Token);
        return request;
    }

    private static string FileRoute(string name) => "api/files/content?name=" + Uri.EscapeDataString(name);

    private sealed record ApiProblem(string? Detail);
}

internal sealed class ApiException(HttpStatusCode statusCode, string message) : Exception(message)
{
    public HttpStatusCode StatusCode { get; } = statusCode;
}
