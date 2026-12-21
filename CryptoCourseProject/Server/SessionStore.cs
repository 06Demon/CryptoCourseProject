using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using Coursework;

namespace Coursework.Server;

internal sealed class SessionStore
{
    private readonly ConcurrentDictionary<string, Entry> _sessions = new();

    public Session Create(Guid user)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var item in _sessions)
        {
            if (item.Value.ExpiresAt <= now)
                _sessions.TryRemove(item);
        }

        DateTimeOffset expiry = now.AddHours(1);
        byte[] token = RandomNumberGenerator.GetBytes(32);
        _sessions[Hash(token)] = new Entry(user, expiry);
        return new Session(Convert.ToHexString(token), expiry);
    }

    public Guid? Find(string authorization)
    {
        if (!AuthenticationHeaderValue.TryParse(authorization, out var header) ||
            !header.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ||
            header.Parameter is not { Length: 64 } parameter)
            return null;

        Span<byte> token = stackalloc byte[32];
        if (Convert.FromHexString(parameter, token, out _, out _) != System.Buffers.OperationStatus.Done)
            return null;

        string hash = Hash(token);
        if (!_sessions.TryGetValue(hash, out Entry? entry))
            return null;
        if (entry.ExpiresAt > DateTimeOffset.UtcNow)
            return entry.UserId;

        _sessions.TryRemove(hash, out _);
        return null;
    }

    private static string Hash(ReadOnlySpan<byte> token) => Convert.ToHexString(SHA256.HashData(token));

    private sealed record Entry(Guid UserId, DateTimeOffset ExpiresAt);
}
