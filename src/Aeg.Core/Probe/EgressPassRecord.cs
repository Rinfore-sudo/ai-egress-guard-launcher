using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Aeg.Core.Probe;

/// <summary>
/// Remembers the egress that last passed the network rule (ASN + country), so a lookup outage
/// (ipinfo down or rate-limited) does not have to be waved through (W43 D4):
///  - same IP as the last pass, under the same rule -> still allowed;
///  - different IP and no labels -> cannot confirm (launch blocked / monitor degraded).
/// Only a salted HMAC of rule + IP is stored, never the IP itself. The salt is kept with the
/// record, protected with DPAPI for the current user, so the file alone cannot be brute-forced
/// across the IPv4 space by someone who copies it off the machine.
/// </summary>
public sealed class EgressPassRecord
{
    public static string DefaultPath => Path.Combine(AuditLog.UserDataDir(), "egress-pass.json");

    private readonly string _path;
    private readonly Func<byte[], byte[]> _protect;
    private readonly Func<byte[], byte[]> _unprotect;
    private readonly object _gate = new();

    public EgressPassRecord(string? path = null, Func<byte[], byte[]>? protect = null, Func<byte[], byte[]>? unprotect = null)
    {
        _path = path ?? DefaultPath;
        _protect = protect ?? (bytes => ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser));
        _unprotect = unprotect ?? (bytes => ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser));
    }

    private sealed record Stored(int Version, string Salt, string Hash, DateTimeOffset At);

    /// <summary>Records <paramref name="ip"/> as the egress that just passed <paramref name="egress"/>'s rule.</summary>
    public void Remember(EgressSection egress, string ip)
    {
        if (!EgressPolicy.UsesNetworkRule(egress) || string.IsNullOrWhiteSpace(ip)) return;
        lock (_gate)
        {
            try
            {
                var salt = ReadSalt() ?? RandomNumberGenerator.GetBytes(32);
                var stored = new Stored(1, Convert.ToBase64String(_protect(salt)), Digest(salt, egress, ip), DateTimeOffset.UtcNow);
                Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
                var temp = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    File.WriteAllText(temp, JsonSerializer.Serialize(stored), new UTF8Encoding(false));
                    File.Move(temp, _path, overwrite: true);
                }
                finally { try { if (File.Exists(temp)) File.Delete(temp); } catch { } }
            }
            catch { /* Not fatal: the next lookup outage simply cannot fall back on it. */ }
        }
    }

    /// <summary>True only when <paramref name="ip"/> equals the last IP that passed this exact rule.</summary>
    public bool Matches(EgressSection egress, string ip)
    {
        if (!EgressPolicy.UsesNetworkRule(egress) || string.IsNullOrWhiteSpace(ip)) return false;
        lock (_gate)
        {
            try
            {
                var stored = Read();
                if (stored is null) return false;
                var salt = _unprotect(Convert.FromBase64String(stored.Salt));
                if (salt.Length != 32) return false;
                return CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(Digest(salt, egress, ip)), Encoding.ASCII.GetBytes(stored.Hash));
            }
            catch { return false; }
        }
    }

    private Stored? Read()
    {
        if (!File.Exists(_path)) return null;
        var stored = JsonSerializer.Deserialize<Stored>(File.ReadAllText(_path));
        return stored is { Version: 1 } && !string.IsNullOrEmpty(stored.Salt) && !string.IsNullOrEmpty(stored.Hash) ? stored : null;
    }

    private byte[]? ReadSalt()
    {
        try
        {
            var stored = Read();
            if (stored is null) return null;
            var salt = _unprotect(Convert.FromBase64String(stored.Salt));
            return salt.Length == 32 ? salt : null;
        }
        catch { return null; }
    }

    /// <summary>The rule is part of the digest: an IP that passed AS64500/US says nothing once the rule changed.</summary>
    internal static string Digest(byte[] salt, EgressSection egress, string ip)
    {
        var rule = string.Join(",", egress.AllowedAsns.Select(EgressPolicy.NormalizeAsn).Distinct(StringComparer.Ordinal).OrderBy(a => a, StringComparer.Ordinal))
                   + "|" + string.Join(",", egress.AllowedCountries.Select(c => c.Trim().ToUpperInvariant()).Distinct(StringComparer.Ordinal).OrderBy(c => c, StringComparer.Ordinal));
        var text = "aeg-egress-pass-v1|" + rule + "|" + NormalizeIp(ip);
        return Convert.ToHexString(HMACSHA256.HashData(salt, Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
    }

    internal static string NormalizeIp(string ip)
    {
        var text = ip.Trim();
        if (!IPAddress.TryParse(text, out var address)) return text.ToLowerInvariant();
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return address.ToString();
    }
}
