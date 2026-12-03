using System.Text;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Aeg.Core.Install;

public enum MinisignStatus { Valid, BadSignature, WrongKey, Malformed }
public record MinisignResult(MinisignStatus Status, string? Version = null, string? FileName = null);

public static class MinisignVerifier
{
    // Clash Verge Rev src-tauri/tauri.conf.json, plugins.updater.pubkey.
    public const string OfficialPublicKey = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IEQyOEMyRjBCQkVGOUJEREYKUldUZnZmbStDeStNMHU5Mmo1N24xQXZwSVRYbXA2NUpzZE5oVzlqeS9Bc0t6RVV4MmtwVjBZaHgK";

    public static MinisignResult Verify(string file, string signatureFile, string publicKey = OfficialPublicKey)
    {
        try
        {
            var utf8 = new UTF8Encoding(false, true);
            var keyLines = utf8.GetString(Convert.FromBase64String(publicKey)).Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries);
            var lines = utf8.GetString(Convert.FromBase64String(File.ReadAllText(signatureFile))).Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries);
            if (keyLines.Length != 2 || lines.Length != 4 || !keyLines[0].StartsWith("untrusted comment:", StringComparison.Ordinal) || !lines[0].StartsWith("untrusted comment:", StringComparison.Ordinal) || !lines[2].StartsWith("trusted comment: ", StringComparison.Ordinal)) return new(MinisignStatus.Malformed);
            var key = Convert.FromBase64String(keyLines[1]); var sig = Convert.FromBase64String(lines[1]); var global = Convert.FromBase64String(lines[3]);
            if (key.Length != 42 || key[0] != 'E' || key[1] != 'd' || sig.Length != 74 || sig[0] != 'E' || (sig[1] != 'd' && sig[1] != 'D') || global.Length != 64) return new(MinisignStatus.Malformed);
            if (!key.AsSpan(2, 8).SequenceEqual(sig.AsSpan(2, 8))) return new(MinisignStatus.WrongKey);
            var trusted = lines[2]["trusted comment: ".Length..];
            var match = Regex.Match(trusted, @"(?:^|\s)file:(.+?)\s+version:(\S+)(?:\s|$)");
            if (!match.Success) return new(MinisignStatus.Malformed);
            var publicParameters = new Ed25519PublicKeyParameters(key, 10);
            var globalSigner = new Ed25519Signer(); globalSigner.Init(false, publicParameters);
            globalSigner.BlockUpdate(sig, 10, 64);
            var commentBytes = utf8.GetBytes(trusted); globalSigner.BlockUpdate(commentBytes, 0, commentBytes.Length);
            if (!globalSigner.VerifySignature(global)) return new(MinisignStatus.BadSignature);
            var verifier = new Ed25519Signer(); verifier.Init(false, publicParameters);
            using var stream = File.OpenRead(file); var buffer = new byte[65536]; int count;
            if (sig[1] == 'D')
            {
                var digest = new Blake2bDigest(512);
                while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) digest.BlockUpdate(buffer, 0, count);
                var hash = new byte[64]; digest.DoFinal(hash, 0); verifier.BlockUpdate(hash, 0, hash.Length);
            }
            else while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) verifier.BlockUpdate(buffer, 0, count);
            return verifier.VerifySignature(sig.AsSpan(10, 64).ToArray()) ? new(MinisignStatus.Valid, match.Groups[2].Value, match.Groups[1].Value) : new(MinisignStatus.BadSignature);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or FormatException or DecoderFallbackException) { return new(MinisignStatus.Malformed); }
    }
}
