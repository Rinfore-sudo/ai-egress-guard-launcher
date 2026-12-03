using System.Text;

namespace Aeg.Core.Accounts;

public static class AccountLogin
{
    public static bool? Detect(string profileDir, bool privateMode)
    {
        if (privateMode) return false;
        var unreadable = false;
        foreach (var name in new[] { "cookies.sqlite", "cookies.sqlite-wal" })
        {
            try
            {
                using var file = new FileStream(Path.Combine(profileDir, name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                bool session = false, domain = false;
                const int limit = 32 * 1024 * 1024;
                var length = file.Length;
                Scan(file, Math.Min(length, length > 2L * limit ? limit : 2L * limit), ref session, ref domain);
                if (length > 2L * limit) { file.Position = length - limit; Scan(file, limit, ref session, ref domain); }
                if (session && domain) return true;
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
            catch (IOException) { unreadable = true; }
            catch (UnauthorizedAccessException) { unreadable = true; }
        }
        return unreadable ? null : false;
    }

    private static void Scan(Stream file, long count, ref bool session, ref bool domain)
    {
        var buffer = new byte[64 * 1024 + 9];
        var carry = 0;
        while (count > 0)
        {
            var read = file.Read(buffer, carry, (int)Math.Min(64 * 1024, count));
            if (read == 0) break;
            var data = buffer.AsSpan(0, carry + read);
            session |= data.IndexOf("sessionKey"u8) >= 0;
            domain |= data.IndexOf("claude.ai"u8) >= 0;
            carry = Math.Min(9, data.Length);
            data[^carry..].CopyTo(buffer);
            count -= read;
        }
    }
}
