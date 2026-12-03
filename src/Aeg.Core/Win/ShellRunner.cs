using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Aeg.Core.Win;

public sealed record ShellResult(int ExitCode, string StdOut, string StdErr)
{
    public bool Ok => ExitCode == 0;
}

public static class ShellRunner
{
    /// <summary>
    /// Windows PowerShell by full path. A bare "powershell.exe" is resolved through the current
    /// directory and PATH, both of which another program of the same user can influence; the
    /// elevated aeg runs its scripts through here too.
    /// </summary>
    public static string PowerShellExe => Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

    /// <summary>
    /// Runs a PowerShell script from a temp file. Script text is a fixed template; anything
    /// machine-specific is passed through a JSON file (see <see cref="LockedTempFile"/>) or an
    /// environment variable to avoid quoting and injection problems.
    /// The script file is held open without write / delete sharing from before PowerShell starts
    /// until it exits, so nothing can swap its content in between (W43 A2).
    /// </summary>
    public static ShellResult RunPowerShell(string script, string? argsJsonPath = null, int timeoutMs = 60000,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        using var file = LockedTempFile.CreateText("aeg-", ".ps1", script, new UTF8Encoding(true));
        var psi = new ProcessStartInfo
        {
            FileName = PowerShellExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-File");
        psi.ArgumentList.Add(file.Path);
        if (argsJsonPath is not null)
        {
            psi.ArgumentList.Add("-SpecPath");
            psi.ArgumentList.Add(argsJsonPath);
        }
        if (environment is not null)
            foreach (var (key, value) in environment) psi.Environment[key] = value;

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("failed to start powershell");
        var stdout = proc.StandardOutput.ReadToEndAsync();
        var stderr = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(timeoutMs))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return new ShellResult(-1, stdout.Result, "timeout");
        }
        return new ShellResult(proc.ExitCode, stdout.Result, stderr.Result);
    }

    public static JsonDocument RunPowerShellJson(string script, string? argsJsonPath = null, int timeoutMs = 60000)
    {
        var result = RunPowerShell(script, argsJsonPath, timeoutMs);
        var text = result.StdOut.Trim();
        if (text.Length == 0)
            throw new InvalidOperationException($"powershell returned nothing (exit {result.ExitCode}): {Trim(result.StdErr)}");
        try
        {
            return JsonDocument.Parse(text);
        }
        catch (JsonException)
        {
            throw new InvalidOperationException($"powershell output was not JSON: {Trim(text)}\nstderr: {Trim(result.StdErr)}");
        }
    }

    private static string Trim(string s) => s.Length > 500 ? s[..500] + "…" : s;
}

/// <summary>
/// A temp file whose content cannot be changed behind our back (W43 A2). It is written, then
/// reopened read-only with <see cref="FileShare.Read"/> (nobody else may write, rename or delete
/// it), compared byte for byte with what was written, and that handle is kept until Dispose.
/// <see cref="Path"/> is the path the handle really points at, with links resolved, so a junction
/// somewhere above cannot be re-aimed between our check and the reader opening the file.
/// Readers must open it for reading only (PowerShell -File and Get-Content do).
/// </summary>
public sealed class LockedTempFile : IDisposable
{
    private FileStream? _handle;

    private LockedTempFile(string path, FileStream handle) { Path = path; _handle = handle; }

    public string Path { get; }

    public static LockedTempFile CreateText(string prefix, string extension, string text, Encoding? encoding = null, string? directory = null)
    {
        encoding ??= new UTF8Encoding(false);
        return Create(prefix, extension, encoding.GetPreamble().Concat(encoding.GetBytes(text)).ToArray(), directory);
    }

    public static LockedTempFile CreateJson(string prefix, object value, JsonSerializerOptions? options = null, string? directory = null)
        => CreateText(prefix, ".json", JsonSerializer.Serialize(value, options), null, directory);

    public static LockedTempFile Create(string prefix, string extension, byte[] content, string? directory = null)
    {
        var path = System.IO.Path.Combine(directory ?? System.IO.Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N") + extension);
        // CreateNew: never write through something already planted under this name.
        using (var write = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            write.Write(content, 0, content.Length);
            write.Flush(true);
        }
        FileStream? handle = null;
        try
        {
            handle = OpenLocked(path);
            if (handle.Length != content.Length) throw new IOException("临时文件在写入后被改动");
            var actual = new byte[content.Length];
            handle.ReadExactly(actual);
            if (!actual.AsSpan().SequenceEqual(content)) throw new IOException("临时文件在写入后被改动");
            var final = ReparseGuard.FinalPath(handle.SafeFileHandle) ?? throw new IOException("无法确认临时文件的真实位置");
            return new LockedTempFile(final, handle);
        }
        catch
        {
            handle?.Dispose();
            try { File.Delete(path); } catch { }
            throw;
        }
    }

    // A scanner may hold the new file for a moment; anything still holding write or delete
    // access after the retries makes this fail, which is the point.
    private static FileStream OpenLocked(string path)
    {
        for (var attempt = 0; ; attempt++)
        {
            try { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read); }
            catch (IOException) when (attempt < 4 && File.Exists(path)) { Thread.Sleep(40); }
        }
    }

    public void Dispose()
    {
        var handle = Interlocked.Exchange(ref _handle, null);
        if (handle is null) return;
        handle.Dispose();
        try { File.Delete(Path); } catch { }
    }
}

/// <summary>
/// Reparse point (junction / symbolic link) checks for file operations the elevated aeg performs
/// inside folders an ordinary program of the same user can write to (W43 A6).
/// </summary>
public static class ReparseGuard
{
    /// <summary>
    /// The first existing component that is a reparse point, walking from <paramref name="path"/>
    /// upwards; null when there is none. The walk stops below the user's profile folder: that
    /// folder and everything above it cannot be replaced without administrator rights, and a
    /// profile that an administrator moved to another disk with a link must keep working. A path
    /// outside the profile is checked all the way to the drive root.
    /// </summary>
    public static string? FirstLink(string path, string? trustedRoot = null)
    {
        var stop = trustedRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        stop = stop.Length == 0 ? "" : Path.TrimEndingDirectorySeparator(Path.GetFullPath(stop));
        for (var current = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            if (stop.Length > 0 && current.Equals(stop, StringComparison.OrdinalIgnoreCase)) break;
            if (IsLink(current)) return current;
        }
        return null;
    }

    /// <summary>True for a reparse point, and for anything whose attributes cannot be read (treated as unsafe).</summary>
    public static bool IsLink(string path)
    {
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        catch { return true; }
    }

    /// <summary>Throws when <paramref name="path"/> or a folder above it is a link.</summary>
    public static void Demand(string path, string? trustedRoot = null)
    {
        if (FirstLink(path, trustedRoot) is { } link)
            throw new IOException("路径里有链接（重解析点），已拒绝操作：" + Path.GetFileName(link));
    }

    /// <summary>
    /// Writes <paramref name="content"/> as a brand-new file at <paramref name="path"/>, never through
    /// whatever was there: an existing entry (a file, a hard link or a symbolic link) is deleted first,
    /// which removes the name and not a link's target, and the file is then created with
    /// <see cref="FileMode.CreateNew"/>, so anything planted in between makes this fail. Throws
    /// <see cref="IOException"/> when the folder or one above it is a link.
    /// </summary>
    public static void WriteNewFile(string path, byte[] content, string? trustedRoot = null)
    {
        var full = Path.GetFullPath(path);
        Demand(Path.GetDirectoryName(full)!, trustedRoot);
        if (File.Exists(full) || IsLink(full)) File.Delete(full);
        using var stream = new FileStream(full, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        stream.Write(content, 0, content.Length);
        stream.Flush(true);
    }

    /// <summary>
    /// Deletes a tree without ever going through a link: a link found inside is removed as a link
    /// (its target is left alone). Returns false when the folder itself, or one above it, is a link.
    /// </summary>
    public static bool DeleteTree(string directory, string? trustedRoot = null)
    {
        if (!Directory.Exists(directory)) return true;
        if (FirstLink(directory, trustedRoot) is not null) return false;
        DeleteChildren(directory);
        Directory.Delete(directory, false);
        return true;
    }

    private static void DeleteChildren(string directory)
    {
        foreach (var entry in Directory.GetFileSystemEntries(directory))
        {
            var attributes = File.GetAttributes(entry);
            var isDirectory = (attributes & FileAttributes.Directory) != 0;
            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                // Non-recursive delete removes the link itself.
                if (isDirectory) Directory.Delete(entry, false); else File.Delete(entry);
                continue;
            }
            if (isDirectory) { DeleteChildren(entry); Directory.Delete(entry, false); continue; }
            if ((attributes & FileAttributes.ReadOnly) != 0) File.SetAttributes(entry, attributes & ~FileAttributes.ReadOnly);
            File.Delete(entry);
        }
    }

    /// <summary>The path an open handle really refers to, links resolved; null when Windows cannot tell.</summary>
    public static string? FinalPath(SafeFileHandle handle)
    {
        var buffer = new char[1024];
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
            if (length == 0) return null;
            if (length >= buffer.Length) { buffer = new char[length + 1]; continue; }
            var path = new string(buffer, 0, (int)length);
            if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + path[8..];
            return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
        }
        return null;
    }

    /// <summary>
    /// Where <paramref name="path"/> really is after following every link; null when it cannot be
    /// opened. Asks for no data access, so it works on files that may only be executed.
    /// </summary>
    public static string? ResolveFinalPath(string path)
    {
        try
        {
            // 0 = no data access; share everything; OPEN_EXISTING; BACKUP_SEMANTICS so folders open too.
            using var handle = CreateFileW(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
            return handle.IsInvalid ? null : FinalPath(handle);
        }
        catch { return null; }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, [Out] char[] path, uint length, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
}

/// <summary>
/// Output channel for an elevated aeg (W43 A1). The launcher starts aeg.exe directly with "runas"
/// and appends <c>--elevated-log &lt;id&gt;</c>; aeg writes everything it would print into
/// <c>%LOCALAPPDATA%\AiEgressGuard\elev\&lt;id&gt;.log</c>, which the launcher reads and deletes.
/// There is no script on disk for another program to rewrite while the UAC prompt is showing, and
/// the elevated side is only told an id, never a path.
/// </summary>
public static class ElevatedLog
{
    public const string Option = "--elevated-log";

    public static string DirectoryPath(string? dataDir = null) => Path.Combine(dataDir ?? AuditLog.UserDataDir(), "elev");
    public static string NewId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
    public static bool IsValidId(string? id) => id is { Length: 32 } && id.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));
    public static string PathFor(string id, string? dataDir = null)
        => IsValidId(id) ? Path.Combine(DirectoryPath(dataDir), id + ".log") : throw new ArgumentException("invalid elevated log id");

    // ---- launcher side ----------------------------------------------------------------------

    public static string AppendTo(string arguments, string id) => arguments.TrimEnd() + " " + Option + " " + id;

    /// <summary>What the elevated aeg printed; empty when it wrote nothing or the file is not there.</summary>
    public static string Read(string id, string? dataDir = null)
    {
        try { var path = PathFor(id, dataDir); return File.Exists(path) ? File.ReadAllText(path) : ""; }
        catch { return ""; }
    }

    public static void Delete(string id, string? dataDir = null)
    {
        try { File.Delete(PathFor(id, dataDir)); } catch { }
    }

    /// <summary>Removes logs left behind by a launcher that was closed while aeg was still running.</summary>
    public static void PurgeStale(TimeSpan olderThan, string? dataDir = null)
    {
        try
        {
            var dir = DirectoryPath(dataDir);
            if (!Directory.Exists(dir)) return;
            foreach (var file in Directory.EnumerateFiles(dir, "*.log"))
                try
                {
                    if (IsValidId(Path.GetFileNameWithoutExtension(file)) && DateTime.UtcNow - File.GetLastWriteTimeUtc(file) > olderThan)
                        File.Delete(file);
                }
                catch { }
        }
        catch { }
    }

    // ---- aeg side ---------------------------------------------------------------------------

    /// <summary>
    /// Takes the option and its value out of the arguments. <paramref name="id"/> is null when the
    /// option is absent and "" when it has no value.
    /// </summary>
    public static string[] Strip(string[] args, out string? id)
    {
        id = null;
        var index = Array.IndexOf(args, Option);
        if (index < 0) return args;
        id = index + 1 < args.Length ? args[index + 1] : "";
        return args.Where((_, i) => i != index && i != index + 1).ToArray();
    }

    /// <summary>
    /// Sends Console.Out and Console.Error to the log until disposed. When the log cannot be
    /// created safely (the folder or one above it is a link, or a file with that name is already
    /// there) nothing is written anywhere in the user's folders and <see cref="Capture.Active"/>
    /// is false; the command itself still runs and its exit code still reports the result.
    /// </summary>
    public static Capture Begin(string id, string? dataDir = null)
    {
        if (!IsValidId(id)) throw new ArgumentException("invalid elevated log id");
        try
        {
            var dir = DirectoryPath(dataDir);
            // Before creating (never create through a link) and again after (the folder itself).
            if (ReparseGuard.FirstLink(dir) is not null) return new Capture(null, "link");
            Directory.CreateDirectory(dir);
            if (ReparseGuard.FirstLink(dir) is not null) return new Capture(null, "link");
            var stream = new FileStream(PathFor(id, dataDir), FileMode.CreateNew, FileAccess.Write, FileShare.Read);
            return new Capture(new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true }, null);
        }
        catch (Exception ex) { return new Capture(null, ex.GetType().Name); }
    }

    public sealed class Capture : IDisposable
    {
        private readonly TextWriter? _writer;
        private readonly TextWriter _out = Console.Out;
        private readonly TextWriter _error = Console.Error;
        private bool _disposed;

        internal Capture(StreamWriter? writer, string? refusal)
        {
            Refusal = refusal;
            if (writer is null) return;
            // One lock for both streams: they share the file.
            _writer = TextWriter.Synchronized(writer);
            Console.SetOut(_writer);
            Console.SetError(_writer);
        }

        public bool Active => _writer is not null;
        /// <summary>Why nothing is captured (for the hidden console only); null when capturing.</summary>
        public string? Refusal { get; }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            if (_writer is null) return;
            Console.SetOut(_out);
            Console.SetError(_error);
            try { _writer.Dispose(); } catch { }
        }
    }
}

public static class AdminCheck
{
    public static bool IsElevated()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var principal = new System.Security.Principal.WindowsPrincipal(identity);
        return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }
}
