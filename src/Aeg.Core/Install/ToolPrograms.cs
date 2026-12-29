using System.Diagnostics;
using System.Text.RegularExpressions;
using Aeg.Core.Browser;

namespace Aeg.Core.Install;

public static class ToolPrograms
{
    public static bool Validate(string path, GuardConfig config, out string reason)
    {
        reason = "";
        if (!Path.IsPathFullyQualified(path)) reason = "请选择绝对路径";
        else if (!IsLaunchable(path)) reason = "请选择 exe、cmd 或 bat 程序";
        else if (path.IndexOfAny([',', '\r', '\n']) >= 0) reason = "路径不能包含逗号或换行";
        else if (HasUnsafeScriptPath(path)) reason = UnsafeScriptPathText;
        else if (config.Mihomo.ProtectedProcessPatterns.Any(p => Regex.IsMatch(path, p, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100)))) reason = "不能添加受保护的程序";
        else if (new[] { "AegLauncher.exe", "aeg.exe", Clash.BuiltinPaths.CoreExeName, Clash.BuiltinPaths.LegacyCoreExeName, Path.GetFileName(config.Clash.MihomoExe) }.Contains(Path.GetFileName(path), StringComparer.OrdinalIgnoreCase)
            || Path.GetFullPath(path).StartsWith(Path.GetFullPath(BrowserManager.BrowserRoot).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) reason = "不能添加保护器、内核或专用浏览器程序";
        else if (config.Mihomo.ToolsPrograms.Any(p => p.Path.Equals(path, StringComparison.OrdinalIgnoreCase))) reason = "程序已经在列表中";
        else if (config.Mihomo.ToolsPrograms.Count >= 20) reason = "最多添加 20 个程序";
        return reason.Length == 0;
    }
    public static string DisplayName(string path)
    {
        try { var name = FileVersionInfo.GetVersionInfo(path).FileDescription; if (!string.IsNullOrWhiteSpace(name)) return name; } catch { }
        return Path.GetFileNameWithoutExtension(path);
    }
    public static bool IsLaunchable(string path) => new[] { ".exe", ".cmd", ".bat" }.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase);
    public static bool IsScript(string path) => new[] { ".cmd", ".bat" }.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase);

    /// <summary>W47: a script runs as cmd.exe /c &lt;path&gt;; cmd treats these characters in an unquoted path
    /// as command separators, redirections or variables, so such a script is refused. exe files are not affected.</summary>
    public static bool HasUnsafeScriptPath(string path) => IsScript(path) && path.IndexOfAny(['&', '|', '<', '>', '^', '%', '!', '"']) >= 0;
    public const string UnsafeScriptPathText = "这个文件的路径里有特殊符号，请换个位置或改名后再添加";

    /// <summary>W46: what actually gets started. Scripts run through the full-path cmd.exe; known
    /// Electron editors also get --proxy-server, which they honour even when they ignore HTTP_PROXY.</summary>
    public static (string FileName, IReadOnlyList<string> Arguments) StartCommand(ToolProgram program, int port, string systemDirectory)
    {
        if (HasUnsafeScriptPath(program.Path)) throw new InvalidOperationException(UnsafeScriptPathText);
        if (IsScript(program.Path)) return (Path.Combine(systemDirectory, "cmd.exe"), ["/c", program.Path]);
        return program.Kind == "electron" ? (program.Path, ["--proxy-server=http://127.0.0.1:" + port]) : (program.Path, []);
    }

    /// <summary>W46: an instance already running (same full path) would receive the request and ignore our proxy settings.</summary>
    public static bool IsRunning(string path, IEnumerable<string?> runningPaths)
    {
        string Full(string p) { try { return Path.GetFullPath(p); } catch { return p; } }
        var target = Full(path);
        return runningPaths.Any(p => !string.IsNullOrEmpty(p) && string.Equals(Full(p!), target, StringComparison.OrdinalIgnoreCase));
    }

    public const string AlreadyRunningText = "它已经开着。要先把它完全退出，再从这里打开，才会走这条线路。";

    /// <summary>W46 A3: PowerShell 7 when installed, else Windows PowerShell; always a full path.</summary>
    public static (string FileName, IReadOnlyList<string> Arguments) TerminalCommand(int port, Func<string, bool> exists, string programFiles, string systemDirectory)
    {
        var pwsh = Path.Combine(programFiles, "PowerShell", "7", "pwsh.exe");
        var shell = exists(pwsh) ? pwsh : Path.Combine(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var banner = "$Host.UI.RawUI.WindowTitle = '开发工具线路（端口 " + port + "）'; "
            + "Write-Host '这个窗口里运行的命令都走开发工具线路（http://127.0.0.1:" + port + "）。' -ForegroundColor Yellow";
        return (shell, ["-NoExit", "-NoLogo", "-Command", banner]);
    }

    public static bool EffectiveRestrict(GuardConfig config) => config.Clash.Mode == "builtin" && config.Mihomo.ToolsRestrict && config.Mihomo.ToolsPrograms.Count > 0;
    public static Dictionary<string, string?> BuildLaunchEnvironment(IDictionary<string, string?> current, int port)
    {
        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in current) if (!new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY" }.Contains(key, StringComparer.OrdinalIgnoreCase)) result[key] = value;
        result["HTTP_PROXY"] = result["HTTPS_PROXY"] = result["ALL_PROXY"] = $"http://127.0.0.1:{port}";
        result["NO_PROXY"] = "localhost,127.0.0.1,::1";
        return result;
    }
}
