using System.Diagnostics;
using System.Text.Json;
using Aeg.Core.Win;

namespace Aeg.Core.Apps;

public enum LaunchResult
{
    Started,
    AlreadyRunning,
    NotInstalled,
    Failed
}

public sealed record LaunchOutcome(LaunchResult Result, string Detail, int? ProcessId = null);

/// <summary>
/// Starts the protected clients with the proxy pinned to the dedicated listener.
///
/// This is the whole reason the guard needs a launcher: Claude Desktop only honours
/// --proxy-server when it is passed at start time. Starting it from the Start Menu produces a
/// process with no proxy, which the firewall then blocks — safe, but useless to the user.
/// </summary>
public static class AppLauncher
{
    /// <summary>启动 Claude 子进程（Desktop MCP / Node / Flutter / Code）时临时剥离的国内开发镜像源环境变量（不修改用户全局环境）。</summary>
    public static readonly IReadOnlyList<string> SanitizedMirrorVariables =
    [
        "NPM_CONFIG_REGISTRY",
        "YARN_REGISTRY",
        "PNPM_REGISTRY",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "UV_INDEX_URL",
        "GOPROXY",
        "RUSTUP_DIST_SERVER",
        "RUSTUP_UPDATE_ROOT",
        "ELECTRON_MIRROR",
        "CNPM_REGISTRY",
        "PUB_HOSTED_URL",
        "FLUTTER_STORAGE_BASE_URL"
    ];

    public static IDictionary<string, string> BuildClaudeEnvironment(IDictionary<string, string> current, int port, CodePrivacyEnv privacy)
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in current) env[pair.Key] = pair.Value;
        env.Remove("ALL_PROXY");
        foreach (var mirror in SanitizedMirrorVariables) env.Remove(mirror);
        env.Remove("HTTPS_PROXY"); env.Remove("HTTP_PROXY"); env.Remove("NO_PROXY");
        env["HTTPS_PROXY"] = env["HTTP_PROXY"] = $"http://127.0.0.1:{port}";
        env["NO_PROXY"] = "localhost,127.0.0.1,::1";
        if (privacy.DISABLE_TELEMETRY) env["DISABLE_TELEMETRY"] = "1";
        if (privacy.DISABLE_ERROR_REPORTING) env["DISABLE_ERROR_REPORTING"] = "1";
        if (privacy.DisableNonessentialTraffic) env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1";
        return env;
    }

    /// <summary>Chromium flags that pin every request to our dedicated inbound listener and disable UDP/QUIC bypass.</summary>
    public static string DesktopProxyArguments(int listenerPort, string? lang = null)
    {
        var args = $"--proxy-server=http://127.0.0.1:{listenerPort} " +
                   "--disable-quic " +
                   "--force-webrtc-ip-handling-policy=disable_non_proxied_udp";
        if (IsSafeLangTag(lang)) args += $" --lang={lang}";
        return args;
    }

    private static bool IsSafeLangTag(string? lang)
        => lang is { Length: >= 2 and <= 16 } && lang.All(c => char.IsAsciiLetter(c) || c == '-');

    public static LaunchOutcome LaunchDesktop(GuardConfig config, List<ResolvedApp> apps, bool restartIfRunning, string? exitIanaTimeZone = null)
    {
        var desktop = apps.FirstOrDefault(a => a.Kind == "claude-desktop");
        if (desktop is null || !desktop.Found)
            return new LaunchOutcome(LaunchResult.NotInstalled,
                desktop?.Note ?? "未发现已安装的 Claude Desktop");

        // MSIX installs keep one versioned directory per release; the resolver already picked
        // the live one, but a stale entry would launch a path that no longer exists.
        var exe = desktop.Executables.FirstOrDefault(File.Exists);
        if (exe is null)
            return new LaunchOutcome(LaunchResult.NotInstalled, "可执行文件路径不存在");

        var running = Quarantine.QuarantineRunner.FindProcessesByPath(exe)
            .Where(p => !p.HasExited).ToList();

        if (running.Count > 0)
        {
            if (!restartIfRunning)
                return new LaunchOutcome(LaunchResult.AlreadyRunning,
                    "Claude Desktop 已在运行。无法从外部判断该实例是否带代理参数；" +
                    "若它是从开始菜单打开的，网络会被防火墙阻断。需要时用重启方式启动。",
                    running[0].Id);

            foreach (var p in running)
            {
                try { p.CloseMainWindow(); } catch { }
            }
            var deadline = DateTime.Now.AddSeconds(config.Quarantine.GracefulStopTimeoutSec);
            while (DateTime.Now < deadline && running.Any(p => !p.HasExited))
                Thread.Sleep(300);
            foreach (var p in running.Where(p => !p.HasExited))
            {
                try { p.Kill(entireProcessTree: true); } catch { }
            }
            Thread.Sleep(700);
        }

        try
        {
            var current = Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>()
                .ToDictionary(e => (string)e.Key, e => (string)e.Value!);
            var env = BuildClaudeEnvironment(current, config.Mihomo.ProtectedListener.Port, config.CodePrivacyEnv);
            var lang = string.IsNullOrWhiteSpace(exitIanaTimeZone) ? null : Browser.BrowserLanguage.PrimaryLocaleFor(exitIanaTimeZone);
            if (string.Equals(lang, "zh-CN", StringComparison.OrdinalIgnoreCase)) lang = null;
            var result = ProcessStarter.Start(exe, DesktopProxyArguments(config.Mihomo.ProtectedListener.Port, lang),
                Path.GetDirectoryName(exe) ?? "", env);
            return result.ErrorCode != 0
                ? new LaunchOutcome(LaunchResult.Failed, $"启动失败，错误码 {result.ErrorCode}")
                : new LaunchOutcome(LaunchResult.Started, $"已启动 (pid {result.ProcessId})，代理固定到 127.0.0.1:{config.Mihomo.ProtectedListener.Port}，内置 Claude Code 也走这个端口", result.ProcessId);

        }
        catch (Exception ex)
        {
            return new LaunchOutcome(LaunchResult.Failed, ex.GetType().Name + ": " + ex.Message);
        }
    }

    /// <summary>
    /// Claude Code is a console client. It reads HTTPS_PROXY from the environment, so it must be
    /// started from a shell that has the variable set: setting it in this process would leak
    /// into every other child we spawn.
    /// </summary>
    /// <param name="apps">What the launch check resolved (GuardController.Apps). Without it the same
    /// native location the check looks at is used.</param>
    public static LaunchOutcome LaunchCodeConsole(GuardConfig config, string? workingDirectory = null, IReadOnlyList<ResolvedApp>? apps = null, Guid? sessionId = null)
    {
        var proxy = $"http://127.0.0.1:{config.Mihomo.ProtectedListener.Port}";
        var selected = workingDirectory is not null || sessionId is not null;

        // W43 D10: a bare "claude" is looked up in the working directory and PATH first, i.e. any
        // claude.exe / claude.cmd placed there would run with the protected proxy settings.
        var exe = ConsoleCodePath(apps, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        if (exe is null)
            return new LaunchOutcome(LaunchResult.NotInstalled, "没找到原生安装的 Claude Code（应在 用户目录\\.local\\bin\\claude.exe）");
        if (!IsCmdSafePath(exe))
            return new LaunchOutcome(LaunchResult.Failed, "Claude Code 的安装路径里有命令行无法安全处理的字符");

        try
        {
            var directory = selected ? LocalCodeProjectDirectory(workingDirectory) : null;
            if (selected && (directory is null || sessionId == Guid.Empty))
                return new LaunchOutcome(LaunchResult.Failed, "项目目录或会话已不可用，未启动 Claude Code");
            var psi = BuildCodeConsoleStartInfo(config, exe, directory, sessionId);
            if (!CanStartCodeSession(sessionId, exe, HasNamedProcess))
                return new LaunchOutcome(LaunchResult.Failed, "检测到正在运行的 Claude，或尚无法确认后台状态。请退出相关 Claude 程序后重试续聊。");
            using var proc = Process.Start(psi);
            return proc is null
                ? new LaunchOutcome(LaunchResult.Failed, "控制台启动返回空")
                : new LaunchOutcome(LaunchResult.Started,
                    $"已在新控制台启动 Claude Code，代理 {proxy}", proc.Id);
        }
        catch (Exception ex)
        {
            // 快启失败不在日志里暴露项目目录或会话编号。
            return new LaunchOutcome(LaunchResult.Failed, selected ? "未能启动受保护的 Claude Code 终端" : ex.GetType().Name + ": " + ex.Message);
        }
    }

    internal static ProcessStartInfo BuildCodeConsoleStartInfo(GuardConfig config, string exe, string? directory, Guid? sessionId)
    {
        var proxy = $"http://127.0.0.1:{config.Mihomo.ProtectedListener.Port}";
        var code = config.CodePrivacyEnv;
        var sb = new System.Text.StringBuilder();
        sb.Append("set \"ALL_PROXY=\" && ");
        foreach (var mirror in SanitizedMirrorVariables)
            sb.Append($"set \"{mirror}=\" && ");
        sb.Append($"set \"HTTPS_PROXY={proxy}\" && ");
        sb.Append($"set \"HTTP_PROXY={proxy}\" && ");
        sb.Append("set \"NO_PROXY=127.0.0.1,localhost,::1\"");
        if (code.DISABLE_TELEMETRY) sb.Append(" && set \"DISABLE_TELEMETRY=1\"");
        if (code.DISABLE_ERROR_REPORTING) sb.Append(" && set \"DISABLE_ERROR_REPORTING=1\"");
        if (code.DisableNonessentialTraffic) sb.Append(" && set \"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1\"");
        // 进程检查只是快照。按官方 CLI 约定，在本次续聊的子进程里关闭 Agent View，
        // 即便另一个后台会话恰好启动，CLI 也不应附着过去。不改用户环境或普通快启。
        if (sessionId is not null) sb.Append(" && set \"CLAUDE_CODE_DISABLE_AGENT_VIEW=1\"");
        sb.Append(" && \"").Append(exe).Append('"');
        if (sessionId is { } id) sb.Append(" --resume ").Append(id.ToString("D"));

        return new ProcessStartInfo
        {
            FileName = CmdExe,
            // 工作目录单独传递。项目快启不执行终端 AutoRun，也不展开叹号变量。
            Arguments = (directory is null ? "/k " : "/d /v:off /k ") + sb.ToString(),
            UseShellExecute = true,
            WorkingDirectory = directory ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        };
    }

    internal static bool CanStartCodeSession(Guid? sessionId, string nativeExe, Func<string, bool> hasProcess)
    {
        if (sessionId is null) return true;
        try
        {
            var nativeName = Path.GetFileNameWithoutExtension(nativeExe);
            if (string.IsNullOrWhiteSpace(nativeName) || hasProcess(nativeName)) return false;
            // 只查进程名称。同名但无法确认身份的进程也按可能是 Claude 处理。
            return nativeName.Equals("claude", StringComparison.OrdinalIgnoreCase) || !hasProcess("claude");
        }
        catch { return false; }
    }

    private static bool HasNamedProcess(string name)
    {
        var processes = Process.GetProcessesByName(name);
        try { return processes.Length != 0; }
        finally { foreach (var process in processes) process.Dispose(); }
    }

    internal static string? LocalCodeProjectDirectory(string? directory)
    {
        if (string.IsNullOrWhiteSpace(directory) || !Path.IsPathFullyQualified(directory)) return null;
        try
        {
            var full = Path.GetFullPath(directory);
            var root = Path.GetPathRoot(full);
            // 拒绝 UNC、设备路径、驱动器相对路径和备用数据流；只用本机固定卷。
            if (root is not { Length: 3 } || !char.IsAsciiLetter(root[0]) || root[1] != ':' || root[2] != '\\'
                || full.AsSpan(2).Contains(':') || new DriveInfo(root).DriveType != DriveType.Fixed)
                return null;
            if (ReparseGuard.FirstLink(full, trustedRoot: "") is not null || !Directory.Exists(full)) return null;
            return full;
        }
        catch { return null; }
    }

    /// <summary>cmd.exe from System32, never from the working directory or PATH (W43 D10).</summary>
    public static string CmdExe => Path.Combine(Environment.SystemDirectory, "cmd.exe");

    /// <summary>The native Claude Code location the launch check (PF-19) and the facts script look at.</summary>
    public static string NativeCodePath(string userProfile) => Path.Combine(userProfile, ".local", "bin", "claude.exe");

    /// <summary>
    /// The claude.exe the console should start: the native install, taken from the resolved apps when
    /// they are given (never one of Desktop's embedded copies). Null when it does not exist (pure apart
    /// from File.Exists; unit-tested).
    /// </summary>
    internal static string? ConsoleCodePath(IReadOnlyList<ResolvedApp>? apps, string userProfile, Func<string, bool>? exists = null)
    {
        exists ??= File.Exists;
        var native = NativeCodePath(userProfile);
        if (apps is null) return exists(native) ? native : null;
        return apps.Where(a => a.Kind == "claude-code").SelectMany(a => a.Executables)
            .FirstOrDefault(p => string.Equals(p, native, StringComparison.OrdinalIgnoreCase) && exists(p));
    }

    /// <summary>The path goes into a cmd.exe command line in quotes: % would still be expanded there.</summary>
    internal static bool IsCmdSafePath(string path) => Path.IsPathFullyQualified(path) && path.IndexOfAny(['"', '%', '\r', '\n']) < 0;

    /// <summary>Stops every protected process tree, used by the launcher before a relaunch.</summary>
    public static int StopAll(List<ResolvedApp> apps)
    {
        var stopped = 0;
        foreach (var proc in apps.Where(a => a.Found)
                     .SelectMany(a => a.Executables)
                     .SelectMany(Quarantine.QuarantineRunner.FindProcessesByPath)
                     .Where(p => !p.HasExited)
                     .DistinctBy(p => p.Id))
        {
            try { proc.Kill(entireProcessTree: true); stopped++; } catch { }
        }
        return stopped;
    }
}
