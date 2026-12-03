using System.Text.Json;
using System.Text.RegularExpressions;
using Aeg.Core.Policy;
using Aeg.Core.Monitor;
using Aeg.Core.Quarantine;
using Aeg.Core.Win;

namespace Aeg.Core.Apps;

public sealed record DesktopSignature(bool Valid, string Publisher);
public sealed record DesktopUpdateView(string State, string Message, string Detail);

public static class DesktopUpdateClassifier
{
    private static readonly Regex Package = new(@"^(?<root>.+\\WindowsApps\\)(?<name>Claude)_(?<version>\d+\.\d+\.\d+\.\d+)_(?<arch>[^_\\]+)_(?<resource>[^_\\]*)_(?<publisher>[^_\\]+)(?<exe>\\app\\Claude\.exe)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex EmbeddedCode = new(@"^(?<root>.+\\Claude-Data\\[^\\]+\\claude-code\\)(?<part1>[^\\]+)\\(?<part2>[^\\]+)\\claude\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>判断路径是否为 Claude Desktop 内嵌的带版本号 Claude Code 可执行文件路径。</summary>
    public static bool IsEmbeddedCodePath(string path) => EmbeddedCode.IsMatch(path);

    public static bool SameFamily(string a, string b)
    {
        var x = Package.Match(a); var y = Package.Match(b);
        if (x.Success && y.Success && new[] { "root", "name", "arch", "resource", "publisher", "exe" }
            .All(k => x.Groups[k].Value.Equals(y.Groups[k].Value, StringComparison.OrdinalIgnoreCase)))
            return true;
        var ex = EmbeddedCode.Match(a); var ey = EmbeddedCode.Match(b);
        return ex.Success && ey.Success && ex.Groups["root"].Value.Equals(ey.Groups["root"].Value, StringComparison.OrdinalIgnoreCase);
    }

    public static IEnumerable<string> AccountPaths(IEnumerable<string> current, IEnumerable<string> updates, IEnumerable<string> configured)
    {
        var changed = updates.ToArray();
        return current.Where(p => !changed.Contains(p, StringComparer.OrdinalIgnoreCase))
            .Concat(configured.Where(p => changed.Any(n => SameFamily(p, n)))).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    public static bool IsUpdate(string candidate, IEnumerable<FirewallPolicy.CoverageRule> rules, Func<string, DesktopSignature>? signature = null)
    {
        var all = rules as FirewallPolicy.CoverageRule[] ?? rules.ToArray();
        if (FirewallPolicy.CoverageProblems(candidate, all).Count == 0) return false;
        var next = Package.Match(candidate);
        if (!next.Success)
            return EmbeddedCode.IsMatch(candidate) && IsEmbeddedCodeUpdate(candidate, all, signature);
        signature ??= ReadSignature;
        foreach (var old in all.Select(r => r.Program).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var previous = Package.Match(old);
            if (!previous.Success || FirewallPolicy.CoverageProblems(old, all).Count != 0
                || !new[] { "root", "name", "arch", "resource", "publisher", "exe" }.All(k => previous.Groups[k].Value.Equals(next.Groups[k].Value, StringComparison.OrdinalIgnoreCase))
                || !Version.TryParse(previous.Groups["version"].Value, out var previousVersion)
                || !Version.TryParse(next.Groups["version"].Value, out var nextVersion)
                || previousVersion >= nextVersion) continue;
            var a = signature(candidate); var b = signature(old);
            if (a.Valid && b.Valid && a.Publisher.Length > 0 && a.Publisher.Equals(b.Publisher, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>
    /// 识别 Claude Desktop 内置 Claude Code 的版本目录更新：要求同 <c>claude-code</c> 根下存在已被防火墙完整覆盖的旧版本路径，
    /// 且新版本具备与旧版本（若旧文件已被更新器清理，则以已覆盖的 Desktop 主程序为锚点）一致的有效代码签名发布者。
    /// </summary>
    internal static bool IsEmbeddedCodeUpdate(string candidate, IEnumerable<FirewallPolicy.CoverageRule> rules,
        Func<string, DesktopSignature>? signature = null, Func<string, bool>? fileExists = null)
    {
        var all = rules as FirewallPolicy.CoverageRule[] ?? rules.ToArray();
        if (FirewallPolicy.CoverageProblems(candidate, all).Count == 0) return false;
        var next = EmbeddedCode.Match(candidate);
        if (!next.Success) return false;

        var root = next.Groups["root"].Value;
        var matchedOlds = all.Select(r => r.Program)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(old => !old.Equals(candidate, StringComparison.OrdinalIgnoreCase)
                && EmbeddedCode.Match(old) is { Success: true } prev
                && prev.Groups["root"].Value.Equals(root, StringComparison.OrdinalIgnoreCase)
                && FirewallPolicy.CoverageProblems(old, all).Count == 0)
            .ToArray();
        if (matchedOlds.Length == 0) return false;

        var verify = signature ?? ReadSignature;
        var exists = fileExists ?? File.Exists;
        var nextSig = verify(candidate);
        if (!nextSig.Valid || nextSig.Publisher.Length == 0) return false;

        // 若旧版本二进制仍存在于磁盘，则严格以其自身签名为准，不允许绕过并回退到 Desktop 锚点。
        var existingOlds = matchedOlds.Where(exists).ToArray();
        if (existingOlds.Length > 0)
        {
            return existingOlds.Any(old =>
            {
                var sig = verify(old);
                return sig.Valid && sig.Publisher.Equals(nextSig.Publisher, StringComparison.OrdinalIgnoreCase);
            });
        }

        // 旧版本文件已被自动更新器删除时，以当前已受保护且在磁盘上的 Claude Desktop 主程序验证同一发布者。
        return all.Select(r => r.Program)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(p => Package.IsMatch(p) && exists(p) && FirewallPolicy.CoverageProblems(p, all).Count == 0)
            .Any(desktop =>
            {
                var sig = verify(desktop);
                return sig.Valid && sig.Publisher.Equals(nextSig.Publisher, StringComparison.OrdinalIgnoreCase);
            });
    }

    internal const string SignaturePathVariable = "AEG_SIGNATURE_PATH";
    internal const string SignatureScript = "$ErrorActionPreference='Stop'; $s=Get-AuthenticodeSignature -LiteralPath $env:AEG_SIGNATURE_PATH; [ordered]@{ valid=($s.Status -eq 'Valid'); publisher=$s.SignerCertificate.Subject } | ConvertTo-Json -Compress";

    public static DesktopSignature ReadSignature(string path)
    {
        try
        {
            using (var native = Win.Authenticode.VerifyEmbedded(path))
            {
                if (native.Kind == Win.Authenticode.OutcomeKind.Valid && native.Certificate is not null)
                    return new(true, native.Certificate.Subject);
                if (native.Kind == Win.Authenticode.OutcomeKind.Invalid)
                    return new(false, "");
            }

            // The path reaches PowerShell through an environment variable, never as script text (W43 A8).
            var result = ShellRunner.RunPowerShell(SignatureScript, null, 15000,
                new Dictionary<string, string> { [SignaturePathVariable] = path });
            if (!result.Ok) return new(false, "");
            using var doc = JsonDocument.Parse(result.StdOut);
            return new(WindowsFacts.Bool(doc.RootElement, "valid"), WindowsFacts.Str(doc.RootElement, "publisher"));
        }
        catch { return new(false, ""); }
    }

    public static IReadOnlyList<FirewallPolicy.CoverageRule> Rules(JsonElement facts) => WindowsFacts.Arr(facts, "aegRules").Select(r => new FirewallPolicy.CoverageRule(
        WindowsFacts.Str(r, "displayName"), WindowsFacts.Str(r, "program"), WindowsFacts.Str(r, "direction"), WindowsFacts.Str(r, "action"),
        WindowsFacts.Str(r, "enabled").Equals("True", StringComparison.OrdinalIgnoreCase), WindowsFacts.StrArr(r, "remote"),
        Profiles: WindowsFacts.Str(r, "profile") is "" or "Any" ? int.MaxValue : 0)).ToArray();

    public static IReadOnlyList<string> Discover(IEnumerable<ResolvedApp> apps, JsonElement facts, Func<string, DesktopSignature>? signature = null, string? localAppData = null)
    {
        var appList = apps as IReadOnlyList<ResolvedApp> ?? apps.ToArray();
        var rules = Rules(facts);
        var signatures = new Dictionary<string, DesktopSignature>(StringComparer.OrdinalIgnoreCase);
        var verify = signature ?? ReadSignature;
        DesktopSignature Cached(string path) => signatures.TryGetValue(path, out var s) ? s : signatures[path] = verify(path);
        var paths = appList.Where(a => a.Kind == "claude-desktop").SelectMany(a => a.Executables).ToList();
        // Include staged package directories before the newly installed version is first launched.
        foreach (var root in rules.Select(r => Package.Match(r.Program)).Where(m => m.Success).Select(m => m.Groups["root"].Value).Distinct(StringComparer.OrdinalIgnoreCase))
            try { paths.AddRange(Directory.EnumerateDirectories(root, "Claude_*").Select(d => Path.Combine(d, "app", "Claude.exe")).Where(File.Exists)); } catch { }
        paths.AddRange(appList.Where(a => a.Kind == "claude-code").SelectMany(a => a.Executables));
        try { paths.AddRange(ProtectedAppResolver.EmbeddedCodePaths(localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData))); } catch { }
        return paths.Distinct(StringComparer.OrdinalIgnoreCase).Where(p => File.Exists(p) && IsUpdate(p, rules, Cached)).ToArray();
    }

    public static InvariantResult PathResult(bool update) => new("RT-07", update, update ? DesktopUpdateSession.Reason : "new Claude Desktop version directory detected", !update);
}

public sealed class DesktopUpdateSession
{
    public const string Reason = "Claude Desktop 已更新，需要授权一次";
    public const string Message = "Claude Desktop 已更新到新版本，需要授权一次才能继续受保护";
    private readonly object sync = new();
    private string[] paths = [];
    public DesktopUpdateView? View { get; private set; }
    public bool BlocksDesktop => View is not null;
    public IReadOnlyList<string> Paths { get { lock (sync) return paths.ToArray(); } }

    public void Reconcile(IReadOnlyList<FirewallPolicy.CoverageRule> rules)
    {
        lock (sync)
            if (View?.State != "working" && paths.Length > 0 && paths.All(p => FirewallPolicy.CoverageProblems(p, rules).Count == 0))
            { paths = []; View = null; }
    }

    public void Observe(IReadOnlyList<string> updates, Func<IReadOnlyList<string>, bool> stop)
    {
        lock (sync)
        {
            if (updates.Count == 0) return;
            paths = paths.Concat(updates).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            View ??= new("needed", Message, "授权前 Desktop / Code 暂不可用");
            if (!stop(paths)) View = new("failed", Message, "新版 Desktop 未能关闭，请手动关闭后重试授权");
        }
    }

    public bool Reauthorize(Func<PolicyResult> elevate, Func<IReadOnlyList<FirewallPolicy.CoverageRule>> read, Action recheck)
    {
        lock (sync)
        {
            if (View is null) return true;
            View = new("working", Message, "正在请求授权并核验防火墙规则");
        }
        try
        {
            var result = elevate();
            if (!result.Ok) throw new InvalidOperationException(result.Detail);
            var rules = read();
            lock (sync)
            {
                if (paths.Any(p => FirewallPolicy.CoverageProblems(p, rules).Count != 0)) throw new InvalidOperationException("新路径防火墙规则读回核验失败");
                paths = []; View = null;
            }
            recheck(); return true;
        }
        catch (Exception ex) { lock (sync) View = new("failed", Message, ex.Message); return false; }
    }

    public static bool Stop(IReadOnlyList<string> paths) => QuarantineRunner.StopProtectedProcesses(
        [new ResolvedApp { Id = "desktop-update", Kind = "claude-desktop", Executables = paths.ToList() }], 7);
}
