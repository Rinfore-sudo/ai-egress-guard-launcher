using System.Security.Cryptography;
using System.Text;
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
    private static readonly Regex StandaloneCode = new(@"^.+\\\.local\\bin\\claude\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly string[] PackageFamilyGroups = ["root", "name", "arch", "resource", "publisher", "exe"];

    /// <summary>判断路径是否为 Claude Desktop 内嵌的带版本号 Claude Code 可执行文件路径。</summary>
    public static bool IsEmbeddedCodePath(string path) => EmbeddedCode.IsMatch(path);

    /// <summary>判断两个代码签名是否均有效且发布者主体一致。</summary>
    private static bool SameSigner(DesktopSignature a, DesktopSignature b)
        => a.Valid && b.Valid && a.Publisher.Length > 0
            && a.Publisher.Equals(b.Publisher, StringComparison.OrdinalIgnoreCase);

    /// <summary>判断路径是否为可作为发布者锚点的同类 Claude Code 二进制（嵌入式或独立原生版）。</summary>
    private static bool IsClaudePeerPath(string path)
        => EmbeddedCode.IsMatch(path) || StandaloneCode.IsMatch(path);

    /// <summary>
    /// 按 Windows AppX/MSIX 规范计算发布者 ID：对证书 Subject 的 UTF-16LE 字节取 SHA-256 前 8 字节，
    /// 经 Crockford Base32 编码得到 13 位小写标识符（与包目录后缀 publisher 对应）。
    /// </summary>
    internal static string ComputeAppxPublisherId(string publisherSubject)
    {
        if (string.IsNullOrWhiteSpace(publisherSubject)) return "";
        const string alphabet = "0123456789abcdefghjkmnpqrstvwxyz";
        var hash = SHA256.HashData(Encoding.Unicode.GetBytes(publisherSubject));
        Span<char> chars = stackalloc char[13];
        uint acc = 0;
        var bits = 0;
        var index = 0;
        for (var i = 0; i < 8; i++)
        {
            acc = (acc << 8) | hash[i];
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                chars[index++] = alphabet[(int)((acc >> bits) & 31)];
            }
        }
        if (bits > 0)
            chars[index++] = alphabet[(int)((acc << (5 - bits)) & 31)];
        return new string(chars[..index]);
    }

    private static bool MatchesAppxPublisherId(string packagePublisherId, string signerSubject)
    {
        if (packagePublisherId.Length != 13 || string.IsNullOrWhiteSpace(signerSubject))
            return false;
        var computed = ComputeAppxPublisherId(signerSubject);
        return computed.Length == 13 && computed.Equals(packagePublisherId, StringComparison.OrdinalIgnoreCase);
    }

    public static bool SameFamily(string a, string b)
    {
        var x = Package.Match(a); var y = Package.Match(b);
        if (x.Success && y.Success && PackageFamilyGroups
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
        if (Package.IsMatch(candidate))
            return IsMsixDesktopUpdate(candidate, all, signature);
        return EmbeddedCode.IsMatch(candidate) && IsEmbeddedCodeUpdate(candidate, all, signature);
    }

    /// <summary>
    /// 识别 Claude Desktop MSIX 版本目录更新：要求防火墙中已完整覆盖同家族且版本更低的旧包路径，
    /// 且新版本具备有效代码签名并与旧版发布者一致；若旧目录已被 AppX 原地升级移入 Deleted，
    /// 则在保持 fail-closed 前提下优先锚定磁盘上已覆盖的同类 Claude 二进制，或核验 MSIX PublisherId 哈希绑定。
    /// </summary>
    internal static bool IsMsixDesktopUpdate(string candidate, IEnumerable<FirewallPolicy.CoverageRule> rules,
        Func<string, DesktopSignature>? signature = null, Func<string, bool>? fileExists = null)
    {
        var all = rules as FirewallPolicy.CoverageRule[] ?? rules.ToArray();
        if (FirewallPolicy.CoverageProblems(candidate, all).Count == 0) return false;
        var next = Package.Match(candidate);
        if (!next.Success || !Version.TryParse(next.Groups["version"].Value, out var nextVersion))
            return false;

        var matchedOlds = all.Select(r => r.Program)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(old =>
            {
                var previous = Package.Match(old);
                return previous.Success
                    && FirewallPolicy.CoverageProblems(old, all).Count == 0
                    && PackageFamilyGroups.All(k => previous.Groups[k].Value.Equals(next.Groups[k].Value, StringComparison.OrdinalIgnoreCase))
                    && Version.TryParse(previous.Groups["version"].Value, out var previousVersion)
                    && previousVersion < nextVersion;
            })
            .ToArray();
        if (matchedOlds.Length == 0) return false;

        var verify = signature ?? ReadSignature;
        var exists = fileExists ?? File.Exists;
        var nextSig = verify(candidate);
        if (!nextSig.Valid || nextSig.Publisher.Length == 0) return false;

        // 若匹配的旧 MSIX 二进制仍在磁盘上，则严格以其自身签名为准，严禁绕过并回退到其他锚点。
        var existingOlds = matchedOlds.Where(exists).ToArray();
        if (existingOlds.Length > 0)
            return existingOlds.Any(old => SameSigner(nextSig, verify(old)));

        // 兼容虚拟路径单测：磁盘不存在旧文件但调用方为旧路径提供了有效签名时，直接按旧签名比对。
        var oldValidSigs = matchedOlds
            .Select(verify)
            .Where(sig => sig.Valid && sig.Publisher.Length > 0)
            .ToArray();
        if (oldValidSigs.Length > 0)
            return oldValidSigs.Any(sig => SameSigner(nextSig, sig));

        // 旧 MSIX 目录均已从磁盘消失且无法读取旧签名：
        // 1) 优先回退到防火墙已完整覆盖且仍在磁盘上的同类 Claude 二进制（嵌入式/独立 Code）校验同一发布者；
        var hasMatchingPeer = all.Select(r => r.Program)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(p => !p.Equals(candidate, StringComparison.OrdinalIgnoreCase)
                && IsClaudePeerPath(p)
                && exists(p)
                && FirewallPolicy.CoverageProblems(p, all).Count == 0)
            .Any(peer => SameSigner(nextSig, verify(peer)));
        if (hasMatchingPeer) return true;

        // 2) 无同类磁盘锚点（如仅安装 Desktop）时，通过旧规则路径记录的 MSIX PublisherId 密码学绑定校验发布者。
        return MatchesAppxPublisherId(next.Groups["publisher"].Value, nextSig.Publisher);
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
        // 提权执行或本地测试时扫描预装包目录；普通非提权进程无权枚举 WindowsApps 根目录属预期，
        // AppX 完成注册切换后的新版本仍会经 facts.claudeDesktop.appx（appList）被准确发现。
        foreach (var root in rules.Select(r => Package.Match(r.Program)).Where(m => m.Success).Select(m => m.Groups["root"].Value).Distinct(StringComparer.OrdinalIgnoreCase))
            try { paths.AddRange(Directory.EnumerateDirectories(root, "Claude_*").Select(d => Path.Combine(d, "app", "Claude.exe")).Where(File.Exists)); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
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
