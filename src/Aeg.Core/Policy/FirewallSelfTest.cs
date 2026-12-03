using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Aeg.Core.Mihomo;
using Aeg.Core.Win;

namespace Aeg.Core.Policy;

public sealed record SelfTestItem(string Status, string Detail, bool Information = false);
public sealed record SelfTestReport(DateTimeOffset Time, string Windows, Dictionary<string, SelfTestItem> Items);
public sealed record SelfTestManifest(string Directory, string[] Rules, string[] Files);

public static class FirewallSelfTest
{
    public static string Root => Path.Combine(AuditLog.UserDataDir(), "selftest");
    public static string ResultPath => Path.Combine(Root, "last-result.json");
    public const string Group = "AiEgressGuard-SelfTest";
    private const string Neutral = "https://www.gstatic.com/generate_204";
    private const string Large = "https://speed.cloudflare.com/__down?bytes=50000000";
    /// <summary>Directly reachable on a Chinese campus network first (measured), global ones after.</summary>
    public static readonly string[] TcpBaselines = { "223.5.5.5", "1.1.1.1", "8.8.8.8" };
    public static readonly string[] UdpBaselines = { "223.5.5.5", "119.29.29.29", "1.1.1.1" };

    /// <summary>The first host the probe reaches without rules; null when none does.</summary>
    public static string? FirstReachable(IEnumerable<string> hosts, Func<string, bool> reachable)
        => hosts.FirstOrDefault(reachable);

    public static SelfTestItem Compare(bool baseline, bool blocked) => !baseline ? new("not-testable", "基线不通") : blocked ? new("pass", "规则已阻止直连") : new("fail", "规则未阻止直连");
    public static bool BytesStopped(long before, long after) => after <= before;
    public static SelfTestItem EvaluateStream(string kind, long before, long after) => BytesStopped(before, after)
        ? new("pass", "字节已停止", kind == "quarantine")
        : new("fail", kind == "quarantine" ? "隔离防火墙规则不能切断已建立连接" : "已建立连接的字节仍在增长", kind == "quarantine");
    public static int ExitCode(SelfTestReport report)
        => new[] { "ipv4", "udp", "ipv6", "proxy", "stream-kill", "cleanup" }.Any(k => report.Items.TryGetValue(k, out var item) && item.Status == "fail") ? 1 : 0;
    public static int? ParseLocalPort(string? line)
    {
        try { using var doc = JsonDocument.Parse(line ?? ""); return doc.RootElement.TryGetProperty("localPort", out var port) && port.TryGetInt32(out var n) && n is > 0 and <= 65535 ? n : null; }
        catch (JsonException) { return null; }
    }
    public static string? FindProbeConnection(JsonElement root, int port, string listener)
    {
        var matches = new List<string>();
        foreach (var conn in MihomoClient.ReadConnections(root))
        {
            if (!conn.TryGetProperty("metadata", out var meta) || !meta.TryGetProperty("sourcePort", out var source) ||
                !int.TryParse(source.ToString(), out var sourcePort) || sourcePort != port ||
                !meta.TryGetProperty("inboundName", out var inbound) || inbound.GetString() != listener ||
                !conn.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.String) continue;
            matches.Add(id.GetString()!);
        }
        return matches.Count == 1 ? matches[0] : null;
    }
    public static CheckStatus Evaluate(SelfTestReport? report, string item, DateTimeOffset now)
    {
        if (report is null || report.Time > now || now - report.Time > TimeSpan.FromDays(7) || !report.Items.TryGetValue(item, out var value)) return CheckStatus.Untested;
        if (report.Items.ContainsKey("error") || (report.Items.TryGetValue("cleanup", out var cleanup) && cleanup.Status == "fail") || (report.Items.TryGetValue("proxy", out var proxy) && proxy.Status == "fail")) return CheckStatus.Fail;
        if (!report.Items.ContainsKey("cleanup") || !report.Items.ContainsKey("proxy")) return CheckStatus.Untested;
        if (value.Status == "pass") return CheckStatus.Pass;
        if (value.Status == "fail") return CheckStatus.Fail;
        return item == "ipv6" && value.Detail == "无全局 IPv6" ? CheckStatus.Gap : CheckStatus.Untested;
    }
    public static SelfTestReport? Read(string? path = null)
    {
        try { return JsonSerializer.Deserialize<SelfTestReport>(File.ReadAllText(path ?? ResultPath)); } catch { return null; }
    }

    /// <summary>
    /// W54 P1-14：重新写入防火墙规则后清除旧的 7 天自检缓存（校验无重解析点，提权上下文安全），
    /// 避免某次 7901 暂不可达导致的失败报告把 PF-12/13/14 锁死一周。
    /// </summary>
    public static bool ClearSavedResult(string? path = null)
    {
        var target = path ?? ResultPath;
        try
        {
            if (!File.Exists(target)) return false;
            if (ReparseGuard.FirstLink(target) is not null) return false;
            File.Delete(target);
            return true;
        }
        catch { return false; }
    }
    public static bool ValidManifest(string root, SelfTestManifest manifest)
    {
        var basePath = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var dir = Path.GetFullPath(manifest.Directory).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var id = Path.GetFileName(manifest.Directory.TrimEnd(Path.DirectorySeparatorChar));
        return dir.StartsWith(basePath, StringComparison.OrdinalIgnoreCase) && Regex.IsMatch(id, @"^[a-f0-9]{32}$") &&
            manifest.Rules.Length == 3 && manifest.Rules.ToHashSet(StringComparer.Ordinal).SetEquals(new[] { "AEG-ST-" + id + "-B4", "AEG-ST-" + id + "-B6", "AEG-ST-" + id + "-Q" }) &&
            manifest.Files.All(f => Path.GetFullPath(f).StartsWith(dir, StringComparison.OrdinalIgnoreCase));
    }
    /// <summary>
    /// Nothing the cleanup deletes may be reached through a link: the run folder and every folder
    /// above it, and each listed file and the folders between it and the run folder. The self-test
    /// runs elevated inside a folder ordinary programs can write to; a junction planted there
    /// would otherwise point the deletion somewhere else (W43 A6).
    /// </summary>
    public static bool LinkFree(SelfTestManifest manifest)
        => ReparseGuard.FirstLink(manifest.Directory) is null && manifest.Files.All(f => ReparseGuard.FirstLink(f) is null);

    public static bool Cleanup(string root, SelfTestManifest manifest, Func<string[], bool> remove)
    {
        if (!ValidManifest(root, manifest) || !remove(manifest.Rules)) return false;
        try
        {
            if (!LinkFree(manifest)) return false;
            var executable = Path.Combine(manifest.Directory, "aeg-probe.exe");
            foreach (var process in Process.GetProcessesByName("aeg-probe"))
            {
                using (process)
                {
                    try { if (string.Equals(process.MainModule?.FileName, executable, StringComparison.OrdinalIgnoreCase)) { process.Kill(true); process.WaitForExit(); } }
                    catch (InvalidOperationException) { }
                }
            }
            foreach (var file in manifest.Files) if (File.Exists(file)) File.Delete(file);
            if (Directory.Exists(manifest.Directory)) Directory.Delete(manifest.Directory);
            return true;
        }
        catch { return false; }
    }

    public static SelfTestReport Run(GuardConfig config, string probeSource)
    {
        if (!AdminCheck.IsElevated()) throw new InvalidOperationException("防火墙自检需要管理员权限");
        // Elevated from here on, working in a folder ordinary programs can write to: refuse a
        // link before creating the folder, and again once it exists (W43 A6).
        ReparseGuard.Demand(Root);
        Directory.CreateDirectory(Root);
        ReparseGuard.Demand(Root);
        foreach (var previous in Directory.GetFiles(Root, "run-*.json"))
        {
            var stale = JsonSerializer.Deserialize<SelfTestManifest>(File.ReadAllText(previous));
            if (stale is null || !Cleanup(Root, stale, RemoveRules)) throw new IOException("上次自检清理失败");
            File.Delete(previous);
        }
        var id = Guid.NewGuid().ToString("N"); var dir = Path.Combine(Root, id);
        var names = new[] { "AEG-ST-" + id + "-B4", "AEG-ST-" + id + "-B6", "AEG-ST-" + id + "-Q" };
        var sourceDir = Path.GetDirectoryName(probeSource)!;
        var sources = Directory.GetFiles(sourceDir, "aeg-probe.*");
        var files = sources.Select(f => Path.Combine(dir, Path.GetFileName(f))).ToArray();
        var manifest = new SelfTestManifest(dir, names, files); var manifestPath = Path.Combine(Root, "run-" + id + ".json");
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest));
        var items = new Dictionary<string, SelfTestItem>(); var report = new SelfTestReport(DateTimeOffset.Now, Environment.OSVersion.VersionString, items);
        var probe = Path.Combine(dir, "aeg-probe.exe");
        try
        {
            Directory.CreateDirectory(dir); ReparseGuard.Demand(dir);
            // No overwrite: a link planted under one of these names in the fresh folder makes the
            // copy fail instead of writing the probe through it.
            foreach (var f in sources) File.Copy(f, Path.Combine(dir, Path.GetFileName(f)), false);
            // Campus networks block some well-known hosts outright (1.1.1.1:443 times out there even
            // without rules). Baseline against the first host that answers, then test the same one.
            var v4Host = FirstReachable(TcpBaselines, h => Probe(probe, "tcp", h, "443"));
            var udpHost = FirstReachable(UdpBaselines, h => Probe(probe, "udp-dns", h));
            var v4 = v4Host is not null;
            var udp = udpHost is not null;
            var ipv6 = ProbeGlobal(probe); var v6 = ipv6 && Probe(probe, "tcp", "2606:4700:4700::1111", "443");
            if (!WriteRule(names[0], probe, FirewallPolicy.BlockedV4) || !WriteRule(names[1], probe, FirewallPolicy.BlockedV6)) throw new IOException("防火墙规则核验失败");
            items["ipv4"] = Compare(v4, v4Host is not null && !Probe(probe, "tcp", v4Host, "443"));
            items["udp"] = Compare(udp, udpHost is not null && !Probe(probe, "udp-dns", udpHost));
            items["ipv6"] = ipv6 ? Compare(v6, !Probe(probe, "tcp", "2606:4700:4700::1111", "443")) : new("not-testable", "无全局 IPv6");
            var proxy = Probe(probe, "http-proxy", "7901", Neutral);
            items["proxy"] = new(proxy ? "pass" : "fail", proxy ? "保护端口可用" : "保护端口不可用");
            if (!WriteRule(names[2], probe, ["Any"])) throw new IOException("隔离规则核验失败");
            var quarantined = Probe(probe, "http-proxy", "7901", Neutral);
            items["loopback"] = proxy ? new(quarantined ? "fail" : "pass", quarantined ? "Windows 防火墙不过滤回环（隔离不依赖它）" : "AEG-Q 挡住回环", true) : new("not-testable", "保护端口基线不通", true);
            if (!RemoveRules([names[2]])) throw new IOException("隔离规则清理失败");
            foreach (var kind in new[] { "delete", "quarantine", "kill" }) items["stream-" + kind] = StreamTest(config, probe, names[2], kind) with { Information = kind == "quarantine" };
        }
        catch (Exception ex) { items["error"] = new("fail", "自检中断：" + ex.GetType().Name); }
        finally
        {
            var cleaned = Cleanup(Root, manifest, RemoveRules);
            items["cleanup"] = new(cleaned ? "pass" : "fail", cleaned ? "临时规则和文件已清理" : "临时规则或文件清理失败");
            if (cleaned) File.Delete(manifestPath);
            // Never write the result through a link (or hard link) planted under its name.
            try { ReparseGuard.WriteNewFile(ResultPath, System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }))); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            new AuditLog(AuditLog.UserDataDir()).Write("firewall_selftest", new { items = items.Count, failed = items.Values.Count(v => v.Status == "fail") });
        }
        return report;
    }

    private static ProcessStartInfo Info(string exe, params string[] args)
    {
        var info = new ProcessStartInfo(exe) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var a in args) info.ArgumentList.Add(a);
        foreach (var key in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY" }) info.Environment.Remove(key);
        return info;
    }
    private static JsonElement? ProbeJson(string exe, params string[] args)
    {
        try { using var p = Process.Start(Info(exe, args))!; var output = p.StandardOutput.ReadToEnd(); if (!p.WaitForExit(20000)) { p.Kill(true); return null; } using var doc = JsonDocument.Parse(output); return doc.RootElement.Clone(); } catch { return null; }
    }
    private static bool Probe(string exe, params string[] args) => ProbeJson(exe, args) is { } result && result.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True;
    private static bool ProbeGlobal(string exe) => ProbeJson(exe, "ipv6-check") is { } result && result.TryGetProperty("global", out var value) && value.ValueKind == JsonValueKind.True;

    private static SelfTestItem StreamTest(GuardConfig config, string exe, string qRule, string kind)
    {
        Process? process = null; long bytes = 0; int localPort = 0;
        try
        {
            using var client = MihomoClient.FromConfig(config);
            process = Process.Start(Info(exe, "stream", "7901", Large, "30"))!;
            process.OutputDataReceived += (_, e) => { var port = ParseLocalPort(e.Data); if (port is not null) Interlocked.Exchange(ref localPort, port.Value); try { using var doc = JsonDocument.Parse(e.Data ?? ""); if (doc.RootElement.TryGetProperty("bytes", out var n)) Interlocked.Exchange(ref bytes, n.GetInt64()); } catch { } };
            process.BeginOutputReadLine(); Thread.Sleep(3000);
            var before = Interlocked.Read(ref bytes); if (before == 0) return new("not-testable", "数据流未建立");
            if (kind == "kill") process.Kill(true);
            else if (kind == "quarantine") { if (!WriteRule(qRule, exe, ["Any"])) return new("not-testable", "无法写入隔离规则"); }
            else
            {
                using var connections = client.GetConnections();
                var port = Volatile.Read(ref localPort);
                var id = port > 0 ? FindProbeConnection(connections.RootElement, port, config.Mihomo.ProtectedListener.Name) : null;
                if (id is null || !client.CloseConnection(id)) return new("not-testable", "无法唯一识别探针连接");
            }
            Thread.Sleep(3000); var after = Interlocked.Read(ref bytes);
            return EvaluateStream(kind, before, after);
        }
        catch { return new("not-testable", "无法完成数据流测试"); }
        finally { if (process is not null) { try { if (!process.HasExited) process.Kill(true); process.WaitForExit(); } catch { } process.Dispose(); } if (kind == "quarantine") RemoveRules([qRule]); }
    }

    private static bool WriteRule(string name, string exe, IReadOnlyList<string> remote) => RunRules(new { mode = "add", name, exe, remote });
    private static bool RemoveRules(string[] names) => RunRules(new { mode = "remove", names });
    private static bool RunRules(object spec)
    {
        // Held open (no write / delete sharing) until PowerShell has exited (W43 A2).
        using var file = LockedTempFile.CreateJson("aeg-selftest-", spec);
        return ShellRunner.RunPowerShell(RuleScript, file.Path).Ok;
    }
    private const string RuleScript = """
param([string]$SpecPath)
$ErrorActionPreference = 'Stop'
$s = Get-Content $SpecPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($s.mode -eq 'add') {
    New-NetFirewallRule -Name $s.name -DisplayName $s.name -Group 'AiEgressGuard-SelfTest' -Direction Outbound -Action Block -Program $s.exe -Profile Any -Enabled True -RemoteAddress @($s.remote) | Out-Null
    # -Group and -DisplayName belong to different parameter sets of Get-NetFirewallRule: asking for both
    # fails outright ("Parameter set cannot be resolved", seen in the VM 2026-11-17). Look up by name, filter by group.
    $r = @(Get-NetFirewallRule -DisplayName $s.name -PolicyStore ActiveStore | Where-Object { $_.Group -eq 'AiEgressGuard-SelfTest' })
    if ($r.Count -ne 1) { throw 'rule not active' }
    $r = $r[0]
    $a = $r | Get-NetFirewallApplicationFilter
    $f = $r | Get-NetFirewallAddressFilter
    function norm($x) { $p = "$x".Trim().Split('-'); if ($p.Count -eq 2 -and $p[0] -ieq $p[1]) { return $p[0] }; return "$x".Trim() }
    if ("$($r.Enabled)" -ne 'True' -or "$($r.Direction)" -ne 'Outbound' -or "$($r.Action)" -ne 'Block' -or "$($a.Program)" -ne "$($s.exe)" -or (Compare-Object @($s.remote | ForEach-Object { norm $_ } | Sort-Object) @($f.RemoteAddress | ForEach-Object { norm $_ } | Sort-Object))) { throw 'rule mismatch' }
} else {
    foreach ($name in $s.names) { Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq 'AiEgressGuard-SelfTest' } | Remove-NetFirewallRule }
    foreach ($name in $s.names) { if (Get-NetFirewallRule -DisplayName $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq 'AiEgressGuard-SelfTest' }) { throw 'rule remains' } }
}
""";
}
