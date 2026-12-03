using System.Diagnostics;
using Aeg.Core.Mihomo;

namespace Aeg.Core.Clash;

/// <summary>
/// Restarts Clash Verge and waits for the protected surface to come back. This is the only
/// reliable way to make Verge regenerate its runtime config from the enhancement script
/// (W0-verified: editing files then PUT /configs only re-reads the stale generated file).
///
/// This method opens a cross-process maintenance window itself (MaintenanceWindow), so every
/// caller — CLI provision, launcher buttons, an elevated aeg.exe — is covered without having to
/// remember to do it, and any running monitor degrades rather than quarantining Claude during
/// the restart. The window closes when the restart finishes, or expires on its own if this
/// process dies mid-restart.
/// </summary>
public static class ClashManager
{
    public sealed record RestartResult(bool Ok, string Detail);

    public static IDictionary<string, string> BuildVergeEnvironment(
        IDictionary<string, string> current, IDictionary<string, string> machine, IDictionary<string, string> user)
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in current) env[pair.Key] = pair.Value;
        var keys = new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY" };
        foreach (var key in keys) env.Remove(key);
        foreach (var source in new[] { machine, user })
            foreach (var pair in source)
                if (keys.Contains(pair.Key, StringComparer.OrdinalIgnoreCase)) env[pair.Key] = pair.Value;
        return env;
    }

    private static IDictionary<string, string> EnvironmentAt(EnvironmentVariableTarget target)
        => Environment.GetEnvironmentVariables(target).Cast<System.Collections.DictionaryEntry>()
            .ToDictionary(e => (string)e.Key, e => e.Value?.ToString() ?? "", StringComparer.OrdinalIgnoreCase);

    /// <summary>Restarts Clash Verge and waits for the controller pipe, listener and DNS port.</summary>
    public static RestartResult Restart(GuardConfig config, int readyTimeoutSec = 30, bool expectProtected = true)
    {
        var vergeExe = config.Clash.VergeExe;
        if (string.IsNullOrWhiteSpace(vergeExe) || !File.Exists(vergeExe))
            return new RestartResult(false, $"找不到 Clash Verge 主程序: {vergeExe}");

        // Stop (~3s) + wait for ready + finalize, with headroom; capped by MaintenanceWindow.
        var audit = new AuditLog(AuditLog.UserDataDir());
        // Fully qualified: a bare "Monitor" could be read as System.Threading.Monitor.
        using var maintenance = Aeg.Core.Monitor.MaintenanceWindow.Begin(
            "restart Clash Verge", readyTimeoutSec + 30, audit);

        // What "fresh" means for this restart: a core process that did not exist before, and a
        // runtime config Verge wrote after this point.
        var oldCores = CorePids();
        var runtimeBefore = RuntimeConfigTime(config);

        StopAllClashProcesses();

        try
        {
            var env = BuildVergeEnvironment(EnvironmentAt(EnvironmentVariableTarget.Process),
                EnvironmentAt(EnvironmentVariableTarget.Machine), EnvironmentAt(EnvironmentVariableTarget.User));
            var started = Win.ProcessStarter.Start(vergeExe, "", Path.GetDirectoryName(vergeExe) ?? "", env);
            if (started.ErrorCode != 0) return new RestartResult(false, $"启动 Clash Verge 失败，错误码 {started.ErrorCode}");
        }
        catch (Exception ex)
        {
            return new RestartResult(false, "启动 Clash Verge 失败: " + ex.GetType().Name + ": " + ex.Message);
        }

        var ready = WaitForReady(config, readyTimeoutSec, oldCores, runtimeBefore, expectProtected);
        if (!ready.Ok) return ready;
        if (!expectProtected) return ready;

        // After the core is back, force the two invariants a stale restart can break:
        // rule mode (a prior global mode would bypass every REJECT rule) and the protected
        // group selection (a fresh group defaults to its first member, which could be REJECT).
        var finalize = FinalizeRuntime(config);
        if (!finalize.Ok) return finalize;

        return ready with { Detail = ready.Detail + "；" + finalize.Detail };
    }

    /// <summary>
    /// Sets mode=rule and reselects the protected group to the pinned selector. Both are part of
    /// the provision contract (PLAN-v2 3.2 step 6); a restart alone leaves mode and selection at
    /// whatever the GUI restored, which W2 proved can silently bypass the guard.
    /// </summary>
    public static RestartResult FinalizeRuntime(GuardConfig config)
    {
        var errors = new List<string>();
        string? routeProblem = null;
        // W43 B8: an isolation made in Verge mode is only a REJECT selection, which this method used
        // to overwrite after every restart (failover, repair, new-address rules ...). The marker
        // written when isolating is checked first, as the builtin core does with IsQuarantined().
        var quarantined = IsVergeQuarantined();
        var protectedTarget = ProtectedTargetAfterRestart(quarantined, config.Mihomo.RejectName);
        try
        {
            using var transport = TransportFactory.Create(config);
            var client = new MihomoClient(transport);

            if (!ModePolicy.Change(config, client, new AuditLog(AuditLog.UserDataDir()), "FinalizeRuntime")) errors.Add("切换 rule 模式失败");
            // The protected group must point at the single-node selector, NOT at the node name:
            // the group's members are {AEG-PINNED-EGRESS, REJECT}. Selecting the node name would
            // fail because it isn't a member (W2 hit exactly this).
            if (!client.SelectProxy(config.Mihomo.ProtectedGroup, protectedTarget)
                || quarantined && client.GetGroupNow(config.Mihomo.ProtectedGroup) != protectedTarget)
                errors.Add(quarantined ? "隔离中，但保护组没能保持拒绝" : "切回固定出口失败");
            var inner = client.TryGetGroup(ClashProvisioner.PinnedGroupName);
            if (inner is null) errors.Add("固定出口组不存在");
            else
            {
                var choice = ChoosePinnedSelection(inner.Members, inner.Now, config.Mihomo.PinnedEgress, config.Mihomo.RejectName);
                if (choice.ShouldSelect && (!client.SelectProxy(ClashProvisioner.PinnedGroupName, choice.Selection) ||
                    client.GetGroupNow(ClashProvisioner.PinnedGroupName) != choice.Selection)) errors.Add("固定出口选择失败");
                else if (!PersistVergeSelection(config, out var notWritten, (config.Mihomo.ProtectedGroup, protectedTarget),
                    (ClashProvisioner.PinnedGroupName, choice.Selection))) errors.Add("保存固定出口选择失败" + (notWritten is null ? "" : "（" + notWritten + "）"));
            }
            routeProblem = GeneralRoute.ReapplyAfterRestart(config, client);
        }
        catch (Exception ex)
        {
            errors.Add("运行时定稿异常: " + ex.GetType().Name);
        }

        return errors.Count == 0
            ? new RestartResult(true, (quarantined ? "已切回 rule 模式；仍在隔离中，Claude 保持断网" : "已切回 rule 模式并恢复固定出口")
                + (routeProblem is null ? "" : "；" + routeProblem))
            : new RestartResult(false, string.Join("；", errors));
    }

    /// <summary>Pure (unit-tested): what the protected group gets after a Verge restart.</summary>
    public static string ProtectedTargetAfterRestart(bool quarantined, string reject = "REJECT")
        => quarantined ? reject : ClashProvisioner.PinnedGroupName;

    // ---- Verge-mode isolation marker (W43 B8) -------------------------------------------------
    // The builtin core keeps its isolation in core\state.json. Verge mode had nothing on disk: the
    // REJECT selection alone, which Verge restores but every restart path here re-pinned, and which
    // a stale REJECT from a test looks exactly like. Set when isolating, cleared only by the
    // explicit release (recheck/repair, reset). Unreadable counts as isolated, as in the builtin core.

    public sealed record VergeQuarantineState(bool Quarantined);

    internal static string? VergeQuarantineDirectoryOverride;

    public static string VergeQuarantinePath(string dataDir) => Path.Combine(dataDir, "verge-quarantine.json");

    public static bool IsVergeQuarantined() => ReadVergeQuarantined(VergeQuarantineDirectoryOverride ?? AuditLog.UserDataDir());

    internal static bool ReadVergeQuarantined(string dataDir)
    {
        try
        {
            var path = VergeQuarantinePath(dataDir);
            return File.Exists(path)
                && System.Text.Json.JsonSerializer.Deserialize<VergeQuarantineState>(File.ReadAllBytes(path))?.Quarantined != false;
        }
        catch { return true; }
    }

    public static void SetVergeQuarantined(bool quarantined) => WriteVergeQuarantined(VergeQuarantineDirectoryOverride ?? AuditLog.UserDataDir(), quarantined);

    internal static void WriteVergeQuarantined(string dataDir, bool quarantined)
    {
        Directory.CreateDirectory(dataDir);
        var path = VergeQuarantinePath(dataDir);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new VergeQuarantineState(quarantined)));
        File.Move(tmp, path, overwrite: true);
    }

    public static (bool ShouldSelect, string Selection) ChoosePinnedSelection(IReadOnlyList<string> members, string? now, string pinned, string reject = "REJECT")
    {
        var selection = members.Contains(pinned) ? pinned : reject;
        return (now != selection, selection);
    }

    // [ \t] not \s: \s would eat the line break and glue the next key onto this line.
    private static readonly System.Text.RegularExpressions.Regex ModeLine =
        new(@"^mode:[ \t]*\S+[ \t]*(?=\r?$)", System.Text.RegularExpressions.RegexOptions.Multiline);

    /// <summary>Pure text edit (unit-tested): sets the top-level mode key, appending it when absent.</summary>
    public static string WithMode(string yaml, string mode)
        => ModeLine.IsMatch(yaml)
            ? ModeLine.Replace(yaml, "mode: " + mode, 1)
            : yaml.TrimEnd('\r', '\n') + Environment.NewLine + "mode: " + mode + Environment.NewLine;

    /// <summary>
    /// Switching mode through the controller changes the running core only. Clash Verge keeps its
    /// own copy in &lt;vergeDir&gt;/config.yaml and restores it on the next start (seen in W6
    /// acceptance: the core was back in rule mode while Verge still showed and stored "global").
    /// Write Verge's copy too, so a reboot does not bring the bypassing mode back. Verge's open
    /// window does not refresh from the file; the caller tells the user.
    /// </summary>
    public static bool PersistVergeMode(GuardConfig config, string mode)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(config.Clash.VergeDir)) return false;
            var path = Path.Combine(config.Clash.VergeDir, "config.yaml");
            if (!File.Exists(path)) return false;
            var text = File.ReadAllText(path);
            var updated = WithMode(text, mode);
            if (updated == text) return true;
            var tmp = path + ".aeg-tmp";
            File.WriteAllText(tmp, updated, new System.Text.UTF8Encoding(false));
            File.Move(tmp, path, overwrite: true);
            return true;
        }
        catch { return false; }
    }

    /// <summary>
    /// Pure text edit (unit-tested) of Verge's profiles.yaml: in the item whose uid is
    /// <paramref name="currentUid"/>, set selected[name == group].now = value (append the entry,
    /// or the whole selected list, when missing). Everything else is left byte-for-byte.
    /// Layout Verge writes: items at column 0 ("- uid: x"), item keys at 2 spaces, selected
    /// entries "  - name: g" with "    now: n".
    /// </summary>
    public static string WithSelection(string yaml, string currentUid, string group, string value)
        => TryWithSelection(yaml, currentUid, group, value, out var updated, out _) ? updated : yaml;

    /// <summary>
    /// <see cref="WithSelection"/>, refusing values that cannot be written as one plain YAML line:
    /// group and node names come from the subscription, and a line break in one would add keys of
    /// its own to Verge's file. On refusal <paramref name="updated"/> is the input, unchanged.
    /// </summary>
    public static bool TryWithSelection(string yaml, string currentUid, string group, string value, out string updated, out string? reason)
    {
        updated = yaml;
        reason = UnsafeYamlValue(group, "代理组名") ?? UnsafeYamlValue(value, "选择的节点名");
        if (reason is not null) return false;
        updated = WithSelectionCore(yaml, currentUid, group, value);
        return true;
    }

    /// <summary>Why a value cannot be written back to Verge's file, or null when it can.</summary>
    public static string? UnsafeYamlValue(string? value, string what)
    {
        if (value is null) return what + "为空";
        // Control characters (line breaks, tabs, NUL, C1 such as U+0085) and the characters YAML
        // also treats as line breaks or as a byte-order mark.
        foreach (var c in value)
            if (char.IsControl(c) || c is '\u2028' or '\u2029' or '\uFEFF')
                return what + "里有换行或控制字符，没有写入 Clash Verge 的设置";
        return null;
    }

    private static string WithSelectionCore(string yaml, string currentUid, string group, string value)
    {
        var nl = yaml.Contains("\r\n") ? "\r\n" : "\n";
        var lines = yaml.Split('\n').Select(l => l.TrimEnd('\r')).ToList();

        int start = lines.FindIndex(l => l.StartsWith("- uid:", StringComparison.Ordinal) && Unquote(l[6..]) == currentUid);
        if (start < 0) return yaml;
        var end = start + 1;
        while (end < lines.Count && (lines[end].StartsWith("  ", StringComparison.Ordinal) || lines[end].Length == 0)
               && !lines[end].StartsWith("- ", StringComparison.Ordinal))
            end++;
        while (end > start + 1 && lines[end - 1].Length == 0) end--; // keep trailing blank lines outside

        var entry = new[] { "  - name: " + YamlScalar(group), "    now: " + YamlScalar(value) };
        var sel = lines.FindIndex(start, end - start, l => l == "  selected:");
        if (sel < 0)
        {
            lines.InsertRange(end, new[] { "  selected:" }.Concat(entry));
        }
        else
        {
            var i = sel + 1;
            var found = false;
            while (i < end && (lines[i].StartsWith("  - ", StringComparison.Ordinal) || lines[i].StartsWith("    ", StringComparison.Ordinal)))
            {
                if (lines[i].StartsWith("  - name:", StringComparison.Ordinal) && Unquote(lines[i][9..]) == group)
                {
                    if (i + 1 < end && lines[i + 1].StartsWith("    now:", StringComparison.Ordinal)) lines[i + 1] = entry[1];
                    else lines.Insert(i + 1, entry[1]);
                    found = true;
                    break;
                }
                i++;
            }
            if (!found) lines.InsertRange(i, entry);
        }
        return string.Join(nl, lines);
    }

    /// <summary>Reads back one scalar the way <see cref="YamlScalar"/> (or Verge) wrote it. Internal for tests.</summary>
    internal static string Unquote(string v)
    {
        v = v.Trim();
        if (v.Length >= 2 && v[0] == '\'' && v[^1] == '\'') return v[1..^1].Replace("''", "'");
        if (v.Length >= 2 && v[0] == '"' && v[^1] == '"') return UnescapeDoubleQuoted(v[1..^1]);
        // A plain scalar ends at " #" (a comment); YamlScalar quotes any value containing it.
        var comment = v.IndexOf(" #", StringComparison.Ordinal);
        return comment >= 0 ? v[..comment].TrimEnd() : v;
    }

    private static string UnescapeDoubleQuoted(string s)
    {
        var sb = new System.Text.StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] != '\\' || i + 1 >= s.Length) { sb.Append(s[i]); continue; }
            var e = s[++i];
            var hex = e switch { 'x' => 2, 'u' => 4, 'U' => 8, _ => 0 };
            if (hex > 0 && i + hex < s.Length
                && int.TryParse(s.AsSpan(i + 1, hex), System.Globalization.NumberStyles.AllowHexSpecifier, null, out var code)
                && code is >= 0 and <= 0x10FFFF)
            {
                sb.Append(char.ConvertFromUtf32(code is >= 0xD800 and <= 0xDFFF ? 0xFFFD : code));
                i += hex;
                continue;
            }
            sb.Append(e switch
            {
                '0' => "\0", 'a' => "\a", 'b' => "\b", 't' => "\t", 'n' => "\n", 'v' => "\v", 'f' => "\f", 'r' => "\r",
                'e' => "\u001B", ' ' => " ", '"' => "\"", '/' => "/", '\\' => "\\", 'N' => "\u0085", '_' => "\u00A0",
                'L' => "\u2028", 'P' => "\u2029", _ => "\\" + e
            });
        }
        return sb.ToString();
    }

    // Values YAML would read as something other than this text when left plain: booleans and
    // nulls of YAML 1.1 and 1.2, numbers (also .5, +1, 0x1f, 1:30, 2026-01-01), infinities and NaN.
    private static readonly System.Text.RegularExpressions.Regex NonStringPlain = new(
        @"\A(?:y|yes|n|no|true|false|on|off|null|~|[-+]?\.?[0-9].*|[-+]?\.inf|\.nan)\z",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant
        | System.Text.RegularExpressions.RegexOptions.Singleline);

    /// <summary>One single-line YAML scalar. Callers check <see cref="UnsafeYamlValue"/> first. Internal for tests.</summary>
    internal static string YamlScalar(string v)
        => v.Length == 0 || "!&*-?{}[],#|>@`\"'%: ".Contains(v[0]) || v.Contains(": ") || v.Contains(" #") || v.EndsWith(':')
           || v.EndsWith(' ') || NonStringPlain.IsMatch(v)
            ? "'" + v.Replace("'", "''") + "'"
            : v;

    /// <summary>
    /// Like the mode, Verge keeps its own copy of each group's selection (profiles.yaml) and
    /// re-applies it on start. A selection made through the controller is lost on the next start
    /// (seen in W7 acceptance: Verge brought back a REJECT chosen during the W6 test, and a stale
    /// node for the pinned group). Write ours back so a reboot starts from the pinned exit.
    /// A value that cannot be written safely leaves the whole file untouched; the reason is logged.
    /// </summary>
    public static bool PersistVergeSelection(GuardConfig config, params (string Group, string Now)[] selections)
    {
        if (PersistVergeSelection(config, out var reason, selections)) return true;
        if (reason is not null)
            try { new AuditLog(AuditLog.UserDataDir()).Write("verge_selection_not_written", new { reason }); } catch { }
        return false;
    }

    /// <summary><see cref="PersistVergeSelection(GuardConfig, ValueTuple{string, string}[])"/> with the reason a value was refused.</summary>
    public static bool PersistVergeSelection(GuardConfig config, out string? reason, params (string Group, string Now)[] selections)
    {
        reason = null;
        try
        {
            if (string.IsNullOrWhiteSpace(config.Clash.VergeDir)) return false;
            var path = Path.Combine(config.Clash.VergeDir, "profiles.yaml");
            if (!File.Exists(path)) return false;
            var text = File.ReadAllText(path);
            var cur = System.Text.RegularExpressions.Regex.Match(text, @"^current:[ \t]*(.+?)[ \t]*\r?$", System.Text.RegularExpressions.RegexOptions.Multiline);
            if (!cur.Success) return false;
            var uid = Unquote(cur.Groups[1].Value);
            var updated = text;
            foreach (var (group, now) in selections)
                if (!TryWithSelection(updated, uid, group, now, out updated, out reason)) return false;
            if (updated == text) return true;
            var tmp = path + ".aeg-tmp";
            File.WriteAllText(tmp, updated, new System.Text.UTF8Encoding(false));
            File.Move(tmp, path, overwrite: true);
            return true;
        }
        catch { return false; }
    }

    /// <summary>The two selections the guard depends on: protected → pinned group → pinned node.</summary>
    public static bool PersistPinnedSelection(GuardConfig config)
        => PersistVergeSelection(config,
            (config.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName),
            (ClashProvisioner.PinnedGroupName, config.Mihomo.PinnedEgress));

    public const string ServiceName = "clash_verge_service";

    /// <summary>
    /// Stops the GUI and the core, but NOT clash-verge-service. W2 killed the service too, because
    /// it restarted the core with the old config before the GUI regenerated it; but a killed
    /// service cannot be restarted without admin, so Verge fell back to sidecar mode and warned
    /// on every restart (W7 acceptance). The old-config race is now handled in WaitForReady
    /// instead (a fresh core and a freshly written runtime config are both required). A core
    /// owned by the service may refuse to die from a normal user; Verge restarts it on start.
    /// GetProcessesByName is exact, so "clash-verge" does not match "clash-verge-service".
    /// </summary>
    public static void StopAllClashProcesses()
    {
        foreach (var name in new[] { "clash-verge", "verge-mihomo" })
        {
            foreach (var p in Process.GetProcessesByName(name))
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                finally { p.Dispose(); }
            }
        }
        Thread.Sleep(2500);
    }

    private static HashSet<int> CorePids()
    {
        var set = new HashSet<int>();
        foreach (var p in Process.GetProcessesByName("verge-mihomo"))
        {
            set.Add(p.Id);
            p.Dispose();
        }
        return set;
    }

    private static DateTime? RuntimeConfigTime(GuardConfig config)
    {
        var path = config.Mihomo.RuntimeConfigPath;
        try { return !string.IsNullOrWhiteSpace(path) && File.Exists(path) ? File.GetLastWriteTimeUtc(path) : null; }
        catch { return null; }
    }

    /// <summary>
    /// Pure readiness rule (unit-tested). Ready means the core that answers is not the one from
    /// before the restart and Verge has rewritten the runtime config since; otherwise a surviving
    /// old core (e.g. kept alive by the service) could be mistaken for the new one.
    /// </summary>
    public static bool IsFresh(IReadOnlySet<int> oldCores, IEnumerable<int> nowCores, DateTime? runtimeBefore, DateTime? runtimeNow)
    {
        var newCore = nowCores.Any(id => !oldCores.Contains(id));
        var rewritten = runtimeBefore is null ? runtimeNow is not null : runtimeNow > runtimeBefore;
        return newCore && rewritten;
    }

    /// <summary>
    /// Polls until a fresh core answers /version and the listener is up, then confirms once more
    /// a second later: in service mode Verge may restart the core again right after regenerating.
    /// </summary>
    public static RestartResult WaitForReady(GuardConfig config, int readyTimeoutSec,
        IReadOnlySet<int>? oldCores = null, DateTime? runtimeBefore = null, bool expectProtected = true)
    {
        var listenerPort = config.Mihomo.ProtectedListener.Port;
        var deadline = DateTime.Now.AddSeconds(readyTimeoutSec);
        oldCores ??= new HashSet<int>();

        bool UpNow(out string? pipe)
        {
            pipe = null;
            if (oldCores.Count > 0 || runtimeBefore is not null)
            {
                if (!IsFresh(oldCores, CorePids(), runtimeBefore, RuntimeConfigTime(config))) return false;
            }
            pipe = TryGetVersionOverPipe(config);
            return pipe is not null && (!expectProtected || IsPortListening(listenerPort));
        }

        while (DateTime.Now < deadline)
        {
            if (UpNow(out var pipe))
            {
                Thread.Sleep(1000);
                if (UpNow(out _))
                    return new RestartResult(true, $"核心就绪（{pipe}，端口 {listenerPort} 已监听）");
            }
            Thread.Sleep(500);
        }

        return new RestartResult(false,
            $"等待 {readyTimeoutSec}s 后核心仍未就绪（需要新的内核进程、重新生成的运行配置、控制器应答和端口 {listenerPort} 监听）");
    }

    /// <summary>Starts Verge's Windows service (needs admin; run through elevated aeg.exe).</summary>
    public static RestartResult StartService()
    {
        try
        {
            using var sc = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = "start " + ServiceName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true
            })!;
            sc.StandardOutput.ReadToEnd(); // drain, or a full pipe could block sc
            sc.WaitForExit(15000);
            // 1056 = already running
            return sc.ExitCode is 0 or 1056
                ? new RestartResult(true, "Clash Verge 服务已在运行")
                : new RestartResult(false, $"启动服务失败（sc 退出码 {sc.ExitCode}）");
        }
        catch (Exception ex)
        {
            return new RestartResult(false, "启动服务失败: " + ex.GetType().Name);
        }
    }

    private static string? TryGetVersionOverPipe(GuardConfig config)
    {
        try
        {
            using var transport = TransportFactory.Create(config);
            var client = new MihomoClient(transport);
            var version = client.TryGetVersion();
            return version is null ? null : transport.Description;
        }
        catch { return null; }
    }

    private static bool IsPortListening(int port)
    {
        try
        {
            return System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties()
                .GetActiveTcpListeners().Any(endpoint => endpoint.Port == port);
        }
        catch { return false; }
    }
}
