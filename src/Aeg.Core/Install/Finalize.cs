using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;
using System.Text.Json;
using System.Text.Json.Nodes;
using Aeg.Core.Monitor;

namespace Aeg.Core.Install;

public sealed record FinalizeResult(bool Ok, string Step, string Reason, bool RolledBack, bool RollbackSucceeded);

public sealed record FinalizeRuntime(IReadOnlyList<RuntimeListener> Listeners, GroupSnapshot? Protected,
    GroupSnapshot? Pinned, GroupSnapshot? Probe, bool SafeMode, IReadOnlyList<RuntimeRule> Rules,
    string? FindProcessMode, ScriptState Script);

public interface IFinalizeRuntime
{
    IDisposable Maintenance();
    bool Restart();
    FinalizeRuntime Read();
    EgressInfo? Observe(int port);
}

public interface IFinalizeFiles
{
    bool Exists(string path);
    byte[] Read(string path);
    void Write(string path, byte[] content);
    void Delete(string path);
}

public sealed class FinalizeFiles : IFinalizeFiles
{
    public bool Exists(string path) => File.Exists(path);
    public byte[] Read(string path) => File.ReadAllBytes(path);
    public void Delete(string path) => File.Delete(path);
    public void Write(string path, byte[] content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { stream.Write(content); stream.Flush(true); }
            File.Move(temporary, path, true);
        }
        finally { File.Delete(temporary); }
    }
}

public sealed class RealFinalizeRuntime(GuardConfig config) : IFinalizeRuntime
{
    public IDisposable Maintenance() => MaintenanceWindow.Begin("finalize", 120);
    public bool Restart() => ClashHost.For(config).Restart().Ok;
    public EgressInfo? Observe(int port) => EgressProbe.Observe(config.Egress, port, out _);
    public FinalizeRuntime Read()
    {
        using var client = MihomoClient.FromConfig(config);
        using var settings = client.GetJson("/configs");
        string? mode = settings.RootElement.TryGetProperty("find-process-mode", out var value) ? value.GetString() : null;
        return new(RuntimeListeners.TryLoad(config.Mihomo.RuntimeConfigPath),
            client.TryGetGroup(ClashProvisioner.ProtectedGroupName), client.TryGetGroup(ClashProvisioner.PinnedGroupName),
            client.TryGetGroup(ClashProvisioner.ProbeGroupName), client.TryGetGroup(ScriptRecovery.SafeGroup) is not null,
            client.GetRules(), mode, ClashHost.For(config).Inspect().ConfigState);
    }
}

public static class Finalize
{
    internal static bool ClosedPinned(FinalizeRuntime state) => state.Pinned?.Members.SequenceEqual(new[] { "REJECT" }) == true
        && state.Pinned.Now == "REJECT" && state.Protected?.Now is "REJECT" or ClashProvisioner.PinnedGroupName;
    internal static FinalizeRuntime ForClosedValidation(GuardConfig config, FinalizeRuntime state) => state with
    {
        Protected = state.Protected! with { Now = ClashProvisioner.PinnedGroupName },
        Pinned = new(new[] { config.Mihomo.PinnedEgress }, config.Mihomo.PinnedEgress)
    };
    public static string? ValidateRuntime(GuardConfig config, FinalizeRuntime state)
    {
        var b8Active = Monitor.HostRoutePolicy.IsB8Active(config);
        foreach (var (name, port, proxy) in new[] {
            (config.Mihomo.ProtectedListener.Name, 7901, ClashProvisioner.ProtectedGroupName),
            (config.Mihomo.ProbeListener.Name, 7902, ClashProvisioner.ProbeGroupName) })
            if (!state.Listeners.Any(l => l.Name == name && l.Port == port &&
                (config.Clash.Mode == "builtin"
                    ? BuiltinConfig.ListenerTargets(config, l, proxy)
                    : (port == 7901 && b8Active ? string.IsNullOrEmpty(l.Proxy) && string.IsNullOrEmpty(l.Rule) : l.Proxy == proxy)) &&
                l.Type.Equals("mixed", StringComparison.OrdinalIgnoreCase) && l.Listen is "127.0.0.1" or "::1" or "localhost"))
                return "listener-" + port;
        if (config.Mihomo.ToolsListener.Port != 7903 || !Preflight.ToolsListenerValid(
            state.Listeners.FirstOrDefault(l => l.Name == config.Mihomo.ToolsListener.Name), config.Mihomo.ToolsListener)) return "listener-7903";
        if (state.Protected is null || state.Pinned is null || !FinalizeChecks.ProtectedPath(state.Protected, state.Pinned,
            config.Mihomo.PinnedEgress, config.Mihomo.RejectName)) return "protected-path";
        if (state.SafeMode) return "safe-mode";
        if (config.Clash.Mode == "builtin")
        {
            if (!BuiltinConfig.RuntimeRulesMatch(config, state.Rules)) return "rules";
        }
        else
        {
            if (!ClaudeRejectRules.TryStripManagedPrefix(config, state.Rules, out var effectiveRules, out _)) return "b8-prefix";
            var expectedPatterns = BuiltinConfig.ProcessPatterns(config);
            if (!ClaudeRejectRules.EvaluateProcessRules(effectiveRules, expectedPatterns, config.Mihomo.RejectName, out _)) return "process-rules";
            if (!ClaudeRejectRules.Evaluate(effectiveRules, config.Dns.BlockedDomains(), config.Mihomo.RejectName, out _)) return "domain-rules";
            if (!ClaudeRejectRules.EvaluateCidrRejectRules(effectiveRules, config.Dns.EffectiveBlockedCidrs(), config.Mihomo.RejectName, out _)) return "cidr-rules";
            var b8Count = Monitor.HostRoutePolicy.ExpectedProtectedPrefixRules(config).Count;
            if (!Preflight.ToolsRuleValid(state.Rules, b8Count + BuiltinConfig.ProcessPatterns(config).Count + config.Dns.BlockedDomains().Count + config.Dns.EffectiveBlockedCidrs().Count,
                config.Mihomo.ToolsListener.Name)) return "in-name";
        }
        if (!string.Equals(state.FindProcessMode, "always", StringComparison.OrdinalIgnoreCase)) return "find-process-mode";
        if (Preflight.EvaluateEmptyFallback(state.Protected, state.Pinned, state.Probe, config.Mihomo.RejectName).Status != CheckStatus.Pass) return "PF-05";
        if (!FinalizeChecks.Script(state.Script, state.SafeMode, state.Protected is not null, true)) return "PF-28";
        return null;
    }

    public static void Verify(GuardConfig config, IFinalizeRuntime runtime, Action<string>? step = null)
    {
        step?.Invoke("validate");
        var failure = ValidateRuntime(config, runtime.Read());
        if (failure is not null) throw new IOException(failure);
        step?.Invoke("egress");
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var info = runtime.Observe(7901);
            var reason = "没能确认线路的出口，请重试";
            var verdict = info is null ? EgressVerdict.Unknown : FinalizeChecks.Egress(config.Egress, config.Mihomo.PinnedEgress, info, out reason);
            if (verdict == EgressVerdict.Allowed) return;
            if (verdict == EgressVerdict.Rejected || attempt == 2) throw new IOException(reason);
        }
    }

    public static FinalizeResult Run(GuardConfig config, string dataDir, IFinalizeRuntime runtime,
        Action<string>? progress = null, IFinalizeFiles? files = null, Func<IDisposable?>? acquireLock = null)
    {
        if (config.Clash.Mode == "builtin")
        {
            if (!CoreHost.HasLocalOwner(config)) return new(false, "owner", "请先打开 Aegis 主程序", false, false);
            var applied = new BuiltinTransaction().Apply(config, null, null, false);
            return new(applied.Ok, applied.Code, applied.Detail, applied.Code == "apply-rolled-back", applied.Code == "apply-rolled-back");
        }
        using var held = acquireLock is null ? ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs) : acquireLock();
        if (held is null) return new(false, "lock", "另一个操作正在进行，请稍后重试", false, false);
        if (config.SetupStage != "nodes-selected") return new(false, "stage", "请先回到上一步选好线路", false, false);
        files ??= new FinalizeFiles();
        var script = config.Clash.ScriptFile!;
        var backupDir = Path.Combine(dataDir, "clash-backup");
        var lastGood = Path.Combine(backupDir, "last-good.js");
        var manifest = Path.Combine(dataDir, "install-manifest.json");
        var changed = false;
        var step = "maintenance";
        var originals = new Dictionary<string, byte[]?>();
        IDisposable? maintenance = null;
        try
        {
            maintenance = runtime.Maintenance();
            step = "backup";
            var bootstrap = files.Read(Path.Combine(backupDir, "bootstrap-good.js"));
            foreach (var path in new[] { config.Path, manifest, lastGood }) originals[path] = files.Exists(path) ? files.Read(path) : null;
            files.Write(Path.Combine(backupDir, "finalize-original-" + Guid.NewGuid().ToString("N") + ".js"), files.Read(script));
            step = "write-script";
            changed = true;
            files.Write(script, System.Text.Encoding.UTF8.GetBytes(ClashProvisioner.BuildScript(config)));
            step = "restart";
            if (!runtime.Restart()) throw new IOException("重启 Verge 失败");
            Verify(config, runtime, value => step = value);
            step = "commit";
            var root = JsonNode.Parse(originals[config.Path] ?? throw new IOException("配置文件缺失"))!.AsObject();
            root.Remove("setupStage");
            var record = JsonNode.Parse(originals[manifest] ?? throw new IOException("安装清单缺失"))!.AsObject();
            var records = record["finalizations"] as JsonArray ?? new JsonArray();
            if (record["finalizations"] is null) record["finalizations"] = records;
            records.Add(new JsonObject { ["state"] = "committed", ["at"] = DateTimeOffset.UtcNow.ToString("O") });
            files.Write(lastGood, files.Read(script));
            files.Write(manifest, System.Text.Encoding.UTF8.GetBytes(record.ToJsonString()));
            files.Write(config.Path, System.Text.Encoding.UTF8.GetBytes(root.ToJsonString()));
            config.SetupStage = null;
            return new(true, "complete", "线路设置已写入并验证", false, false);
        }
        catch (Exception ex)
        {
            var restored = false;
            var reason = ex.Message;
            if (changed)
            {
                restored = true;
                // Keep the maintenance window open throughout recovery, too.
                try
                {
                    if (step == "commit")
                        foreach (var pair in originals)
                            if (pair.Value is null) files.Delete(pair.Key); else files.Write(pair.Key, pair.Value);
                    files.Write(script, files.Read(Path.Combine(backupDir, "bootstrap-good.js")));
                    restored = runtime.Restart();
                }
                catch (Exception rollback) { restored = false; reason += "; rollback: " + rollback.Message; }
                config.SetupStage = "nodes-selected";
                if (!restored) reason += "; 回滚失败";
            }
            progress?.Invoke(reason);
            return new(false, step, reason, changed, restored);
        }
        finally { maintenance?.Dispose(); }
    }
}

/// <summary>Pure checks shared by the final installation workflow and its tests.</summary>
public static class FinalizeChecks
{
    public static bool ProtectedPath(GroupSnapshot outer, GroupSnapshot inner, string pinned, string reject)
        => Preflight.EvaluateProtectedPath(outer, inner, ClashProvisioner.PinnedGroupName, pinned, reject).Status == CheckStatus.Pass;

    public static bool Script(ScriptState state, bool? safeGroup, bool? protectedGroup, bool listener)
        => Preflight.EvaluateScript(state, safeGroup, protectedGroup, listener).Status == CheckStatus.Pass;

    public static EgressVerdict Egress(EgressSection egress, string pinned, EgressInfo info, out string reason)
        => EgressPolicy.Judge(egress, pinned, info, out reason);
}
