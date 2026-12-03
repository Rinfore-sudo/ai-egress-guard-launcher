using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Aeg.Core.Clash;

namespace Aeg.Core.Install;

public sealed record NodeSelection(string Pinned, IReadOnlyList<string> Candidates, CandidateRule Rule,
    IReadOnlyList<string> Asns, IReadOnlyList<string> Countries, string Source, string Failover)
{
    public static NodeSelection FromConfig(GuardConfig config) => new(config.Mihomo.PinnedEgress,
        config.Mihomo.CandidateEgress.ToArray(), new() { Include = config.Mihomo.CandidateRule.Include.ToList(),
            RequireAll = config.Mihomo.CandidateRule.RequireAll.ToList(), Exclude = config.Mihomo.CandidateRule.Exclude.ToList() },
        config.Egress.AllowedAsns.ToArray(), config.Egress.AllowedCountries.ToArray(), config.Mihomo.CandidateSource, config.Mihomo.FailoverMode);

    public bool SameAs(NodeSelection other) => Pinned == other.Pinned && Candidates.SequenceEqual(other.Candidates) &&
        Rule.Include.SequenceEqual(other.Rule.Include) && Rule.RequireAll.SequenceEqual(other.Rule.RequireAll) && Rule.Exclude.SequenceEqual(other.Rule.Exclude) &&
        Asns.SequenceEqual(other.Asns) && Countries.SequenceEqual(other.Countries) && Source == other.Source && Failover == other.Failover;

    public void Apply(GuardConfig config)
    {
        config.Mihomo.PinnedEgress = Pinned; config.Mihomo.CandidateEgress = Candidates.ToList();
        config.Mihomo.CandidateRule = new() { Include = Rule.Include.ToList(), RequireAll = Rule.RequireAll.ToList(), Exclude = Rule.Exclude.ToList() };
        config.Mihomo.CandidateSource = Source; config.Mihomo.FailoverMode = Failover;
        config.Egress.AllowedAsns = Asns.ToList(); config.Egress.AllowedCountries = Countries.ToList();
    }

    public byte[] UpdateJson(byte[] original)
    {
        var root = JsonNode.Parse(original, null, new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })!.AsObject();
        GuardConfigStore.DedupeTopLevel(root, "timeZone");
        JsonObject Section(string key)
        {
            GuardConfigStore.DedupeTopLevel(root, key);
            var existing = root.Select(p => p.Key).FirstOrDefault(k => k.Equals(key, StringComparison.OrdinalIgnoreCase)) ?? key;
            if (root[existing] is not JsonObject section) root[existing] = section = new();
            // Nested keys retain the previous case-insensitive update behavior.
            section = JsonNode.Parse(section.ToJsonString(), new JsonNodeOptions { PropertyNameCaseInsensitive = true })!.AsObject();
            root[existing] = section; return section;
        }
        var mihomo = Section("mihomo"); var egress = Section("egress");
        mihomo["pinnedEgress"] = Pinned; mihomo["candidateEgress"] = JsonSerializer.SerializeToNode(Candidates);
        mihomo["candidateRule"] = JsonSerializer.SerializeToNode(Rule, GuardConfig.JsonOptions);
        mihomo["candidateSource"] = Source; mihomo["failoverMode"] = Failover;
        egress["allowedAsns"] = JsonSerializer.SerializeToNode(Asns); egress["allowedCountries"] = JsonSerializer.SerializeToNode(Countries);
        return Encoding.UTF8.GetBytes(root.ToJsonString(GuardConfig.JsonOptions));
    }
}

public sealed record ReselectionResult(bool Ok, bool Changed, bool RolledBack, string Detail);

public static class NodeReselection
{
    public static ReselectionResult Run(GuardConfig config, NodeSelection selected, string dataDir, IFinalizeRuntime runtime,
        IFinalizeFiles? files = null, Func<IDisposable?>? acquireLock = null,
        Action<int, IReadOnlyList<string>>? audit = null, NodeSelection? expected = null)
    {
        using var held = acquireLock is null ? ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs) : acquireLock();
        if (held is null) return new(false, false, false, "其他操作正在进行，稍后再试");
        var previous = NodeSelection.FromConfig(config);
        if (expected is not null && !previous.SameAs(expected)) return new(false, false, false, "当前节点策略已改变，请重新打开选择窗口");
        if (selected.SameAs(previous)) return new(true, false, false, "没有变化");
        if (selected.Candidates.Count == 0 || !selected.Candidates.Contains(selected.Pinned) || selected.Asns.Count == 0 || selected.Countries.Count == 0 ||
            selected.Countries.Any(c => !ClaudeRegions.Supports(c)) || selected.Source is not ("list" or "rule") || selected.Failover is not ("auto" or "fixed"))
            return new(false, false, false, "请选择合格节点并确认出口策略");
        if (config.Clash.Mode == "builtin")
        {
            if (!CoreHost.HasLocalOwner(config)) return new(false, false, false, "先打开启动器");
            var applied = new BuiltinTransaction().Apply(config, null, selected, false, expected ?? previous);
            return new(applied.Ok, applied.Ok, applied.Code == "apply-rolled-back", applied.Detail);
        }
        files ??= new FinalizeFiles();
        var script = config.Clash.ScriptFile;
        var lastGood = Path.Combine(dataDir, "clash-backup", "last-good.js");
        byte[]? oldConfig = null, oldGood = null;
        var changed = false;
        IDisposable? maintenance = null;
        try
        {
            if (string.IsNullOrWhiteSpace(script)) throw new IOException("找不到增强脚本");
            oldConfig = files.Read(config.Path); oldGood = files.Read(lastGood);
            if (ClashProvisioner.Classify(Encoding.UTF8.GetString(files.Read(script)), config) is not (ScriptState.Current or ScriptState.Stale))
                throw new IOException("增强脚本被手动修改或不属于 AEG，请先重新写入 Clash 配置");
            var updated = selected.UpdateJson(oldConfig);
            maintenance = runtime.Maintenance();
            files.Write(Path.Combine(dataDir, "config-backup", "reselect-" + Guid.NewGuid().ToString("N") + ".json"), oldConfig);
            changed = true;
            files.Write(config.Path, updated); selected.Apply(config);
            files.Write(script, Encoding.UTF8.GetBytes(ClashProvisioner.BuildScript(config)));
            if (!runtime.Restart()) throw new IOException("重启 Verge 失败");
            global::Aeg.Core.Install.Finalize.Verify(config, runtime);
            files.Write(lastGood, files.Read(script));
        }
        catch (Exception ex)
        {
            if (!changed) return new(false, false, false, ex.Message);
            // Keep maintenance active until all recovery writes and the recovery restart finish.
            previous.Apply(config);
            var errors = new List<string>();
            void Restore(string path, byte[] content) { try { files.Write(path, content); } catch (Exception failure) { errors.Add(failure.Message); } }
            Restore(config.Path, oldConfig!); Restore(lastGood, oldGood!); Restore(script!, oldGood!);
            try { if (!runtime.Restart()) errors.Add("恢复后重启失败"); } catch (Exception failure) { errors.Add(failure.Message); }
            return errors.Count == 0 ? new(false, false, true, "新选择未通过验证，已恢复原来的节点") :
                new(false, true, false, "新选择未通过验证，恢复失败：" + string.Join("；", errors));
        }
        finally { maintenance?.Dispose(); }
        audit?.Invoke(selected.Candidates.Count, selected.Countries);
        return new(true, true, false, "已更新节点并通过验证");
    }
}
