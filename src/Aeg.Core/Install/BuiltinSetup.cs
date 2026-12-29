using System.Text.Json;
using Aeg.Core.Clash;
using Aeg.Core.Probe;

namespace Aeg.Core.Install;

public sealed record DraftImportResult(bool Ok, int NodeCount, string Message);

public static class BuiltinSetup
{
    /// <summary>无感迁移旧版 aeg-mihomo.exe 至中性文件名 aeg-netcore.exe，避免升级首启误触发重装闭门隔离。</summary>
    public static void MigrateLegacyCoreBinary(string dataDir)
    {
        try
        {
            var paths = BuiltinPaths.For(dataDir);
            if (File.Exists(paths.Exe) || !File.Exists(paths.LegacyExe)) return;
            if (!CoreRelease.Verify(paths.LegacyExe, CoreRelease.Expected)) return;
            var staging = paths.Exe + ".mig-" + Guid.NewGuid().ToString("N");
            try
            {
                File.Copy(paths.LegacyExe, staging, overwrite: true);
                if (!CoreRelease.Verify(staging, CoreRelease.Expected)) return;
                File.Move(staging, paths.Exe, overwrite: false);
            }
            catch (IOException) when (File.Exists(paths.Exe)) { }
            finally { try { if (File.Exists(staging)) File.Delete(staging); } catch { } }
            try { File.Delete(paths.LegacyExe); } catch { }
        }
        catch { }
    }

    public static bool NeedsCoreReinstall(GuardConfig config, string dataDir)
    {
        if (config.Clash.Mode != "builtin") return false;
        if (File.Exists(BuiltinPaths.For(dataDir).LegacyExe)) MigrateLegacyCoreBinary(dataDir);
        var paths = BuiltinPaths.For(dataDir);
        return (!CoreRelease.Verify(paths.Exe, CoreRelease.Expected) && !CoreRelease.Verify(paths.LegacyExe, CoreRelease.Expected))
            || !File.Exists(paths.Config);
    }

    // Reuse the normal generation transaction: it installs the packaged core, builds the
    // runtime from the saved subscription and config, and starts with the gate closed.
    public static HostResult RestoreCore(GuardConfig config, string dataDir, BuiltinTransaction? transaction = null)
    {
        if (!NeedsCoreReinstall(config, dataDir)) return HostResult.Success();
        using (var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs) ?? throw new IOException("其他操作正在进行"))
            CoreHost.WriteQuarantined(dataDir, true);
        RestoreSubscription(dataDir);
        return (transaction ?? new BuiltinTransaction()).Apply(config, null, null, false);
    }

    internal static void PreserveSubscription(string dataDir)
    {
        var paths = BuiltinPaths.For(dataDir);
        var files = new FinalizeFiles();
        new SubscriptionFiles().SecureDirectory(Path.Combine(dataDir, "reinstall"));
        foreach (var source in new[] { paths.Subscription, paths.EncryptedSubscription })
            if (File.Exists(source)) files.Write(Path.Combine(dataDir, "reinstall", Path.GetFileName(source)), File.ReadAllBytes(source));
    }

    public static void RestoreSubscription(string dataDir)
    {
        var paths = BuiltinPaths.For(dataDir);
        foreach (var target in new[] { paths.Subscription, paths.EncryptedSubscription })
        {
            var source = Path.Combine(dataDir, "reinstall", Path.GetFileName(target));
            if (!File.Exists(target) && File.Exists(source)) new FinalizeFiles().Write(target, File.ReadAllBytes(source));
        }
    }

    public const string Scope = "仅保护从启动器启动、已纳入路径保护的 Claude Desktop、原生 Code 和专用浏览器。要求检查通过且启动器持续运行；外部代理、普通浏览器、任意子进程和外部 TUN 不受强制约束。";
    public static string SelectMode(GuardConfig? existing, bool advancedVerge = false)
        => existing?.Clash.Mode ?? (advancedVerge ? "verge" : "builtin");
    public static GuardConfig CreateDraft(string configPath, string dataDir)
    {
        if (File.Exists(configPath)) throw new IOException("已有配置，请恢复现有向导");
        var config = Bootstrap.CreateBuiltinDraft(configPath);
        config.Mihomo.RuntimeConfigPath = BuiltinPaths.For(dataDir).Config;
        config.ProtectionIncomplete = true;
        config.ProtectedApps.Add(new() { Id = "browser", Kind = "dedicated-browser" });
        new SubscriptionFiles().SecureDataRoot(dataDir);
        Save(config);
        return config;
    }
    public static void Save(GuardConfig config) => new FinalizeFiles().Write(config.Path,
        JsonSerializer.SerializeToUtf8Bytes(config, GuardConfig.JsonOptions));
    public static void AcceptScope(GuardConfig config, bool accepted)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs) ?? throw new IOException("其他操作正在进行");
        var disk = GuardConfig.Load(config.Path);
        disk.BuiltinScopeAccepted = accepted;
        Save(disk); config.BuiltinScopeAccepted = accepted;
    }
    public static GuardConfig? Resume(string dataDir)
    {
        try
        {
            var config = GuardConfig.Load(Path.Combine(dataDir, "guard.config.json"));
            return config.Clash.Mode == "builtin" && config.SetupStage is "bootstrap" or "nodes-selected" ? config : null;
        }
        catch { return null; }
    }
    public static FinalizeResult Finalize(GuardConfig config) => Finalize(config,
        () => global::Aeg.Core.Install.Finalize.Run(config, Path.GetDirectoryName(config.Path)!, new RealFinalizeRuntime(config)),
        () => BuiltinDns.ValidateBeforeNrpt(config, DnsEndpoint.Parse(config.Dns.MihomoDnsListen).Address).Ok);
    internal static FinalizeResult Finalize(GuardConfig config, Func<FinalizeResult> apply, Func<bool> dns)
    {
        if (!config.BuiltinScopeAccepted) return new(false, "scope", "请先确认保护范围", false, false);
        if (config.SetupStage is not (null or "nodes-selected")) return new(false, "stage", "请先确认节点", false, false);
        var result = apply();
        if (!result.Ok) return result;
        return dns() ? result : new(false, "dns", "域名保护没有通过实测，保护还没开好，请点「重试」", false, false);
    }
    public static bool CanLaunch(GuardConfig config) => config.Clash.Mode != "builtin"
        || config.BuiltinScopeAccepted && !config.ProtectionIncomplete && config.SetupStage is null;
    public static bool CanLaunchWeb(GuardConfig config, bool browserInstalled) => CanLaunch(config) && browserInstalled;
    public static ReselectionResult SaveSelection(GuardConfig config, NodeSelection expected,
        Action saveDraft, Func<ReselectionResult> reselect)
    {
        // Once the first transaction committed, every selection must preserve its rollback snapshot.
        if (config.SetupStage is null) return reselect();
        if (config.SetupStage is not ("bootstrap" or "nodes-selected"))
            return new(false, false, false, "安装阶段无效，请重新打开向导");
        if (!NodeSelection.FromConfig(config).SameAs(expected))
            return new(false, false, false, "当前节点策略已改变，请重新打开选择页面");
        saveDraft();
        return new(true, true, false, "节点草稿已保存");
    }
    public static bool ShowExternalControls(GuardConfig config) => config.Clash.Mode != "builtin";
    public static string DelayGroup(GuardConfig config) => config.Clash.Mode == "builtin"
        ? ClashProvisioner.ToolsGroupName : ClashProvisioner.GeneralGroupName;

    public static DraftImportResult ImportDraftSubscription(GuardConfig config, string dataDir, SubscriptionNodes nodes, Uri? subscriptionUrl)
        => ImportDraftSubscription(config, dataDir, nodes, subscriptionUrl, bytes => System.Security.Cryptography.ProtectedData.Protect(
            bytes, null, System.Security.Cryptography.DataProtectionScope.CurrentUser));

    internal static DraftImportResult ImportDraftSubscription(GuardConfig config, string dataDir, SubscriptionNodes nodes,
        Uri? subscriptionUrl, Func<byte[], byte[]> protect)
    {
        SubscriptionDownload? staged = null;
        try
        {
            staged = new SubscriptionStore().Stage(dataDir, nodes, CancellationToken.None);
            var encrypted = subscriptionUrl is null ? null : protect(System.Text.Encoding.UTF8.GetBytes(subscriptionUrl.AbsoluteUri));
            return WriteDraftSubscription(config, dataDir, staged, encrypted);
        }
        catch { return new(false, 0, "保存线路失败，原来的设置没有改动"); }
        finally { if (staged is not null) DeleteDraftStaging(staged); }
    }

    public static async Task<DraftImportResult> ImportDraftFromUrlAsync(GuardConfig config, string dataDir, Uri url, CancellationToken token)
    {
        SubscriptionDownload? staged = null;
        try
        {
            staged = await BuiltinSubscription.StageAsync(url, config, token).ConfigureAwait(false);
            var encrypted = File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(staged.StagedPath)!, "subscription.dat"));
            return WriteDraftSubscription(config, dataDir, staged, encrypted);
        }
        catch (SubscriptionEmptyException ex) { return new(false, 0, ex.Message); }
        catch (SubscriptionDownloadException ex) { return new(false, 0, ex.Rejected ? ex.Message : "订阅下载失败，请检查链接是否正确、能否在原代理软件里更新"); }
        catch (InvalidDataException ex) { return new(false, 0, ex.Message); }
        catch (OperationCanceledException) { return new(false, 0, "已取消"); }
        catch { return new(false, 0, "保存线路失败，原来的设置没有改动"); }
        finally { if (staged is not null) DeleteDraftStaging(staged); }
    }

    public static DraftImportResult ImportDraftFromFile(GuardConfig config, string dataDir, string yamlPath)
    {
        try
        {
            using var stream = new FileStream(yamlPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > 16 * 1024 * 1024) throw new InvalidDataException("订阅格式无效或文件过大");
            using var reader = new StreamReader(stream, new System.Text.UTF8Encoding(false, true));
            return ImportDraftSubscription(config, dataDir, ClashSubscription.Parse(reader.ReadToEnd()), null);
        }
        catch (SubscriptionEmptyException ex) { return new(false, 0, ex.Message); }
        catch (InvalidDataException ex) { return new(false, 0, ex.Message); }
        catch { return new(false, 0, "保存线路失败，原来的设置没有改动"); }
    }

    private static DraftImportResult WriteDraftSubscription(GuardConfig config, string dataDir, SubscriptionDownload staged, byte[]? encrypted)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) return new(false, 0, "另一个操作正在进行，请稍后重试");
        var current = GuardConfig.Load(config.Path);
        // W49: "nodes-selected" too: the wizard always starts again at step 1, so after choosing a line and
        // closing the window, step 2 refused every source with "请重新打开向导" for ever.
        if (current.SetupStage is not ("bootstrap" or "nodes-selected")) return new(false, 0, "安装阶段已变化，请重新打开向导");
        if (current.Clash.Mode != "builtin") return new(false, 0, LineTestSession.NotBuiltin);
        var files = new FinalizeFiles(); var paths = BuiltinPaths.For(dataDir);
        files.Write(paths.Subscription, File.ReadAllBytes(staged.StagedPath));
        if (encrypted is not null) files.Write(paths.EncryptedSubscription, encrypted);
        return new(true, staged.Nodes.Names.Count, $"已读取 {staged.Nodes.Names.Count} 条线路"
            + (staged.Nodes.SkippedCount > 0 ? $"（另有 {staged.Nodes.SkippedCount} 条不是可用的代理线路，已跳过）" : ""));
    }

    private static void DeleteDraftStaging(SubscriptionDownload staged)
    {
        try { File.Delete(staged.StagedPath); File.Delete(Path.Combine(Path.GetDirectoryName(staged.StagedPath)!, "subscription.dat")); } catch { }
    }
}
