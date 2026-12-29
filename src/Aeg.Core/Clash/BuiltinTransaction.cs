using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Probe;

namespace Aeg.Core.Clash;

public sealed class BuiltinTransaction
{
    private sealed record Journal(string Id, string Phase, bool[] Present);
    private sealed record Candidate(GuardConfig Config, byte[] Guard, byte[] Subscription, string? Encrypted, string Yaml, string Version, string Directory, string Exe);
    private static readonly Dictionary<string, Candidate> Pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly IFinalizeFiles _files;
    private readonly ICoreRuntime _runtime;
    private readonly string _data;
    private readonly Func<GuardConfig, HostResult> _start;
    private readonly Func<GuardConfig, HostResult> _stop;
    private readonly Func<string> _exe;
    private readonly Func<IDisposable?>? _lock;
    private readonly Func<IDisposable> _maintenance;
    private readonly Action<string>? _checkpoint;
    private readonly ICoreBackupDirectories? _backupDirectories;
    private readonly Func<string, IDisposable?> _holdCore;
    private readonly Func<GuardConfig, bool>? _hasAlternateDns;
    public BuiltinTransaction() : this(new FinalizeFiles(), new CoreRuntime(), AuditLog.UserDataDir()) { }
    internal BuiltinTransaction(IFinalizeFiles files, ICoreRuntime runtime, string data,
        Func<GuardConfig, HostResult>? start = null, Func<GuardConfig, HostResult>? stop = null,
        Func<string>? exe = null, Func<IDisposable?>? acquireLock = null, Func<IDisposable>? maintenance = null,
        Action<string>? checkpoint = null, ICoreBackupDirectories? backupDirectories = null,
        Func<string, IDisposable?>? holdCore = null, Func<GuardConfig, bool>? hasAlternateDns = null)
    {
        _holdCore = holdCore ?? (files is FinalizeFiles ? HoldVerifiedCore : path => files.Exists(path) ? new NoHold() : null);
        _hasAlternateDns = hasAlternateDns;
        _files = files; _runtime = runtime; _data = Path.GetFullPath(data);
        _start = start ?? (c => CoreHost.StartValidated(c, runtime, BuiltinPaths.For(_data).Exe));
        _stop = stop ?? CoreHost.Stop;
        _exe = exe ?? (() => CoreRelease.EnsureInstalled(AppContext.BaseDirectory, _data));
        _lock = acquireLock; _maintenance = maintenance ?? (() => MaintenanceWindow.Begin("builtin transaction", 120));
        _checkpoint = checkpoint;
        _backupDirectories = backupDirectories ?? (files is FinalizeFiles ? new CoreBackupDirectories(_data) : null);
    }
    private BuiltinPaths Paths => BuiltinPaths.For(_data);
    private string[] Targets(GuardConfig config) => [Path.GetFullPath(config.Path), Paths.Subscription, Paths.EncryptedSubscription,
        Paths.Config, Paths.LastGood, Paths.Exe, Paths.State, Path.Combine(_data, "core", "good-generation.json")];
    private byte[]? Read(string path) => _files.Exists(path) ? _files.Read(path) : null;
    private static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
    internal string Version(GuardConfig config) => Hash(Targets(config).SelectMany(path =>
        Read(path) is { } bytes ? new byte[] { 1 }.Concat(SHA256.HashData(bytes)) : new byte[] { 0 }).ToArray());
    public static string CurrentVersion(GuardConfig config) => new BuiltinTransaction().Version(config);
    private static GuardConfig Clone(GuardConfig config)
    {
        var copy = JsonSerializer.Deserialize<GuardConfig>(JsonSerializer.SerializeToUtf8Bytes(config, GuardConfig.JsonOptions), GuardConfig.JsonOptions)!;
        copy.Path = config.Path; return copy;
    }
    public static ScriptState InspectConfig(GuardConfig config) => InspectConfig(config, AuditLog.UserDataDir());
    internal static ScriptState InspectConfig(GuardConfig config, string dataDir)
    {
        try
        {
            var paths = BuiltinPaths.For(dataDir);
            if (!File.Exists(paths.Config)) return ScriptState.Missing;
            return BuiltinConfig.Classify(File.ReadAllText(paths.Config), Clone(config), ClashSubscription.Parse(File.ReadAllText(paths.Subscription)));
        }
        catch { return ScriptState.Foreign; }
    }
    private ScriptState Inspect(GuardConfig config)
    {
        if (!_files.Exists(Paths.Config)) return ScriptState.Missing;
        try { return BuiltinConfig.Classify(Encoding.UTF8.GetString(_files.Read(Paths.Config)), Clone(config),
            ClashSubscription.Parse(Encoding.UTF8.GetString(_files.Read(Paths.Subscription)))); }
        catch { return ScriptState.Foreign; }
    }
    private HostResult Prepare(GuardConfig config, SubscriptionDownload? subscription, NodeSelection? selection, bool overwrite, (List<ToolProgram> Programs, bool Restrict)? tools = null, List<string>? ownerPaths = null, List<HostRouteRule>? hostRoutes = null)
    {
        var version = Version(config);
        if (subscription?.ExpectedVersion is { } expected && expected != version) return HostResult.Failure("version-changed");
        if (!overwrite && Inspect(config) is ScriptState.Foreign or ScriptState.HandEdited) return HostResult.Failure("confirm-overwrite");
        var candidate = Clone(config);
        candidate.Dns.MigrateBuiltinDefaults();
        if (ownerPaths is not null) candidate.Mihomo.OwnerRejectPaths = ownerPaths.Count == 0 ? null : ownerPaths.ToList();
        if (tools is { } t) { candidate.Mihomo.ToolsPrograms = t.Programs; candidate.Mihomo.ToolsRestrict = t.Restrict; }
        if (hostRoutes is not null) candidate.Traffic.HostRoutes = hostRoutes.Select(r => new HostRouteRule { Host = r.Host, Action = r.Action, UpdatedAt = r.UpdatedAt }).ToList();
        selection?.Apply(candidate);
        // 旧版配置使用固定管道 aeg-mihomo 且无密钥，进入事务时自动升级为随机中性管道名与 256-bit Bearer 密钥。
        if (string.IsNullOrWhiteSpace(candidate.Mihomo.ControllerPipe) || candidate.Mihomo.ControllerPipe == "aeg-mihomo")
            candidate.Mihomo.ControllerPipe = GuardConfig.NewBuiltinPipeName();
        if (string.IsNullOrEmpty(candidate.Mihomo.Secret))
            candidate.Mihomo.Secret = GuardConfig.NewBuiltinSecret();
        var exe = _exe();
        if (_files is FinalizeFiles)
        {
            var runningIdentity = CoreHost.ReadIdentity(config);
            if (runningIdentity is null || BuiltinDns.HasExternalPort53Conflict(candidate, runningIdentity))
            {
                var dns = BuiltinDns.SelectCandidateFor(candidate, address => new(BuiltinDns.TryBindCore(exe, address, _data, runningIdentity), "dns-bind", new System.Net.IPEndPoint(address, 53).ToString()));
                if (!dns.Ok)
                {
                    var detail = dns.Code == "dns-candidates-exhausted"
                        ? BuiltinDns.DescribePort53ConflictOrNull(null, null, runningIdentity) ?? HostResult.DescribeFailure("dns-candidates-exhausted")
                        : null;
                    return HostResult.Failure(dns.Code, detail);
                }
                if (!string.Equals(candidate.Dns.MihomoDnsListen, dns.Listen, StringComparison.OrdinalIgnoreCase))
                {
                    candidate.Dns.MihomoDnsListen = dns.Listen;
                    // 本机 DNS 监听地址变化后，需通过提权同步更新 NRPT 规则，在此之前保持未完成保护门禁。
                    candidate.ProtectionIncomplete = true;
                }
            }
        }
        var bytes = subscription is null ? _files.Read(Paths.Subscription) : _files.Read(subscription.StagedPath);
        if (subscription is not null && !Hash(bytes).Equals(subscription.Sha256, StringComparison.OrdinalIgnoreCase)) return HostResult.Failure("subscription-changed");
        var nodes = ClashSubscription.Parse(Encoding.UTF8.GetString(bytes));
        var yaml = BuiltinConfig.Build(candidate, nodes);
        var directory = Path.Combine(_data, "core", "staging", Guid.NewGuid().ToString("N"));
        if (_files is FinalizeFiles) new SubscriptionFiles().SecureDirectory(directory);
        var candidatePath = Path.Combine(directory, "config.yaml");
        _files.Write(candidatePath, Encoding.UTF8.GetBytes(yaml));
        if (!_runtime.Validate(exe, candidatePath, directory, TimeSpan.FromSeconds(10))) return HostResult.Failure("validate");
        // Installing the trusted executable is preparation; include its resulting version.
        version = Version(config);
        candidate.Mihomo.RuntimeConfigPath = Paths.Config;
        if (candidate.SetupStage == "nodes-selected") candidate.SetupStage = null;
        var encrypted = subscription is null ? null : Path.Combine(Path.GetDirectoryName(subscription.StagedPath)!, "subscription.dat");
        if (encrypted is not null && !_files.Exists(encrypted)) encrypted = null;
        Pending[Path.GetFullPath(config.Path)] = new(candidate, JsonSerializer.SerializeToUtf8Bytes(candidate, GuardConfig.JsonOptions),
            bytes, encrypted, yaml, version, directory, exe);
        return HostResult.Success("prepared");
    }
    public HostResult Stage(GuardConfig config, bool overwriteTampered)
    {
        using var held = Enter(config);
        if (held is null) return HostResult.Failure("lock");
        try { return Prepare(config, null, null, overwriteTampered); }
        catch { return HostResult.Failure("prepare"); }
    }
    private IDisposable? Enter(GuardConfig config) => _lock is null ? ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs) : _lock();
    public HostResult Apply(GuardConfig config, SubscriptionDownload? subscription, NodeSelection? selection, bool overwriteTampered,
        NodeSelection? expected = null, (List<ToolProgram> Programs, bool Restrict)? tools = null, List<string>? ownerPaths = null, List<HostRouteRule>? hostRoutes = null)
    {
        using var held = Enter(config);
        if (held is null) return HostResult.Failure("lock");
        using var maintenance = _maintenance();
        var targets = Targets(config);
        string? failureReason = null;
        try
        {
            Refresh(config);
            if (expected is not null && !NodeSelection.FromConfig(config).SameAs(expected)) return HostResult.Failure("selection-changed");
            if (_files.Exists(Paths.Transaction))
            {
                var recovery = RecoverLocked(config);
                if (!recovery.Ok) return recovery;
            }
            if (hostRoutes is not null || ownerPaths is not null || tools is not null || subscription is not null || selection is not null || !Pending.ContainsKey(Path.GetFullPath(config.Path)))
            {
                var prepared = Prepare(config, subscription, selection, overwriteTampered, tools, ownerPaths, hostRoutes);
                if (!prepared.Ok) return prepared;
            }
            var candidate = Pending[Path.GetFullPath(config.Path)];
            if (candidate.Version != Version(config)) return HostResult.Failure("version-changed");
            var dnsChanged = !string.Equals(config.Dns.MihomoDnsListen, candidate.Config.Dns.MihomoDnsListen, StringComparison.OrdinalIgnoreCase);
            var wasCompleted = config.SetupStage is null;
            var id = Guid.NewGuid().ToString("N");
            var directory = Path.Combine(_data, "core", "transactions", id);
            if (_files is FinalizeFiles) new SubscriptionFiles().SecureDirectory(directory);
            var present = targets.Select(_files.Exists).ToArray();
            for (var i = 0; i < targets.Length; i++) if (present[i]) _files.Write(Path.Combine(directory, i + ".snapshot"), _files.Read(targets[i]));
            var journal = new Journal(id, "Prepared", present);
            SaveJournal(journal);
            var stopped = _stop(config);
            if (!stopped.Ok) { failureReason = stopped.Detail; throw new IOException(stopped.Code); }
            if (!Path.GetFullPath(candidate.Exe).Equals(Path.GetFullPath(Paths.Exe), StringComparison.OrdinalIgnoreCase))
                _files.Write(Paths.Exe, _files.Read(candidate.Exe));
            _files.Write(config.Path, candidate.Guard);
            _files.Write(Paths.Subscription, candidate.Subscription);
            if (candidate.Encrypted is not null) _files.Write(Paths.EncryptedSubscription, _files.Read(candidate.Encrypted));
            _files.Write(Paths.Config, Encoding.UTF8.GetBytes(candidate.Yaml));
            SaveJournal(journal = journal with { Phase = "Applied" });
            if (dnsChanged && wasCompleted && _files is FinalizeFiles) CoreHost.WriteQuarantined(_data, true);
            var started = _start(candidate.Config);
            if (!started.Ok) { failureReason = started.Detail; throw new IOException(started.Code); }
            Verify(candidate.Config);
            SaveJournal(journal = journal with { Phase = "Verified" });
            SaveGeneration(candidate.Config);
            SaveJournal(journal with { Phase = "Committed" });
            _files.Delete(Paths.Transaction);
            CleanupBackups();
            Pending.Remove(Path.GetFullPath(config.Path));
            Refresh(config);
            return HostResult.Success();
        }
        catch
        {
            // A durable commit is the linearization point. Cleanup failure must not
            // tell the caller that a committed selection was rolled back.
            try
            {
                if (_files.Exists(Paths.Transaction) && JsonSerializer.Deserialize<Journal>(_files.Read(Paths.Transaction))?.Phase == "Committed")
                { RecoverLocked(config); Refresh(config); return HostResult.Success("committed"); }
            }
            catch { }
            var restored = RecoverLocked(config);
            if (!restored.Ok && restored.Code == "dns-candidates-exhausted")
                return HostResult.Failure("dns-candidates-exhausted", restored.Detail);
            var code = restored.Ok ? "apply-rolled-back" : "rollback-failed";
            var extraReason = failureReason ?? (!restored.Ok && !string.IsNullOrWhiteSpace(restored.Detail) ? restored.Detail : null);
            var detail = restored.Ok && restored.Code == "recovered-closed"
                ? (extraReason is null
                    ? $"{HostResult.DescribeFailure(code)}（回滚旧线路亦不可用，已切换受控闭门断网态：{restored.Detail}）"
                    : $"{HostResult.DescribeFailure(code)}（原因：{extraReason}；回滚旧线路亦不可用，已切换受控闭门断网态：{restored.Detail}）")
                : (extraReason is null ? null : $"{HostResult.DescribeFailure(code)}（原因：{extraReason}）");
            return HostResult.Failure(code, detail);
        }
    }
    private void SaveJournal(Journal journal)
    {
        _checkpoint?.Invoke("before-" + journal.Phase);
        _files.Write(Paths.Transaction, JsonSerializer.SerializeToUtf8Bytes(journal));
        _checkpoint?.Invoke("after-" + journal.Phase);
    }
    private void Verify(GuardConfig config)
    {
        var state = _runtime.Read(config);
        if (global::Aeg.Core.Install.Finalize.ClosedPinned(state))
        {
            if (global::Aeg.Core.Install.Finalize.ValidateRuntime(config,
                global::Aeg.Core.Install.Finalize.ForClosedValidation(config, state)) is not null) throw new IOException();
            return;
        }
        if (Quarantined() || config.SetupStage == "bootstrap")
        {
            if (state.Protected?.Now != "REJECT" || state.Probe?.Now != "REJECT") throw new IOException();
            state = state with { Protected = state.Protected with { Now = ClashProvisioner.PinnedGroupName } };
            // A closed first draft may legitimately have no approved node.
            if (state.Pinned?.Members.SequenceEqual(new[] { "REJECT" }) == true && state.Pinned.Now == "REJECT")
                state = state with { Pinned = new(new[] { config.Mihomo.PinnedEgress }, config.Mihomo.PinnedEgress) };
            if (global::Aeg.Core.Install.Finalize.ValidateRuntime(config, state) is not null) throw new IOException();
            return;
        }
        if (global::Aeg.Core.Install.Finalize.ValidateRuntime(config, state) is not null) throw new IOException();
        var info = _runtime.Observe(config, 7901);
        if (info is null || EgressPolicy.Judge(config.Egress, config.Mihomo.PinnedEgress, info, out _) != EgressVerdict.Allowed) throw new IOException();
    }
    private bool Quarantined() => (_files is FinalizeFiles && Accounts.AccountTransaction.BlocksRelease(out _)) || _files.Exists(Paths.State)
        && JsonSerializer.Deserialize<CoreHost.CoreState>(_files.Read(Paths.State))?.Quarantined != false;
    private void Refresh(GuardConfig config)
    {
        if (!_files.Exists(config.Path)) return;
        var disk = JsonSerializer.Deserialize<GuardConfig>(_files.Read(config.Path), GuardConfig.JsonOptions) ?? throw new IOException();
        if (disk.Clash.Mode != "builtin") throw new IOException();
        disk.Dns.MigrateBuiltinDefaults();
        config.SchemaVersion = disk.SchemaVersion;
        config.Mihomo = disk.Mihomo;
        config.Clash = disk.Clash;
        config.Egress = disk.Egress;
        config.Dns = disk.Dns;
        config.Network = disk.Network;
        config.ProtectedApps = disk.ProtectedApps;
        config.CodePrivacyEnv = disk.CodePrivacyEnv;
        config.Monitor = disk.Monitor;
        config.Quarantine = disk.Quarantine;
        config.TimeZone = disk.TimeZone;
        config.Traffic = disk.Traffic;
        config.LauncherHintShown = disk.LauncherHintShown;
        config.SetupStage = disk.SetupStage;
        config.ProtectionIncomplete = disk.ProtectionIncomplete;
        config.BuiltinScopeAccepted = disk.BuiltinScopeAccepted;
    }
    private void SaveGeneration(GuardConfig config)
    {
        // The manifest switches only after every generation member has been durably saved.
        var id = Guid.NewGuid().ToString("N");
        var directory = Path.Combine(_data, "core", "generations", id);
        if (_files is FinalizeFiles) new SubscriptionFiles().SecureDirectory(directory);
        var targets = Targets(config);
        _files.Write(Paths.LastGood, _files.Read(Paths.Config));
        var present = targets.Take(7).Select(_files.Exists).ToArray();
        for (var i = 0; i < 7; i++) if (present[i]) _files.Write(Path.Combine(directory, i + ".snapshot"), _files.Read(targets[i]));
        _files.Write(targets[7], JsonSerializer.SerializeToUtf8Bytes(new Journal(id, "Committed", present)));
        CleanupBackups();
        if (_files is FinalizeFiles) BuiltinInstallManifest.Write(_data, CoreRelease.Expected.Version, Hash(_files.Read(Paths.Config)));
    }
    // Every caller owns ChangeLock. An unreadable marker vetoes deletion;
    // cleanup is best effort and never changes the transaction outcome.
    private void CleanupBackups()
    {
        if (_backupDirectories is null) return;
        Journal? active = null;
        var journalValid = true;
        try
        {
            if (_files.Exists(Paths.Transaction)) active = ReadBackupJournal(Paths.Transaction, 8);
            Prune("transactions", active is null ? [] : [active.Id]);
        }
        catch (Exception ex) { journalValid = false; LogCleanup(ex); }
        try
        {
            if (!journalValid) return;
            var root = Path.Combine(_data, "core", "generations");
            var current = ReadBackupJournal(Path.Combine(_data, "core", "good-generation.json"), 7);
            if (!_backupDirectories.Exists(Path.Combine(root, current.Id))) return;
            var keep = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { current.Id };
            var latest = _backupDirectories.Children(root)
                .Where(p => !Path.GetFileName(p.Path).Equals(current.Id, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(p => p.Written).ThenBy(p => p.Path, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
            if (latest.Path is not null) keep.Add(Path.GetFileName(latest.Path));
            // Until journal deletion, recovery may still restore the previous
            // good-generation pointer. Keep that generation even with skewed timestamps.
            if (active?.Present[7] == true)
            {
                var previous = ReadBackupJournal(Path.Combine(_data, "core", "transactions", active.Id, "7.snapshot"), 7);
                if (!_backupDirectories.Exists(Path.Combine(root, previous.Id))) return;
                keep.Add(previous.Id);
            }
            Prune("generations", keep);
        }
        catch (Exception ex) { LogCleanup(ex); }
        try
        {
            // VM 0.19.21: every Prepare left core/staging/<guid>/config.yaml (node credentials included)
            // behind forever. Keep anything a pending candidate still references and anything younger
            // than a day (a wizard may hold a downloaded subscription that is not applied yet).
            var referenced = Pending.Values
                .SelectMany(c => new[] { c.Directory, c.Encrypted is null ? null : Path.GetDirectoryName(c.Encrypted) })
                .Where(p => p is not null).Select(p => Path.GetFileName(p!.TrimEnd(Path.DirectorySeparatorChar)))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var cutoff = (StagingNow?.Invoke() ?? DateTime.UtcNow) - TimeSpan.FromDays(1);
            foreach (var child in _backupDirectories.Children(Path.Combine(_data, "core", "staging")))
            {
                var name = Path.GetFileName(child.Path);
                if (!Guid.TryParseExact(name, "N", out _) || referenced.Contains(name) || child.Written > cutoff) continue;
                try { _backupDirectories.Delete(child.Path); }
                catch (Exception ex) { LogCleanup(ex); }
            }
        }
        catch (Exception ex) { LogCleanup(ex); }
    }
    internal static Func<DateTime>? StagingNow { get; set; }
    private Journal ReadBackupJournal(string path, int members)
    {
        var journal = JsonSerializer.Deserialize<Journal>(_files.Read(path));
        if (journal is null || !Guid.TryParseExact(journal.Id, "N", out _) || journal.Present?.Length != members
            || (members == 7 ? journal.Phase != "Committed" : journal.Phase is not ("Prepared" or "Applied" or "Verified" or "Committed")))
            throw new IOException("Invalid backup journal");
        return journal;
    }
    private void Prune(string name, IEnumerable<string> retained)
    {
        var keep = retained.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var child in _backupDirectories!.Children(Path.Combine(_data, "core", name)))
        {
            if (!Guid.TryParseExact(Path.GetFileName(child.Path), "N", out _) || keep.Contains(Path.GetFileName(child.Path))) continue;
            try { _backupDirectories.Delete(child.Path); }
            catch (Exception ex) { LogCleanup(ex); }
        }
    }
    private void LogCleanup(Exception ex)
    {
        System.Diagnostics.Trace.TraceWarning("Builtin backup cleanup: " + ex.GetType().Name);
        try
        {
            var path = Path.Combine(_data, "core-cleanup.log");
            // SafeFile checks every ancestor, even though this log lives outside core.
            if (BuiltinInstallManifest.SafeFile(_data, Path.Combine(_data, "core", "cleanup.log"))
                && (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0))
                File.AppendAllText(path, DateTimeOffset.UtcNow.ToString("O") + " " + ex.GetType().Name + Environment.NewLine);
        }
        catch { }
    }
    public void SaveLastGood(GuardConfig config)
    {
        using var held = Enter(config) ?? throw new IOException("其他操作正在进行");
        Verify(config); SaveGeneration(config);
    }
    public HostResult Recover(GuardConfig config)
    {
        using var held = Enter(config);
        if (held is null) return HostResult.Failure("lock");
        using var maintenance = _maintenance();
        var result = RecoverLocked(config);
        if (!result.Ok || result.Code == "no-recovery") CleanupBackups();
        return result;
    }
    private HostResult RecoverLocked(GuardConfig config)
    {
        if (!_files.Exists(Paths.Transaction)) return HostResult.Success("no-recovery");
        HostResult? startFailure = null;
        var recoveredClosed = false;
        string? closedEgressCode = null;
        try
        {
            var journal = JsonSerializer.Deserialize<Journal>(_files.Read(Paths.Transaction))!;
            if (!Guid.TryParseExact(journal.Id, "N", out _) || journal.Present.Length != 8
                || journal.Phase is not ("Prepared" or "Applied" or "Verified" or "Committed")) throw new IOException();
            if (journal.Phase == "Committed") { _files.Delete(Paths.Transaction); CleanupBackups(); return HostResult.Success(); }
            var keepQuarantine = Quarantined();
            if (!_stop(config).Ok) throw new IOException();
            var targets = Targets(config);
            for (var i = 0; i < targets.Length; i++)
                if (journal.Present[i]) _files.Write(targets[i], _files.Read(Path.Combine(_data, "core", "transactions", journal.Id, i + ".snapshot")));
                else _files.Delete(targets[i]);
            if (keepQuarantine) _files.Write(Paths.State, JsonSerializer.SerializeToUtf8Bytes(new CoreHost.CoreState(true)));
            if (journal.Present[3])
            {
                var restored = JsonSerializer.Deserialize<GuardConfig>(_files.Read(config.Path), GuardConfig.JsonOptions)!;
                restored.Dns.MigrateBuiltinDefaults();
                restored.Path = config.Path;
                // 跨版本升级回滚时旧版已签名 config.yaml 处于 Stale，不能通过新版 Healthy 校验，
                // 验证语法后保留已停机状态并交由后续 RecoverAndStart 重新生成新版配置。
                var stale = Inspect(restored) == ScriptState.Stale;
                // W43 C5: the restored core is hashed (and held against replacement) before it runs,
                // even for -t. An unverified one never runs: a live start would refuse it anyway, and a
                // stale config is syntax-checked with the bundled core instead.
                using (var restoredCore = _holdCore(Paths.Exe))
                {
                    if (restoredCore is null && !stale) throw new IOException();
                    var validator = restoredCore is null ? _exe() : Paths.Exe;
                    using var bundledCore = restoredCore is null ? _holdCore(validator) : null;
                    if (restoredCore is null && bundledCore is null) throw new IOException();
                    if (!_runtime.Validate(validator, Paths.Config, Path.GetDirectoryName(Paths.Config)!, TimeSpan.FromSeconds(10)))
                        throw new IOException();
                }
                if (!stale)
                {
                    var started = _start(restored);
                    if (!started.Ok)
                    {
                        // 恢复后的旧配置与内核均已通过校验，若仅因固定线路断网/出口不符未能直接放行，
                        // 切换为受控闭门态（Quarantined=true，AEG-PROTECTED=REJECT）拉起并完成恢复，
                        // 防止留下未清事务日志并把配置锁死在 ProtectionIncomplete=true。
                        if (started.Code is CoreHost.ExitUnknown or CoreHost.ExitDenied)
                        {
                            _files.Write(Paths.State, JsonSerializer.SerializeToUtf8Bytes(new CoreHost.CoreState(true)));
                            var retry = _start(restored);
                            if (!retry.Ok)
                            {
                                startFailure = retry;
                                throw new IOException();
                            }
                            recoveredClosed = true;
                            closedEgressCode = started.Code;
                        }
                        else if (started.Code == "dns-candidates-exhausted"
                            && (_hasAlternateDns is not null ? _hasAlternateDns(restored) : _files is FinalizeFiles && BuiltinDns.HasAlternateCandidate(restored)))
                        {
                            // W59/W61：原 DNS 地址被外部 0.0.0.0:53 占用但存在可用回环候选（如 [::1]:53）时，
                            // 先确认停止旧核并保持隔离，再结束陈旧事务、保留未完成保护门禁交由后续 Apply 改绑。
                            var stopRes = _stop(restored);
                            if (!stopRes.Ok) throw new IOException("无法停止旧自带内核：" + stopRes.Detail);
                            restored.ProtectionIncomplete = true;
                            if (_files is FinalizeFiles) CoreHost.WriteQuarantined(_data, true);
                            _files.Write(config.Path, JsonSerializer.SerializeToUtf8Bytes(restored, GuardConfig.JsonOptions));
                            _files.Delete(Paths.Transaction);
                            CleanupBackups();
                            Pending.Remove(Path.GetFullPath(config.Path));
                            Refresh(config);
                            return HostResult.Success("recovered-dns-rebind");
                        }
                        else
                        {
                            startFailure = started;
                            throw new IOException();
                        }
                    }
                    Verify(restored);
                }
            }
            _files.Delete(Paths.Transaction);
            CleanupBackups();
            Pending.Remove(Path.GetFullPath(config.Path));
            Refresh(config);
            // 若因旧线路同样不可达/出口不符而退回受控闭门态，向调用方返回明确结果码以便同步隔离收口。
            return recoveredClosed
                ? HostResult.Success("recovered-closed", HostResult.DescribeFailure(closedEgressCode!))
                : HostResult.Success("recovered");
        }
        catch
        {
            _stop(config);
            config.ProtectionIncomplete = true;
            try
            {
                var failed = Clone(config); failed.ProtectionIncomplete = true;
                _files.Write(config.Path, JsonSerializer.SerializeToUtf8Bytes(failed, GuardConfig.JsonOptions));
            }
            catch { }
            if (startFailure?.Code == "dns-candidates-exhausted")
                return HostResult.Failure("dns-candidates-exhausted", startFailure.Detail);
            return startFailure is not null
                ? HostResult.Failure("recovery", $"{HostResult.DescribeFailure("recovery")}（底层原因：{startFailure.Detail}）")
                : HostResult.Failure("recovery");
        }
    }
    public HostResult Rollback(GuardConfig config)
    {
        using var held = Enter(config);
        if (held is null) return HostResult.Failure("lock");
        using var maintenance = _maintenance();
        try
        {
            var targets = Targets(config);
            var generation = JsonSerializer.Deserialize<Journal>(_files.Read(targets[7]))!;
            if (!Guid.TryParseExact(generation.Id, "N", out _) || generation.Present.Length != 7) throw new IOException();
            // Restore through the same recovery protocol, including guard, subscription, version and quarantine.
            var id = Guid.NewGuid().ToString("N");
            var present = generation.Present.Concat([true]).ToArray();
            for (var i = 0; i < 7; i++) if (present[i]) _files.Write(Path.Combine(_data, "core", "transactions", id, i + ".snapshot"),
                _files.Read(Path.Combine(_data, "core", "generations", generation.Id, i + ".snapshot")));
            _files.Write(Path.Combine(_data, "core", "transactions", id, "7.snapshot"), _files.Read(targets[7]));
            SaveJournal(new(id, "Prepared", present));
            return RecoverLocked(config);
        }
        catch { _stop(config); config.ProtectionIncomplete = true; return HostResult.Failure("rollback"); }
    }
    private sealed class NoHold : IDisposable { public void Dispose() { } }

    /// <summary>
    /// Opens the core read-only and denies writers and deleters while the handle is open, then
    /// hashes that same handle. Returns the handle when it is the bundled release, else null.
    /// </summary>
    internal static IDisposable? HoldVerifiedCore(string path) => HoldVerifiedCore(path, CoreRelease.Expected.Sha256);
    internal static IDisposable? HoldVerifiedCore(string path, string expected)
    {
        FileStream? stream = null;
        try
        {
            if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return null;
            stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (expected.Length != 64 || !Convert.ToHexString(SHA256.HashData(stream)).Equals(expected, StringComparison.OrdinalIgnoreCase)) return null;
            var held = stream; stream = null;
            return held;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException) { return null; }
        finally { stream?.Dispose(); }
    }

    internal HostResult RecoverAndStart(GuardConfig config)
    {
        var recovered = Recover(config);
        if (!recovered.Ok) return recovered;
        if (CoreHost.ReadIdentity(config) is not null) return HostResult.Success();
        return Apply(config, null, null, false);
    }
}
