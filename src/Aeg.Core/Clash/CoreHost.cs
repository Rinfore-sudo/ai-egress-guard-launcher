using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;
using Aeg.Core.Win;

namespace Aeg.Core.Clash;

public sealed record CoreIdentity(int Pid, long StartTimeUtcTicks, string ExePath, string Sha256, string PipeName);
public interface ICoreRuntime
{
    bool Validate(string exe, string configPath, string dataDir, TimeSpan budget);
    ProcessStarter.OwnedProcess Start(string exe, string configPath, string dataDir);
    bool Stop(CoreIdentity identity);
    FinalizeRuntime Read(GuardConfig config);
    EgressInfo? Observe(GuardConfig config, int port);
}

/// <summary>
/// W43 C3: the controller pipe of every core we start admits only the current user and SYSTEM.
/// Mihomo v1.19.33 reads the descriptor from LISTEN_NAMEDPIPE_SDDL; without it the pipe grants
/// read/write to every local user ("D:PAI(A;OICI;GWGR;;;BU)(A;OICI;GWGR;;;SY)", both strings are
/// present in the binary). An elevated aeg keeps the same user SID, so it can still connect.
/// </summary>
public static class CorePipeAccess
{
    public const string Variable = "LISTEN_NAMEDPIPE_SDDL";
    private const string SystemSid = "S-1-5-18";
    /// <summary>Same shape as Mihomo's default, with the Users group replaced by this user.</summary>
    public static string Sddl(SecurityIdentifier user) => "D:PAI(A;OICI;GWGR;;;" + user.Value + ")(A;OICI;GWGR;;;SY)";
    public static string CurrentSddl() => Sddl(WindowsIdentity.GetCurrent().User!);
    public static void Apply(IDictionary<string, string> environment)
    {
        foreach (var key in environment.Keys.Where(k => k.Equals(Variable, StringComparison.OrdinalIgnoreCase)).ToArray()) environment.Remove(key);
        environment[Variable] = CurrentSddl();
    }

    /// <summary>Null when every allow entry names this user or SYSTEM and there is no other entry; else a log-safe reason.</summary>
    public static string? Evaluate(string sddl, SecurityIdentifier user)
    {
        RawSecurityDescriptor descriptor;
        try { descriptor = new RawSecurityDescriptor(sddl); }
        catch (Exception ex) when (ex is ArgumentException or FormatException) { return "unreadable"; }
        if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 || descriptor.DiscretionaryAcl is not { } acl) return "no-dacl";
        var seenUser = false;
        foreach (var ace in acl)
        {
            if (ace is not CommonAce common) return "unexpected-ace";
            if (common.AceQualifier == AceQualifier.AccessDenied) continue;
            if (common.AceQualifier != AceQualifier.AccessAllowed) return "unexpected-ace";
            if (common.SecurityIdentifier == user) seenUser = true;
            else if (common.SecurityIdentifier.Value != SystemSid) return "other-principal";
        }
        return seenUser ? null : "user-missing";
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out int serverProcessId);

    /// <summary>
    /// Reads the live pipe's descriptor back. Connects as a client (the core sees one empty
    /// connection) and only trusts the answer when the server process is the expected one.
    /// </summary>
    public static string? Check(string pipeName, int serverPid)
    {
        try
        {
            using var pipe = new System.IO.Pipes.NamedPipeClientStream(".", pipeName, System.IO.Pipes.PipeDirection.InOut);
            pipe.Connect(1000);
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) || pid != serverPid) return "server-mismatch";
            var sddl = System.IO.Pipes.PipesAclExtensions.GetAccessControl(pipe).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
            return Evaluate(sddl, WindowsIdentity.GetCurrent().User!);
        }
        catch (Exception ex) { return "read-failed-" + ex.GetType().Name; }
    }

    /// <summary>Last read-back result of the owned core pipe: null = not checked yet, "ok", or a reason.</summary>
    public static string? LastStatus { get; internal set; }

    /// <summary>Reads back and logs a mismatch. Never fails the start: the main session verifies the variable in a VM first.</summary>
    internal static string? Record(string dataDir, string pipeName, int serverPid)
    {
        var problem = Check(pipeName, serverPid);
        if (problem is null) return null;
        System.Diagnostics.Trace.TraceWarning("core pipe access: " + problem);
        try { new AuditLog(Path.Combine(dataDir, "audit")).Write("core_pipe_access", new { pipe = pipeName.StartsWith("aeg-assess-", StringComparison.Ordinal) ? "assessment" : pipeName, problem }); }
        catch { }
        return problem;
    }
}

public sealed class CoreRuntime : ICoreRuntime
{
    internal static Dictionary<string, string> EnvironmentBlock()
    {
        var environment = Environment.GetEnvironmentVariables()
            .Cast<System.Collections.DictionaryEntry>().Where(e => !new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY" }
                .Contains((string)e.Key, StringComparer.OrdinalIgnoreCase))
            .ToDictionary(e => (string)e.Key, e => e.Value?.ToString() ?? "", StringComparer.OrdinalIgnoreCase);
        CorePipeAccess.Apply(environment);
        return environment;
    }
    internal static string Arguments(string path, string directory) => "-d \"" + directory + "\" -f \"" + path + "\"";
    public bool Validate(string exe, string configPath, string dataDir, TimeSpan budget)
    {
        using var process = ProcessStarter.StartInJob(exe, "-t " + Arguments(configPath, dataDir), dataDir, EnvironmentBlock());
        return process.Process.WaitForExit((int)Math.Clamp(budget.TotalMilliseconds, 1, 10000)) && process.Process.ExitCode == 0;
    }
    public ProcessStarter.OwnedProcess Start(string exe, string configPath, string dataDir) =>
        ProcessStarter.StartInJob(exe, Arguments(configPath, dataDir), dataDir, EnvironmentBlock());
    public bool Stop(CoreIdentity identity) => CoreHost.StopOwned(identity);
    public FinalizeRuntime Read(GuardConfig config)
    {
        using var client = MihomoClient.FromConfig(config);
        using var settings = client.GetJson("/configs");
        return new(RuntimeListeners.TryLoad(config.Mihomo.RuntimeConfigPath), client.TryGetGroup(ClashProvisioner.ProtectedGroupName),
            client.TryGetGroup(ClashProvisioner.PinnedGroupName), client.TryGetGroup(ClashProvisioner.ProbeGroupName),
            client.TryGetGroup(ScriptRecovery.SafeGroup) is not null, client.GetRules(),
            settings.RootElement.TryGetProperty("find-process-mode", out var mode) ? mode.GetString() : null,
            BuiltinTransaction.InspectConfig(config));
    }
    public EgressInfo? Observe(GuardConfig config, int port) => EgressProbe.Observe(config.Egress, port, out _);
}

public static class CoreHost
{
    private sealed record Entry(CoreIdentity Identity, ProcessStarter.OwnedProcess Process);
    private static readonly ConcurrentDictionary<string, Entry> Processes = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, byte> Owners = new(StringComparer.OrdinalIgnoreCase);
    private static volatile HostResult? _lastStartFailure;
    public static HostResult? LastStartFailure { get => _lastStartFailure; internal set => _lastStartFailure = value; }
    internal static string Key(GuardConfig config) => Path.GetFullPath(config.Path);
    internal static string DataDir => AuditLog.UserDataDir();
    internal static string IdentityPath => Path.Combine(DataDir, "core", "identity.json");
    public static bool HasLocalOwner(GuardConfig config) => Owners.ContainsKey(Key(config));
    public static IDisposable RegisterOwner(GuardConfig config)
    {
        if (!Owners.TryAdd(Key(config), 0)) throw new InvalidOperationException("内核已有所有者");
        return new Owner(config);
    }
    private sealed class Owner(GuardConfig config) : IDisposable
    {
        public void Dispose()
        {
            var stopped = Stop(config);
            if (!stopped.Ok) throw new IOException("自有内核尚未确认退出");
            Owners.TryRemove(Key(config), out _);
        }
    }
    internal static bool IsManagedCoreProcessName(string? name)
        => name is not null
           && (name.Equals("aeg-netcore", StringComparison.OrdinalIgnoreCase)
               || name.Equals("aeg-mihomo", StringComparison.OrdinalIgnoreCase));

    internal static bool IsManagedPipeName(string? name, string? configuredPipe = null)
        => !string.IsNullOrWhiteSpace(name)
           && (name.Equals("aeg-mihomo", StringComparison.OrdinalIgnoreCase)
               || name.StartsWith("aeg-ctl-", StringComparison.OrdinalIgnoreCase)
               || (!string.IsNullOrWhiteSpace(configuredPipe) && name.Equals(configuredPipe, StringComparison.OrdinalIgnoreCase)));

    internal static string ActivePipeName(GuardConfig config)
        => string.IsNullOrWhiteSpace(config.Mihomo.ControllerPipe) ? "aeg-mihomo" : config.Mihomo.ControllerPipe!;

    private static bool AnyPipe(Func<string, bool> predicate)
        => Directory.GetFiles(@"\\.\pipe\").Any(p => predicate(Path.GetFileName(p)));

    public static CoreIdentity? ReadIdentity(GuardConfig config)
    {
        if (config.Clash.Mode != "builtin") return null;
        try
        {
            var identity = JsonSerializer.Deserialize<CoreIdentity>(File.ReadAllBytes(IdentityPath));
            var paths = BuiltinPaths.For(DataDir);
            var fullExe = identity is null ? "" : Path.GetFullPath(identity.ExePath);
            var exeMatches = string.Equals(fullExe, paths.Exe, StringComparison.OrdinalIgnoreCase)
                || string.Equals(fullExe, paths.LegacyExe, StringComparison.OrdinalIgnoreCase);
            if (identity is null || !GuardConfig.IsValidBuiltinPipeName(identity.PipeName)
                || !exeMatches
                || !CoreRelease.Verify(identity.ExePath, CoreRelease.Expected) || !PipeIdentity.ProcessMatches(identity)) return null;
            return identity;
        }
        catch { return null; }
    }
    internal static bool StopOwned(CoreIdentity identity)
    {
        foreach (var pair in Processes)
        {
            if (!PipeIdentity.Matches(pair.Value.Identity, identity)) continue;
            if (!pair.Value.Process.Process.HasExited && !PipeIdentity.ProcessMatches(identity)) return false;
            pair.Value.Process.Dispose();
            Processes.TryRemove(pair.Key, out _);
            return true;
        }
        // Never terminate an unowned PID, even if an identity file names it.
        try { using var process = Process.GetProcessById(identity.Pid); return process.HasExited; }
        catch (ArgumentException) { return true; }
    }
    public static HostResult Stop(GuardConfig config)
    {
        if (!HasLocalOwner(config)) return HostResult.Failure("owner-required");
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) return HostResult.Failure("lock");
        try
        {
            if (!Processes.ContainsKey(Key(config)) && ReadIdentity(config) is { } residual)
            {
                // 异常关机或重启后若留下经路径、SHA-256 与启动时间三重验真的旧自带内核，允许安全回收，
                // 避免永久卡在 unowned-process 导致一键修复死循环。
                if (!TryStopVerifiedIdentity(residual)) return HostResult.Failure("unowned-process");
                return HostResult.Success();
            }
            if (Processes.TryGetValue(Key(config), out var entry) && !StopOwned(entry.Identity)) return HostResult.Failure("stop");
            if (File.Exists(IdentityPath)) File.Delete(IdentityPath);
            return HostResult.Success();
        }
        catch { return HostResult.Failure("stop"); }
    }

    /// <summary>终止经路径、SHA-256 与启动时间三重验真的残留自带内核进程并清理 identity.json。</summary>
    internal static bool TryStopVerifiedIdentity(CoreIdentity identity)
    {
        try
        {
            if (!CoreRelease.Verify(identity.ExePath, CoreRelease.Expected)) return false;
            using var process = Process.GetProcessById(identity.Pid);
            if (!process.HasExited)
            {
                if (!PipeIdentity.ProcessMatches(identity)) return false;
                process.Kill(entireProcessTree: true);
                process.WaitForExit(3000);
            }
            if (!process.HasExited) return false;
            try { if (File.Exists(IdentityPath)) File.Delete(IdentityPath); } catch { }
            return true;
        }
        catch (ArgumentException)
        {
            try { if (File.Exists(IdentityPath)) File.Delete(IdentityPath); } catch { }
            return true;
        }
        catch { return false; }
    }

    /// <summary>
    /// 若存在已验真（路径与 SHA-256 完全匹配受管内核）的孤儿自带内核进程占用了命名管道，
    /// 安全终止并等待管道释放；绝不触碰任何第三方或哈希不匹配的进程。
    /// </summary>
    internal static void CleanupOrphanedBuiltinCore(GuardConfig config)
    {
        if (config.Clash.Mode != "builtin" || Processes.ContainsKey(Key(config))) return;
        if (ReadIdentity(config) is { } id)
        {
            TryStopVerifiedIdentity(id);
        }
        try
        {
            var paths = BuiltinPaths.For(DataDir);
            var verifiedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (CoreRelease.Verify(paths.Exe, CoreRelease.Expected)) verifiedPaths.Add(Path.GetFullPath(paths.Exe));
            if (CoreRelease.Verify(paths.LegacyExe, CoreRelease.Expected)) verifiedPaths.Add(Path.GetFullPath(paths.LegacyExe));
            if (verifiedPaths.Count == 0) return;
            var targetPipe = ActivePipeName(config);
            var killedAny = false;
            foreach (var procName in new[] { "aeg-netcore", "aeg-mihomo" })
            foreach (var p in Process.GetProcessesByName(procName))
            {
                using (p)
                {
                    try
                    {
                        var path = TcpOwners.ImagePath(p);
                        if (!verifiedPaths.Contains(Path.GetFullPath(path)))
                            continue;
                        if (!p.HasExited)
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit(3000);
                            killedAny = true;
                        }
                    }
                    catch { }
                }
            }
            if (killedAny)
            {
                try { if (File.Exists(IdentityPath)) File.Delete(IdentityPath); } catch { }
                var deadline = Stopwatch.StartNew();
                while (deadline.Elapsed < TimeSpan.FromSeconds(3))
                {
                    if (!AnyPipe(n => IsManagedPipeName(n, targetPipe)))
                        break;
                    Thread.Sleep(100);
                }
            }
        }
        catch { }
    }
    /// <summary>
    /// 供独立看门狗进程在切 REJECT 失败后紧急停核：仅在核验 identity 指向已签/验哈希的自带内核进程且
    /// 进程启动时间匹配后才终止，不依赖主进程内存中的 HasLocalOwner。
    /// </summary>
    public static bool ForceStopForWatchdog(GuardConfig config)
    {
        if (config.Clash.Mode != "builtin") return false;
        if (HasLocalOwner(config)) return Stop(config).Ok;
        var identity = ReadIdentity(config);
        if (identity is null) return ConfirmStopped(config);
        try
        {
            using var process = Process.GetProcessById(identity.Pid);
            if (!process.HasExited)
            {
                if (!PipeIdentity.ProcessMatches(identity)) return false;
                process.Kill(entireProcessTree: true);
                process.WaitForExit(3000);
            }
            if (!process.HasExited) return false;
            try { if (File.Exists(IdentityPath)) File.Delete(IdentityPath); } catch { }
            return true;
        }
        catch (ArgumentException)
        {
            try { if (File.Exists(IdentityPath)) File.Delete(IdentityPath); } catch { }
            return true;
        }
        catch { return false; }
    }

    public static bool ConfirmStopped(GuardConfig config)
    {
        if (HasLocalOwner(config)) return Stop(config).Ok;
        // A stale/malformed identity cannot establish that its process has exited.
        if (!File.Exists(IdentityPath))
        {
            try { return !AnyPipe(n => IsManagedPipeName(n, config.Mihomo.ControllerPipe)); }
            catch { return false; }
        }
        try
        {
            var identity = JsonSerializer.Deserialize<CoreIdentity>(File.ReadAllBytes(IdentityPath));
            if (identity is null || identity.Pid <= 0 || identity.StartTimeUtcTicks <= 0) return false;
            try { using var process = Process.GetProcessById(identity.Pid); return process.HasExited; }
            catch (ArgumentException) { return true; }
        }
        catch { return false; }
    }
    // Uninstall must still identify a running core after its manifest or identity was removed.
    internal static bool ConfirmStoppedForUninstall(GuardConfig config, string dataDir)
    {
        if (HasLocalOwner(config) && !Stop(config).Ok) return false;
        try
        {
            var paths = new List<string>();
            foreach (var process in Process.GetProcesses()) using (process)
            {
                try { paths.Add(TcpOwners.ImagePath(process)); }
                catch (InvalidOperationException) { } // Process exited during enumeration.
                catch (System.ComponentModel.Win32Exception)
                {
                    if (IsManagedCoreProcessName(process.ProcessName)) return false;
                }
            }
            return NoUninstallCore(config, dataDir, paths, TcpOwners.ReadListeners(resolveIdentity: false),
                AnyPipe(n => IsManagedPipeName(n, config.Mihomo.ControllerPipe)));
        }
        catch { return false; }
    }
    internal static bool NoUninstallCore(GuardConfig config, string dataDir, IEnumerable<string> processPaths,
        IEnumerable<OwnedEndpoint> listeners, bool pipeRunning)
    {
        var core = Path.Combine(Path.GetFullPath(dataDir), "core") + Path.DirectorySeparatorChar;
        var ports = new[] { config.Mihomo.ProtectedListener.Port, config.Mihomo.ProbeListener.Port,
            config.Mihomo.ToolsListener.Port, DnsEndpoint.Parse(config.Dns.MihomoDnsListen).Port };
        return !pipeRunning && !processPaths.Any(p => Path.GetFullPath(p).StartsWith(core, StringComparison.OrdinalIgnoreCase))
            && !listeners.Any(l => ports.Contains(l.Local.Port));
    }
    internal static HostResult StartValidated(GuardConfig config, ICoreRuntime runtime, string exe, int timeout = 30)
    {
        if (!HasLocalOwner(config)) return HostResult.Failure("owner-required");
        if (Processes.ContainsKey(Key(config))) return HostResult.Failure("already-running");
        var pipeName = ActivePipeName(config);
        // 清理异常关机留下的同路径、同哈希孤儿自带内核；若是未知第三方占用该管道，仍严格拒绝。
        if (AnyPipe(n => IsManagedPipeName(n, pipeName)))
            CleanupOrphanedBuiltinCore(config);
        // An existing fixed pipe must never receive commands before identity validation.
        if (AnyPipe(n => n.Equals(pipeName, StringComparison.OrdinalIgnoreCase)))
        {
            var pipeFail = HostResult.Failure("foreign-pipe");
            _lastStartFailure = pipeFail;
            return pipeFail;
        }
        ProcessStarter.OwnedProcess? owned = null;
        var failure = "ready";
        string? failureDetail = null;
        var lastStep = "pipe-wait";
        try
        {
            if (!CoreRelease.Verify(exe, CoreRelease.Expected))
            {
                var hashFail = HostResult.Failure("core-hash");
                _lastStartFailure = hashFail;
                return hashFail;
            }
            // 在真正拉起自带内核前先校验 53 端口冲突（如 svchost/SharedAccess 占 0.0.0.0:53），避免白等 30 秒。
            if (runtime is CoreRuntime)
            {
                var dnsEndpoint = DnsEndpoint.Parse(config.Dns.MihomoDnsListen);
                if (BuiltinDns.DescribePort53ConflictOrNull(dnsEndpoint) is { } dnsConflict)
                {
                    var conflict = HostResult.Failure("dns-candidates-exhausted", dnsConflict);
                    _lastStartFailure = conflict;
                    return conflict;
                }
            }
            var paths = BuiltinPaths.For(DataDir);
            owned = runtime.Start(exe, paths.Config, Path.GetDirectoryName(paths.Config)!);
            var process = owned.Process;
            using var stream = File.OpenRead(exe);
            var identity = new CoreIdentity(process.Id, process.StartTime.ToUniversalTime().Ticks, Path.GetFullPath(exe),
                Convert.ToHexString(SHA256.HashData(stream)), pipeName);
            Processes[Key(config)] = new(identity, owned); owned = null;
            new FinalizeFiles().Write(IdentityPath, JsonSerializer.SerializeToUtf8Bytes(identity));
            config.Mihomo.RuntimeConfigPath = paths.Config;
            var deadline = Stopwatch.StartNew();
            var unknownExits = 0;
            while (deadline.Elapsed < TimeSpan.FromSeconds(Math.Clamp(timeout, 1, 30)))
            {
                if (process.HasExited)
                {
                    try { lastStep = $"core-exited:{process.ExitCode}"; }
                    catch { lastStep = "core-exited"; }
                    break;
                }
                try
                {
                    using var client = MihomoClient.FromConfig(config);
                    if (client.TryGetVersion() is null)
                    {
                        lastStep = "pipe-no-version";
                    }
                    else
                    {
                        var finalized = FinalizeRuntime(config, client);
                        // W43 C2: a judged-bad exit is final; an unanswered lookup gets a few more tries.
                        // W54 P0-1: 只要已观测到 ExitUnknown 即记录为 failure，避免 30s 循环到期时因未满 3 次而误返回 "ready" 绕过闭门恢复。
                        if (finalized.Code == ExitDenied) { failure = finalized.Code; break; }
                        if (finalized.Code == ExitUnknown)
                        {
                            failure = ExitUnknown;
                            lastStep = "finalize:" + finalized.Code;
                            if (++unknownExits >= 3) break;
                        }
                        else if (!finalized.Ok)
                        {
                            lastStep = "finalize:" + finalized.Code;
                        }
                        else
                        {
                            var health = DiagnoseHealth(config, runtime);
                            if (health is null)
                            {
                                CorePipeAccess.LastStatus = CorePipeAccess.Record(DataDir, identity.PipeName, identity.Pid) ?? "ok";
                                _lastStartFailure = null;
                                return HostResult.Success();
                            }
                            lastStep = health;
                            if (health == "dns-port-53" && runtime is CoreRuntime)
                            {
                                var dnsEndpoint = DnsEndpoint.Parse(config.Dns.MihomoDnsListen);
                                if (BuiltinDns.DescribePort53ConflictOrNull(dnsEndpoint, null, identity) is { } liveConflict)
                                {
                                    failure = "dns-candidates-exhausted";
                                    failureDetail = liveConflict;
                                    break;
                                }
                            }
                        }
                    }
                }
                catch (Exception ex) { lastStep = "exception:" + ex.GetType().Name; }
                Thread.Sleep(100);
            }
        }
        catch (Exception ex) { lastStep = "start-exception:" + ex.GetType().Name; }
        finally { owned?.Dispose(); }
        Stop(config);
        if (failure == "ready" && failureDetail is null)
            failureDetail = $"自带内核在等待期内未就绪（卡在：{lastStep}）[ready]";
        var fail = HostResult.Failure(failure, failureDetail);
        _lastStartFailure = fail;
        return fail;
    }
    public static HostResult EnsureStarted(GuardConfig config)
    {
        HostResult Record(HostResult result) { _lastStartFailure = result.Ok ? null : result; return result; }
        if (!HasLocalOwner(config)) return Record(HostResult.Failure("owner-required"));
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) return Record(HostResult.Failure("lock"));
        if (ReadIdentity(config) is { } identity && !Processes.ContainsKey(Key(config)))
        {
            try
            {
                var adopted = AdoptTrusted(identity, value =>
                {
                    using var process = Process.GetProcessById(value.Pid);
                    return ProcessStarter.TryAdopt(process);
                });
                if (adopted is not null)
                {
                    Processes[Key(config)] = new(identity, adopted);
                    if (!PipeIdentity.ProcessMatches(identity)) { Stop(config); return Record(HostResult.Failure("identity")); }
                }
                else
                {
                    // 无法纳入新 Job 对象（常见于异常关机或会话恢复后残留）：安全终止经三重验真的旧核并由下方重新拉起。
                    if (!TryStopVerifiedIdentity(identity)) return Record(HostResult.Failure("job-adoption"));
                }
            }
            catch
            {
                if (!TryStopVerifiedIdentity(identity)) return Record(HostResult.Failure("job-adoption"));
            }
        }
        // Recovery precedes accepting even a healthy running generation.
        var recovered = new BuiltinTransaction().Recover(config);
        if (!recovered.Ok) return Record(TryStartClosedFallback(config, recovered));
        if (ReadIdentity(config) is not null && Healthy(config, new CoreRuntime())) return Record(HostResult.Success());
        var started = new BuiltinTransaction().Apply(config, null, null, false);
        return Record(started.Ok ? started : TryStartClosedFallback(config, started));
    }

    /// <summary>
    /// 当自带内核的配置文件与二进制本身合法，但因当前固定线路断网/出口不符导致无法直接放行时，
    /// 允许内核以受控闭门态（Quarantined = true，AEG-PROTECTED 锁定 REJECT）启动运行：
    /// 保证 Claude 绝对断网不泄露的同时，本地 DNS 保护与控制器恢复可用，便于后续自动切换备用线路或手动换线。
    /// </summary>
    internal static HostResult TryStartClosedFallback(GuardConfig config, HostResult failure)
    {
        if (config.Clash.Mode != "builtin" || !HasLocalOwner(config)) return failure;
        if (failure.Code is "dns-candidates-exhausted" or "foreign-pipe" or "core-hash" or "validate"
            or "confirm-overwrite" or "owner-required" or "lock" or "account-transaction")
            return failure;
        try
        {
            var paths = BuiltinPaths.For(DataDir);
            if (!File.Exists(paths.Subscription) || File.Exists(paths.Transaction)) return failure;
            if (BuiltinTransaction.InspectConfig(config) is ScriptState.Foreign or ScriptState.HandEdited) return failure;
            new SubscriptionFiles().SecureDirectory(Path.Combine(DataDir, "core"));
            WriteQuarantined(DataDir, true);
            var closed = new BuiltinTransaction().Apply(config, null, null, false);
            return closed.Ok
                ? HostResult.Success("started-closed", "固定线路当前不可用，自带内核已在安全断网状态下启动；请等待自动切线或手动重新选择线路")
                : failure;
        }
        catch { return failure; }
    }
    internal static ProcessStarter.OwnedProcess? AdoptTrusted(CoreIdentity identity,
        Func<CoreIdentity, ProcessStarter.OwnedProcess?> adopt) => PipeIdentity.ProcessMatches(identity) ? adopt(identity) : null;
    public static HostResult Restart(GuardConfig config, int readyTimeoutSec, bool accountRecovery = false) => !accountRecovery && Accounts.AccountTransaction.BlocksRelease(out var accountReason)
        ? new(false, "account-transaction", accountReason!) : new BuiltinTransaction().Apply(config, null, null, false);
    public static bool IsQuarantined() => ReadQuarantined(DataDir);
    internal static bool ReadQuarantined(string dataDir)
    {
        try { return File.Exists(BuiltinPaths.For(dataDir).State)
            && JsonSerializer.Deserialize<CoreState>(File.ReadAllBytes(BuiltinPaths.For(dataDir).State))?.Quarantined != false; }
        catch { return true; }
    }
    public sealed record CoreState(bool Quarantined);
    public static void SetQuarantined(GuardConfig config, bool quarantined)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs) ?? throw new IOException("其他操作正在进行");
        new SubscriptionFiles().SecureDirectory(Path.Combine(DataDir, "core"));
        WriteQuarantined(DataDir, quarantined);
    }

    /// <summary>紧急隔离快速落盘：使用短超时拿锁，避免在后台测速占锁时延迟 60 秒才执行隔离。</summary>
    internal static bool TrySetQuarantinedFast(GuardConfig config, bool quarantined, int timeoutMs = 1500)
    {
        try
        {
            using var held = ChangeLock.TryEnter(config, timeoutMs);
            new SubscriptionFiles().SecureDirectory(Path.Combine(DataDir, "core"));
            WriteQuarantined(DataDir, quarantined);
            return true;
        }
        catch { return false; }
    }
    internal static void WriteQuarantined(string dataDir, bool quarantined) =>
        new FinalizeFiles().Write(BuiltinPaths.For(dataDir).State, JsonSerializer.SerializeToUtf8Bytes(new CoreState(quarantined)));
    public static HostResult FinalizeRuntime(GuardConfig config, MihomoClient client)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) return HostResult.Failure("lock");
        try
        {
            var rejected = IsQuarantined() || Accounts.AccountTransaction.BlocksRelease(out _) || config.SetupStage == "bootstrap";
            return FinalizeLocked(config, client, rejected, ProbeListenerOwned, ObserveProbe);
        }
        catch { return HostResult.Failure("finalize"); }
    }

    /// <summary>
    /// W61 P1 #3：保持磁盘 <c>core/state.json</c> 隔离标记为 true，先在 12 秒总预算内做最多 2 次 C2 出口预审；
    /// 仅当出口通过判定后才在运行态临时打开 <c>AEG-PROTECTED</c> 供 7901 开门全检（全检通过后再由控制器清磁盘标记）。
    /// </summary>
    public static HostResult ReleaseForRecovery(GuardConfig config, MihomoClient client)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) return HostResult.Failure("lock");
        try
        {
            if (Accounts.AccountTransaction.BlocksRelease(out var accountReason))
                return HostResult.Failure("account-transaction", accountReason);
            if (config.ProtectionIncomplete || config.SetupStage == "bootstrap"
                || File.Exists(Monitor.ProtectionWatch.MarkerPath))
                return HostResult.Failure("protection-incomplete", "系统保护规则尚未完成，请先点「一键修复」完成系统保护");

            if (!client.SetMode("rule") || client.GetMode() != "rule") return HostResult.Failure("finalize");
            if (client.GetGroupNow(ClashProvisioner.ProtectedGroupName) != ClashProvisioner.PinnedGroupName)
            {
                var budget = Stopwatch.StartNew();
                string? problem = null;
                for (var attempt = 0; attempt < 2; attempt++)
                {
                    var remaining = 12_000 - (int)budget.ElapsedMilliseconds;
                    if (remaining <= 500) { problem ??= ExitUnknown; break; }
                    var probeTimeoutSec = Math.Clamp(remaining / 1000, 2, 6);
                    problem = VetPinnedCore(config, client, ProbeListenerOwned,
                        c => ObserveProbe(c, probeTimeoutSec), acquireProbeLock: null, out var probeCloseFailed);
                    if (problem is null || problem == ExitDenied || probeCloseFailed || problem == "finalize") break;
                    if (attempt == 0 && budget.ElapsedMilliseconds < 10_000) Thread.Sleep(800);
                }
                if (problem is not null) return HostResult.Failure(problem);
            }
            if (!client.SelectProxy(ClashProvisioner.ProtectedGroupName, ClashProvisioner.PinnedGroupName)
                || client.GetGroupNow(ClashProvisioner.ProtectedGroupName) != ClashProvisioner.PinnedGroupName
                || GeneralRoute.ReapplyAfterRestart(config, client) is not null)
                return HostResult.Failure("finalize");
            return HostResult.Success();
        }
        catch { return HostResult.Failure("finalize"); }
    }

    // Failure codes of the exit check. Pending and unknown may clear up on a retry; denied never does.
    internal const string ExitPending = "egress-pending", ExitUnknown = "egress-unknown", ExitDenied = "egress-denied";

    /// <summary>
    /// W43 C2: the protected group goes from closed to the pinned node only after that node's
    /// exit, seen through the probe listener, passes <see cref="EgressPolicy.Judge"/>. Until
    /// then the protected listener stays closed (a fresh core starts with REJECT selected). A
    /// group that is already open was vetted when it opened and is left to the monitor.
    /// </summary>
    internal static HostResult FinalizeLocked(GuardConfig config, MihomoClient client, bool rejected,
        Func<GuardConfig, bool> probeReady, Func<GuardConfig, EgressInfo?> observe)
        => FinalizeLocked(config, client, rejected, probeReady, observe, acquireProbeLock: null);

    internal static HostResult FinalizeLocked(GuardConfig config, MihomoClient client, bool rejected,
        Func<GuardConfig, bool> probeReady, Func<GuardConfig, EgressInfo?> observe, Func<IDisposable?>? acquireProbeLock)
    {
        var target = rejected ? "REJECT" : ClashProvisioner.PinnedGroupName;
        if (!client.SetMode("rule") || client.GetMode() != "rule") return HostResult.Failure("finalize");
        if (!rejected && client.GetGroupNow(ClashProvisioner.ProtectedGroupName) != ClashProvisioner.PinnedGroupName
            && VetPinnedCore(config, client, probeReady, observe, acquireProbeLock, out _) is { } problem) return HostResult.Failure(problem);
        if (!client.SelectProxy(ClashProvisioner.ProtectedGroupName, target)
            || client.GetGroupNow(ClashProvisioner.ProtectedGroupName) != target
            || GeneralRoute.ReapplyAfterRestart(config, client) is not null) return HostResult.Failure("finalize");
        return HostResult.Success();
    }

    /// <summary>Null when the pinned node may be released (or the pinned group itself is closed).</summary>
    internal static string? VetPinned(GuardConfig config, MihomoClient client, Func<GuardConfig, bool> probeReady, Func<GuardConfig, EgressInfo?> observe)
        => VetPinnedCore(config, client, probeReady, observe, acquireProbeLock: null, out _);

    internal static string? VetPinnedCore(GuardConfig config, MihomoClient client, Func<GuardConfig, bool> probeReady,
        Func<GuardConfig, EgressInfo?> observe, Func<IDisposable?>? acquireProbeLock, out bool probeCloseFailed)
    {
        probeCloseFailed = false;
        var pinned = client.GetGroupNow(ClashProvisioner.PinnedGroupName);
        // A pinned group with no approved node is closed by construction: opening it releases nothing.
        if (pinned == "REJECT") return null;
        if (string.IsNullOrEmpty(pinned) || pinned != config.Mihomo.PinnedEgress) return "finalize";
        if (!probeReady(config)) return ExitPending;
        // P0 #1: 从选中 AEG-PROBE 到 Close 归零全程独占探测通道锁，防止候选测速并发篡改。
        using var probeHold = acquireProbeLock is not null ? acquireProbeLock() : ProbeLock.TryEnter(ProbeLock.DefaultWaitMs);
        if (probeHold is null) return ExitPending;
        var verdict = EgressVerdict.Unknown;
        try
        {
            if (client.SelectProxy(ClashProvisioner.ProbeGroupName, pinned) && client.GetGroupNow(ClashProvisioner.ProbeGroupName) == pinned
                && observe(config) is { } info)
                verdict = EgressPolicy.Judge(config.Egress, pinned, info, out _);
        }
        catch { verdict = EgressVerdict.Unknown; }
        finally
        {
            // The probe channel ends closed, or the answer does not count.
            if (!ProbeChannel.Close(config, client))
            {
                probeCloseFailed = true;
                verdict = EgressVerdict.Unknown;
            }
        }
        return verdict switch { EgressVerdict.Allowed => null, EgressVerdict.Rejected => ExitDenied, _ => ExitUnknown };
    }

    /// <summary>The probe port must belong to our own core, or the check would vet someone else's path.</summary>
    private static bool ProbeListenerOwned(GuardConfig config)
    {
        if (ReadIdentity(config) is not { } identity) return false;
        var spec = config.Mihomo.ProbeListener;
        return BuiltinDns.Owns(new(System.Net.IPAddress.Parse(spec.BindHost), spec.Port), System.Net.Sockets.ProtocolType.Tcp,
            TcpOwners.ReadListeners(), identity);
    }

    private static EgressInfo? ObserveProbe(GuardConfig config) => ObserveProbe(config, null);

    private static EgressInfo? ObserveProbe(GuardConfig config, int? maxTimeoutSec)
    {
        // W54 P0-1: 启动放行前的探针采用短单端点超时预算（≤6 秒），防止 15s×多端点撑爆 StartValidated 30 秒总预算。
        var ceiling = maxTimeoutSec is { } m ? Math.Clamp(m, 2, 6) : 6;
        var perEndpoint = config.Egress.ProbeEndpoints.Count > 1 && maxTimeoutSec is not null
            ? Math.Clamp(ceiling / Math.Min(2, config.Egress.ProbeEndpoints.Count), 2, 4)
            : ceiling;
        var fast = new EgressSection
        {
            Expected = config.Egress.Expected,
            Confirmed = config.Egress.Confirmed,
            AllowedAsns = config.Egress.AllowedAsns,
            AllowedCountries = config.Egress.AllowedCountries,
            ProbeEndpoints = config.Egress.ProbeEndpoints,
            AdviceEndpoint = config.Egress.AdviceEndpoint,
            ProbeIntervalSec = config.Egress.ProbeIntervalSec,
            ProbeTimeoutSec = Math.Clamp(config.Egress.ProbeTimeoutSec, 2, perEndpoint)
        };
        return EgressProbe.Observe(fast, config.Mihomo.ProbeListener.Port, out _);
    }
    internal static bool Healthy(GuardConfig config, ICoreRuntime runtime, bool accountRelease = false, bool quarantineRelease = false)
        => DiagnoseHealth(config, runtime, accountRelease, quarantineRelease) is null;

    /// <summary>诊断自带内核运行状态并返回精确阶段码，健康时返回 null。</summary>
    internal static string? DiagnoseHealth(GuardConfig config, ICoreRuntime runtime, bool accountRelease = false, bool quarantineRelease = false)
        => DiagnoseHealthCore(config, runtime, accountRelease, quarantineRelease, DataDir, null, null, null, null);

    /// <summary>支持测试注入只读环境观测的诊断实现；生产路径全部使用真实状态。</summary>
    internal static string? DiagnoseHealthCore(
        GuardConfig config,
        ICoreRuntime runtime,
        bool accountRelease,
        bool quarantineRelease,
        string dataDir,
        Func<GuardConfig, CoreIdentity?>? readIdentity,
        Func<IReadOnlyList<OwnedEndpoint>>? readListeners,
        Func<GuardConfig, string?>? getMode,
        Func<bool>? accountBlocksRelease)
    {
        try
        {
            var identity = readIdentity is not null ? readIdentity(config) : ReadIdentity(config);
            if (identity is null) return "identity-missing";
            var configState = BuiltinTransaction.InspectConfig(config, dataDir);
            if (configState != ScriptState.Current) return $"config-state:{configState}";
            var listeners = readListeners is not null ? readListeners() : TcpOwners.ReadListeners();
            var dnsEndpoint = DnsEndpoint.Parse(config.Dns.MihomoDnsListen);
            var dns = RuntimeDnsConfig.TryLoad(config.Mihomo.RuntimeConfigPath);
            if (dns is null || !DnsEndpoint.Parse(dns.Listen).Equals(dnsEndpoint)) return "dns-config-mismatch";
            if (new[] { System.Net.Sockets.ProtocolType.Tcp, System.Net.Sockets.ProtocolType.Udp }
                .Any(protocol => !BuiltinDns.Owns(dnsEndpoint, protocol, listeners, identity))) return "dns-port-53";
            if (new[] { config.Mihomo.ProtectedListener, config.Mihomo.ProbeListener, config.Mihomo.ToolsListener }
                .Any(spec => !BuiltinDns.Owns(new(System.Net.IPAddress.Parse(spec.BindHost), spec.Port), System.Net.Sockets.ProtocolType.Tcp, listeners, identity))) return "listener-port";
            var mode = getMode is not null ? getMode(config) : ReadMode(config);
            if (mode != "rule") return "mode-not-rule";
            var state = runtime.Read(config);
            if (global::Aeg.Core.Install.Finalize.ClosedPinned(state))
            {
                var closedErr = global::Aeg.Core.Install.Finalize.ValidateRuntime(config, global::Aeg.Core.Install.Finalize.ForClosedValidation(config, state));
                return closedErr is null ? null : $"validate-runtime:{closedErr}";
            }
            var quarantined = ReadQuarantined(dataDir);
            var blockedByAccount = accountBlocksRelease is not null ? accountBlocksRelease() : Accounts.AccountTransaction.BlocksRelease(out _);
            if (!quarantineRelease && quarantined || !accountRelease && blockedByAccount || config.SetupStage == "bootstrap")
            {
                if (state.Protected?.Now != "REJECT" || state.Probe?.Now != "REJECT") return "quarantine-group-not-reject";
                state = state with { Protected = state.Protected with { Now = ClashProvisioner.PinnedGroupName } };
                if (config.SetupStage == "bootstrap" && state.Pinned?.Members.SequenceEqual(new[] { "REJECT" }) == true && state.Pinned.Now == "REJECT")
                    state = state with { Pinned = new(new[] { config.Mihomo.PinnedEgress }, config.Mihomo.PinnedEgress) };
            }
            var err = global::Aeg.Core.Install.Finalize.ValidateRuntime(config, state);
            return err is null ? null : $"validate-runtime:{err}";
        }
        catch (Exception ex) { return $"exception:{ex.GetType().Name}"; }
    }

    private static string? ReadMode(GuardConfig config)
    {
        using var client = MihomoClient.FromConfig(config);
        return client.GetMode();
    }
}
