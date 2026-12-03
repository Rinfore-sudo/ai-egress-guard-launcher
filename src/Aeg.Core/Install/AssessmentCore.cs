using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Aeg.Core.Mihomo;
using Aeg.Core.Win;
using Aeg.Core.Clash;
using YamlDotNet.RepresentationModel;

namespace Aeg.Core.Install;

public static class ProxiesBlock
{
    public static IReadOnlyList<string>? Extract(IReadOnlyList<string> lines)
    {
        var start = -1;
        for (var i = 0; i < lines.Count; i++)
            if (System.Text.RegularExpressions.Regex.IsMatch(lines[i], @"^proxies:\s*(?:#.*)?$")) { start = i; break; }
        if (start < 0) return null;
        var end = start + 1;
        for (; end < lines.Count; end++)
        {
            var line = lines[end];
            if (line.Length == 0 || char.IsWhiteSpace(line[0]) || line.StartsWith('#') || line.StartsWith("- ")) continue;
            break;
        }
        return lines.Skip(start).Take(end - start).ToArray();
    }
}

public sealed record AssessmentListener(string Name, int Port);

public static class AssessmentCoreConfig
{
    /// <summary>
    /// W45: the test core used to run with DNS off, so line server names went to the system resolver.
    /// Behind another proxy's TUN mode that answers fake 198.18.x addresses and every line "fails"
    /// (VM 2026-11-17: 172 of 172). Now the names are looked up over encrypted DNS only, the
    /// subscription's own first; no local DNS listener, no fake-ip, no hosts files.
    /// </summary>
    internal static YamlMappingNode Dns(IReadOnlyList<string> encrypted, IReadOnlyList<string> lineServers) => new()
    {
        { "enable", BuiltinConfig.Flag(true) }, { "ipv6", BuiltinConfig.Flag(false) },
        { "enhanced-mode", BuiltinConfig.Text("redir-host") },
        { "use-hosts", BuiltinConfig.Flag(false) }, { "use-system-hosts", BuiltinConfig.Flag(false) },
        { "default-nameserver", BuiltinConfig.Strings(encrypted) }, { "nameserver", BuiltinConfig.Strings(encrypted) },
        { "proxy-server-nameserver", BuiltinConfig.Strings(lineServers) }
    };

    private static IReadOnlyList<string> Encrypted(IReadOnlyList<string>? encrypted) => encrypted is { Count: > 0 } ? encrypted : new DnsSection().EncryptedNameservers;

    public static string Build(SubscriptionNodes nodes, IReadOnlyList<AssessmentListener> listeners, string pipeName, string password,
        IReadOnlyList<string>? encryptedNameservers = null)
    {
        var encrypted = Encrypted(encryptedNameservers);
        var entries = new YamlSequenceNode();
        foreach (var listener in listeners)
        {
            if (!nodes.Names.Contains(listener.Name, StringComparer.Ordinal)) throw new InvalidOperationException("测试节点不在订阅中");
            entries.Add(new YamlMappingNode {
                { "name", BuiltinConfig.Text("a" + entries.Children.Count) }, { "type", BuiltinConfig.Text("mixed") },
                { "listen", BuiltinConfig.Text("127.0.0.1") }, { "port", BuiltinConfig.Number(listener.Port) },
                { "proxy", BuiltinConfig.Text(listener.Name) },
                { "users", new YamlSequenceNode(new YamlMappingNode { { "username", BuiltinConfig.Text("aeg") }, { "password", BuiltinConfig.Text(password) } }) }
            });
        }
        return BuiltinConfig.Serialize(new YamlMappingNode {
            { "allow-lan", BuiltinConfig.Flag(false) }, { "mode", BuiltinConfig.Text("rule") },
            { "log-level", BuiltinConfig.Text("warning") }, { "ipv6", BuiltinConfig.Flag(false) },
            { "external-controller-pipe", BuiltinConfig.Text(@"\\.\pipe\" + pipeName) },
            { "dns", Dns(encrypted, ClashSubscription.LineServerDns(nodes, encrypted)) },
            { "listeners", entries }, { "proxies", new YamlSequenceNode(nodes.Nodes) },
            { "rules", BuiltinConfig.Strings(["MATCH,REJECT"]) }
        });
    }

    public static string Quote(string text)
    {
        var result = new StringBuilder("\"");
        foreach (var c in text)
            if (c is '\\' or '"') result.Append('\\').Append(c);
            else if (char.IsControl(c)) result.Append("\\x").Append(((int)c).ToString("X2"));
            else result.Append(c);
        return result.Append('"').ToString();
    }

    public static string Build(IReadOnlyList<string> block, IReadOnlyList<AssessmentListener> listeners, string pipeName, string password)
    {
        var yaml = new StringBuilder("allow-lan: false\nmode: rule\nlog-level: warning\nipv6: false\n");
        yaml.Append("external-controller-pipe: ").AppendLine(Quote(@"\\.\pipe\" + pipeName));
        // W45: same DNS as the node-tree variant (no subscription DNS is known here).
        var encrypted = Encrypted(null);
        yaml.Append(BuiltinConfig.Serialize(new YamlMappingNode { { "dns", Dns(encrypted, encrypted) } }));
        yaml.Append("listeners:");
        if (listeners.Count == 0) yaml.Append(" []");
        yaml.AppendLine();
        for (var i = 0; i < listeners.Count; i++)
        {
            var listener = listeners[i];
            yaml.Append($"- name: a{i}\n  type: mixed\n  listen: 127.0.0.1\n  port: {listener.Port}\n  proxy: ")
                .AppendLine(Quote(listener.Name)).Append("  users:\n  - username: aeg\n    password: ").AppendLine(Quote(password));
        }
        foreach (var line in block) yaml.AppendLine(line);
        return yaml.Append("rules:\n- MATCH,REJECT\n").ToString();
    }
}

public sealed class AssessmentCore : IDisposable
{
    private static readonly object CleanupGate = new();
    private readonly string _directory;
    private readonly Action<string> _report;
    private FileStream? _lease;
    private readonly Dictionary<string, int> _ports = new(StringComparer.Ordinal);
    private ProcessStarter.OwnedProcess? _process;
    public string Password { get; } = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));
    public MihomoClient Client { get; private set; } = null!;
    private AssessmentCore(string directory, Action<string> report) { _directory = directory; _report = report; }
    public int PortFor(string name) => _ports[name];

    public static string ResolveExe(GuardConfig config, CancellationToken cancellationToken = default)
    {
        var source = Path.Combine(AppContext.BaseDirectory, "core", "mihomo.exe");
        if (File.Exists(source)) return CoreRelease.EnsureInstalled(AppContext.BaseDirectory, AuditLog.UserDataDir(), cancellationToken);
        if (config.Clash.Mode == "builtin") throw new InvalidOperationException("安装包缺少已校验的内核");
        source = config.Clash.MihomoExe;
        if (string.IsNullOrWhiteSpace(source) || !File.Exists(source)) throw new InvalidOperationException("找不到 Mihomo 内核，请安装内核或配置 Mihomo 路径");
        // Legacy Verge fallback is locally hashed, never labelled as the fixed official release.
        return CoreRelease.InstallCopy(source, AuditLog.UserDataDir(), CoreRelease.Hash(source, cancellationToken), cancellationToken);
    }

    public static AssessmentCore Start(string exe, string sourceYamlPath, IReadOnlyList<string> nodeNames, string userDataDir)
        => Start(exe, sourceYamlPath, nodeNames, userDataDir, CancellationToken.None, TimeSpan.FromMinutes(2));

    public static AssessmentCore Start(string exe, string sourceYamlPath, IReadOnlyList<string> nodeNames, string userDataDir,
        CancellationToken cancellationToken, TimeSpan budget)
    {
        var elapsed = Stopwatch.StartNew();
        using var deadline = new AssessmentBudget(cancellationToken, budget);
        deadline.Check();
        var nodes = ClashSubscription.Parse(File.ReadAllText(sourceYamlPath));
        deadline.Check();
        return Start(exe, nodes, nodeNames, userDataDir, cancellationToken, budget - elapsed.Elapsed);
    }

    public static AssessmentCore Start(string exe, SubscriptionNodes nodes, IReadOnlyList<string> nodeNames, string userDataDir,
        CancellationToken cancellationToken, TimeSpan budget, IReadOnlyList<string>? encryptedNameservers = null)
    {
        using var deadline = new AssessmentBudget(cancellationToken, budget);
        var core = new AssessmentCore(Path.Combine(Path.GetFullPath(userDataDir), "assess", Guid.NewGuid().ToString("N")),
            status => RecordCleanup(userDataDir, status));
        try
        {
            deadline.Check();
            // Create with a protected ACL before writing any node credentials.
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            lock (CleanupGate)
            {
                if (!SafeDirectory(core._directory)) throw new IOException("测试目录路径不安全");
                Directory.CreateDirectory(Path.GetDirectoryName(core._directory)!);
                FileSystemAclExtensions.CreateDirectory(security, core._directory);
                core._lease = new FileStream(Path.Combine(core._directory, ".active"), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            }
            var hash = CoreRelease.Hash(exe, deadline.Token);
            var parent = Path.GetFileName(Path.GetDirectoryName(exe));
            if (parent?.Length == 64 && !string.Equals(parent, hash, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("测试内核来源摘要已改变");
            // Each session owns a separate executable, even when the main executable is locked.
            exe = CoreRelease.InstallCopy(exe, core._directory, hash, deadline.Token);
            var reservations = new List<TcpListener>();
            try
            {
                foreach (var name in nodeNames.Distinct(StringComparer.Ordinal))
                {
                    deadline.Check();
                    var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start(); reservations.Add(listener);
                    core._ports.Add(name, ((IPEndPoint)listener.LocalEndpoint).Port);
                }
                var pipe = "aeg-assess-" + Guid.NewGuid().ToString("N");
                var path = Path.Combine(core._directory, "config.yaml");
                File.WriteAllText(path, AssessmentCoreConfig.Build(nodes, core._ports.Select(p => new AssessmentListener(p.Key, p.Value)).ToArray(), pipe, core.Password, encryptedNameservers), new UTF8Encoding(false));
                var env = Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>()
                    .ToDictionary(p => (string)p.Key, p => (string)p.Value!, StringComparer.OrdinalIgnoreCase);
                foreach (var key in new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY" }) env.Remove(key);
                CorePipeAccess.Apply(env); // W43 C3
                var args = $"-d \"{core._directory}\" -f \"{path}\"";
                deadline.Check();
                using (var check = ProcessStarter.StartInJob(exe, "-t " + args, core._directory, env))
                {
                    WaitForValidation(check.Process, deadline);
                }
                foreach (var reservation in reservations) reservation.Stop();
                deadline.Check();
                core._process = ProcessStarter.StartInJob(exe, args, core._directory, env);
                // Delay requests allow the core four seconds; transport must wait for that response.
                core.Client = new MihomoClient(new PipeTransport(pipe, null, TimeSpan.FromSeconds(6),
                    expectedServerPid: core._process.Process.Id, connectTimeoutMs: 200,
                    cancellationToken: deadline.Token));
                var ready = Stopwatch.StartNew();
                while (ready.Elapsed < TimeSpan.FromSeconds(10))
                {
                    deadline.Check();
                    if (core._process.Process.HasExited) throw new InvalidOperationException("测试内核提前退出");
                    if (core.Client.TryGetVersion() is not null)
                    {
                        deadline.Check();
                        core.Client.Dispose();
                        core.Client = new MihomoClient(new PipeTransport(pipe, null, TimeSpan.FromSeconds(6),
                            expectedServerPid: core._process.Process.Id, connectTimeoutMs: 200));
                        CorePipeAccess.Record(userDataDir, pipe, core._process.Process.Id); // W43 C3: log only
                        return core;
                    }
                    deadline.Token.WaitHandle.WaitOne(50);
                }
                throw new TimeoutException("测试内核在 10 秒内未就绪");
            }
            finally { foreach (var reservation in reservations) reservation.Stop(); }
        }
        catch (Exception ex)
        {
            core.Dispose();
            if (ex is OperationCanceledException or TimeoutException) throw;
            // Filesystem and serializer exceptions can contain private source fields or paths.
            throw new InvalidOperationException("测试内核启动失败，请重试");
        }
    }

    public void Dispose()
    {
        Client?.Dispose();
        try { _process?.Dispose(); }
        finally
        {
            _process = null;
            lock (CleanupGate) { _lease?.Dispose(); _lease = null; DeleteDirectory(_directory, _report); }
        }
    }

    internal static void WaitForValidation(Process process, AssessmentBudget budget)
    {
        var elapsed = Stopwatch.StartNew();
        while (!process.WaitForExit(25))
        {
            budget.Check();
            if (elapsed.Elapsed >= TimeSpan.FromSeconds(10)) throw new TimeoutException("测试内核配置校验超时");
        }
        budget.Check();
        if (process.ExitCode != 0) throw new InvalidOperationException("测试内核配置校验失败");
    }

    internal static bool SafeDirectory(string path)
    {
        var full = Path.GetFullPath(path);
        if (!Guid.TryParseExact(Path.GetFileName(full), "N", out _) ||
            !string.Equals(Path.GetFileName(Path.GetDirectoryName(full)), "assess", StringComparison.OrdinalIgnoreCase)) return false;
        for (var current = full; current is not null; current = Path.GetDirectoryName(current))
            if (Directory.Exists(current) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) return false;
        return true;
    }

    private static bool HasReparsePoint(string path)
    {
        foreach (var entry in Directory.EnumerateFileSystemEntries(path))
        {
            var attributes = File.GetAttributes(entry);
            if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                ((attributes & FileAttributes.Directory) != 0 && HasReparsePoint(entry))) return true;
        }
        return false;
    }

    internal static bool DeleteDirectory(string path, Action<string>? report)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (!SafeDirectory(path)) { Report(report, "cleanup-unsafe-path"); return false; }
                if (!Directory.Exists(path)) return true;
                if (HasReparsePoint(path)) { Report(report, "cleanup-reparse-point"); return false; }
                var leasePath = Path.Combine(path, ".active");
                // Active sessions hold this file without sharing, including in other launcher processes.
                if (File.Exists(leasePath))
                    using (new FileStream(leasePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) { }
                Directory.Delete(path, true);
                return true;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            if (attempt < 2) Thread.Sleep(100);
        }
        Report(report, "cleanup-pending");
        return false;
    }

    private static void Report(Action<string>? report, string status)
    {
        try { report?.Invoke(status); } catch { Trace.WriteLine("assessment-cleanup-report-failed"); }
    }

    private static void RecordCleanup(string userDataDir, string status)
        => new AuditLog(Path.Combine(userDataDir, "audit")).Write("assessment_cleanup", new { status });

    public static void CleanupStale(string userDataDir, Action<string>? report = null)
    {
        var root = Path.Combine(Path.GetFullPath(userDataDir), "assess");
        if (!Directory.Exists(root)) return;
        report ??= status => RecordCleanup(userDataDir, status);
        lock (CleanupGate)
        {
            try
            {
                // Check ancestors before enumerating a potentially redirected assess root.
                if (!SafeDirectory(Path.Combine(root, Guid.Empty.ToString("N")))) { Report(report, "cleanup-unsafe-path"); return; }
                foreach (var directory in Directory.GetDirectories(root)) DeleteDirectory(directory, report);
            }
            catch (IOException) { Report(report, "cleanup-pending"); }
            catch (UnauthorizedAccessException) { Report(report, "cleanup-pending"); }
        }
    }
}

internal sealed class AssessmentBudget : IDisposable
{
    private readonly CancellationToken _external;
    private readonly CancellationTokenSource _timeout;
    internal CancellationToken Token => _timeout.Token;
    internal AssessmentBudget(CancellationToken external, TimeSpan budget)
    {
        _external = external;
        _timeout = CancellationTokenSource.CreateLinkedTokenSource(external);
        var work = (budget < TimeSpan.FromMinutes(2) ? budget : TimeSpan.FromMinutes(2)) - TimeSpan.FromSeconds(2);
        if (work <= TimeSpan.Zero) _timeout.Cancel(); else _timeout.CancelAfter(work);
    }
    internal void Check()
    {
        _external.ThrowIfCancellationRequested();
        if (Token.IsCancellationRequested) throw new TimeoutException("节点测试已到总时间上限");
    }
    public void Dispose() => _timeout.Dispose();
}
