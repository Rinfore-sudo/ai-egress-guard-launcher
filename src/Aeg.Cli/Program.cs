using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Apps;
using Aeg.Core.Browser;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Mihomo;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;
using Aeg.Core.Win;
using Aeg.Core.Install;

namespace Aeg.Cli;

internal static class Program
{
    private static int Main(string[] args)
    {
        SystemShutdown.SuppressErrorDialogs();
        if (SystemShutdown.IsShuttingDown && args.Length > 0 && args[0].Equals("watchdog", StringComparison.OrdinalIgnoreCase))
            return 0;
        Console.OutputEncoding = System.Text.Encoding.UTF8;

        // The launcher starts an elevated aeg directly (no wrapper script) and cannot read its
        // console, so it passes "--elevated-log <id>" and everything printed goes to that log
        // instead (W43 A1). The option is removed before any command sees the arguments.
        args = ElevatedLog.Strip(args, out var logId);
        if (logId is null) return Run(args);
        if (!ElevatedLog.IsValidId(logId))
        {
            Console.Error.WriteLine("错误: --elevated-log 的值不合规");
            return 1;
        }
        using var capture = ElevatedLog.Begin(logId);
        try { return Run(args); }
        catch (Exception ex)
        {
            // Run reports command failures itself; this is for anything outside it, which used
            // to reach the log through the wrapper's "2>&1".
            Console.WriteLine($"错误: {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }

    private static int Run(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintHelp();
            return args.Length == 0 ? 1 : 0;
        }

        var command = args[0].ToLowerInvariant();
        var options = ParseOptions(args.Skip(1).ToArray());

        // Sub-commands for "browser" arrive as a positional arg ("aeg browser install"), which
        // ParseOptions ignores (it only reads --flags). Fold the first positional into "sub".
        if (command is "browser" or "egress" && args.Length > 1 && !args[1].StartsWith("--"))
            options["sub"] = args[1].ToLowerInvariant();

        try
        {
            return command switch
            {
                "recon" => Commands.Recon(options),
                "doctor" => Doctor(),
                "uninstall" => UninstallPlan(args),
                "selftest" => Commands.SelfTest(options),
                "audit" => Commands.Audit(options),
                "arm" => Commands.Arm(options),
                "protect" => Commands.Arm(options),
                "reauthorize-desktop" => Commands.ReauthorizeDesktop(options),
                "auto-timezone" => options.GetValueOrDefault("mode") is "on" or "off"
                    ? WindowsAutoTimeZone.Set(options["mode"] == "on") ? 0 : 1 : 1,
                "disarm" => Commands.Disarm(options),
                "monitor" => Commands.Monitor(options),
                "launch" => Commands.Launch(options),
                "reset" => Commands.Reset(options),
                "provision" => Commands.Provision(options),
                "browser" => Commands.Browser(options),
                "status" => Commands.Status(options),
                "egress" => Commands.Egress(options),
                "failover" => Commands.Failover(options),
                "clash-service" => Commands.ClashService(options),
                "watchdog" => Commands.Watchdog(options),
                "experiment" => Commands.Experiment(options),
                _ => Unknown(command)
            };
        }
        catch (Exception ex)
        {
            Console.WriteLine($"错误: {ex.Message}");
            return 1;
        }
    }

    private static int Unknown(string command)
    {
        Console.WriteLine($"未知命令: {command}");
        PrintHelp();
        return 1;
    }

    private static int Doctor()
    {
        var report = EnvironmentDiscovery.Evaluate(EnvironmentDiscovery.Collect());
        foreach (var item in report.Items) Console.WriteLine($"{item.Level}  {item.Title}：{item.Detail}");
        return report.HasBlock ? 2 : 0;
    }

    private static int UninstallPlan(string[] args)
    {
        if (args.Length != 2 || args[1] != "--plan") { Console.WriteLine("仅支持 aeg uninstall --plan（只读预览），请从启动器卸载"); return 1; }
        var data = AuditLog.UserDataDir();
        GuardConfig? config = null;
        foreach (var path in Commands.DefaultConfigPaths())
            if (File.Exists(path)) { try { config = GuardConfig.Load(path); } catch { } if (config is not null) break; }
        var plan = Uninstaller.Plan(Uninstaller.Capture(data, config));
        Console.WriteLine("卸载计划（只读，未执行任何步骤）");
        foreach (var step in plan.Steps)
            Console.WriteLine($"{step.Id}: {step.Description} | 重启Clash={step.RestartClash} 管理员={step.Administrator} 可选={step.Optional} 默认执行={step.DefaultExecute}" + (step.SkipReason is null ? "" : " | 跳过：" + step.SkipReason));
        return 0;
    }

    private static Dictionary<string, string?> ParseOptions(string[] args)
    {
        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith("--")) continue;
            var key = arg[2..];
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--"))
            {
                result[key] = args[i + 1];
                i++;
            }
            else
            {
                result[key] = "true";
            }
        }
        return result;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
AI Egress Guard - launch gate and egress isolation for protected AI clients

  aeg recon                 Read-only environment snapshot (no config needed)
  aeg doctor                Read-only setup environment checks
  aeg uninstall --plan      Read-only uninstall preview (execution is launcher only)
  aeg selftest              Firewall self-test (requires admin)
  aeg audit  [options]      Run the launch gate checks (read-only)
  aeg arm                   Write armed firewall rules (requires admin)
  aeg protect               Alias of arm: firewall rules + NRPT in one elevation
  aeg disarm                Remove the AiEgressGuard rule group (requires admin)
  aeg status                Show rule group, NRPT and controller state
  aeg monitor [options]     Run the runtime monitor loop (requires admin for quarantine)
  aeg reset                 Leave quarantine: restore armed rules, reselect pinned egress
  aeg launch [--restart]    Gate check, then start Claude Desktop pinned to the listener
  aeg provision [--force]   Write the managed enhancement script and restart Clash Verge
  aeg egress list           Pinned node, candidates, confirmed egress per node, live delays
  aeg egress set [--candidates <kw1,kw2,...>] [--asn <AS..> --country <CC>]
                            Failover order by node-name keyword; ASN + country egress rule
  aeg egress confirm --ip <ip> [--node <name>]
                            Add a confirmed egress IP for a node (default: pinned node)
  aeg clash-service         Start Clash Verge's Windows service (requires admin)
  aeg failover [--to <name>] Switch pinned node to the first reachable candidate (or --to),
                            restarting Clash Verge
  aeg browser install       Download + verify + install the dedicated Firefox ESR
  aeg browser launch        Open the dedicated browser to claude.ai
  aeg browser status        Show browser install state and policy hash

Options:
  --config <path>           Config file (default: %LOCALAPPDATA%\AiEgressGuard\guard.config.json,
                            then %LOCALAPPDATA%\AiEgressGuard\p0\guard.config.json)
  --probe                   Include the egress probe in the audit
  --json                    Machine-readable output for audit/status
  --force                   (provision) overwrite a tampered managed script
  --once                    (monitor) run one tick and exit
  --ticks <n>               (monitor) run n ticks and exit
""");
    }
}

internal static class Commands
{
    public static int SelfTest(Dictionary<string, string?> options)
    {
        if (!AdminCheck.IsElevated()) { Console.WriteLine("防火墙自检需要管理员权限"); return 1; }
        var config = TryLoadConfig(options, out var error);
        if (config is null) { Console.WriteLine(error); return 1; }
        var probe = Path.Combine(AppContext.BaseDirectory, "aeg-probe.exe");
#if DEBUG
        // Dev layout (debug builds only): an elevated release build must not copy and run a
        // probe it finds by walking up the folder tree (W43 A4).
        if (!File.Exists(probe))
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src", "Aeg.Probe"))) dir = dir.Parent;
            if (dir is not null) probe = Path.Combine(dir.FullName, "src", "Aeg.Probe", "bin", "Release", "net8.0-windows", "aeg-probe.exe");
        }
#endif
        if (!File.Exists(probe)) { Console.WriteLine("找不到 aeg-probe.exe"); return 1; }
        var result = FirewallSelfTest.Run(config, probe);
        foreach (var (name, item) in result.Items) Console.WriteLine($"{name}{(item.Information ? "（信息）" : "")}  {item.Status}  {item.Detail}");
        return FirewallSelfTest.ExitCode(result);
    }
    /// <summary>
    /// Where the config is looked for without --config: the user's own data folder only.
    /// %ProgramData%\AiEgressGuard can be created by any account on the machine, and an elevated
    /// aeg must not take its orders from there (W43 A3).
    /// </summary>
    public static string[] DefaultConfigPaths()
    {
        var data = AuditLog.UserDataDir();
        return [Path.Combine(data, "guard.config.json"), Path.Combine(data, "p0", "guard.config.json")];
    }

    private static GuardConfig? TryLoadConfig(Dictionary<string, string?> options, out string? error)
    {
        error = null;
        var defaults = DefaultConfigPaths();
        var path = options.GetValueOrDefault("config") ?? defaults.FirstOrDefault(File.Exists) ?? defaults[0];

        if (!File.Exists(path))
        {
            error = $"未找到配置文件: {path}";
            return null;
        }

        try { return GuardConfig.Load(path); }
        catch (Exception ex)
        {
            error = "配置无效: " + ex.Message;
            return null;
        }
    }

    // ------------------------------------------------------------------ recon
    public static int Recon(Dictionary<string, string?> options)
    {
        Console.WriteLine("AI Egress Guard - 环境快照（只读）");
        Console.WriteLine();

        using var facts = Discovery.CollectFacts();
        var root = facts.RootElement;

        Console.WriteLine("网络:");
        foreach (var nic in Aeg.Core.Win.WindowsFacts.Arr(root, "interfaces"))
        {
            Console.WriteLine($"  {Aeg.Core.Win.WindowsFacts.Str(nic, "alias")}  dhcp={Aeg.Core.Win.WindowsFacts.Str(nic, "dhcp")}");
            var dns = Aeg.Core.Win.WindowsFacts.StrArr(nic, "dnsV4");
            Console.WriteLine($"    DNS 服务器数={dns.Count}");
        }
        Console.WriteLine($"  IPv6 全局地址={Aeg.Core.Win.WindowsFacts.Bool(root, "ipv6Global")}  " +
                          $"默认路由={Aeg.Core.Win.WindowsFacts.Bool(root, "ipv6DefaultRoute")}");

        Console.WriteLine();
        Console.WriteLine("防火墙:");
        Console.WriteLine($"  MpsSvc={Aeg.Core.Win.WindowsFacts.Str(root, "mpsSvc")}  " +
                          $"本项目规则数={Aeg.Core.Win.WindowsFacts.Int(root, "aegRuleCount")}");
        var thirdParty = Aeg.Core.Win.WindowsFacts.StrArr(root, "thirdPartyFirewall");
        Console.WriteLine($"  第三方防火墙={thirdParty.Count}");
        Console.WriteLine($"  DNS Client 日志={Aeg.Core.Win.WindowsFacts.Bool(root, "dnsClientLogEnabled")}");

        Console.WriteLine();
        Console.WriteLine("NRPT:");
        Console.WriteLine($"  有效策略条数={Aeg.Core.Win.WindowsFacts.Arr(root, "nrptEffective").Count}");

        Console.WriteLine();
        Console.WriteLine("受保护对象:");
        if (root.TryGetProperty("claudeDesktop", out var desktop)
            && desktop.TryGetProperty("appx", out var appx) && appx.ValueKind == JsonValueKind.Array)
        {
            foreach (var pkg in appx.EnumerateArray())
                Console.WriteLine($"  Desktop {Aeg.Core.Win.WindowsFacts.Str(pkg, "version")} " +
                                  $"@ {Aeg.Core.Win.WindowsFacts.Str(pkg, "location")}");
        }
        if (root.TryGetProperty("claudeCode", out var code))
        {
            Console.WriteLine($"  Code 原生={Aeg.Core.Win.WindowsFacts.Bool(code, "nativeExists")}  " +
                              $"npm 包存在={Aeg.Core.Win.WindowsFacts.Bool(code, "npmClaudeCode")}");
            var (ok, detail) = ProtectedAppResolver.CheckClaudeCodeIsNative(root);
            Console.WriteLine($"  Code PATH 判定: {(ok ? "原生" : "非原生")} - {detail}");
        }

        Console.WriteLine();
        Console.WriteLine("控制器:");
        Console.WriteLine($"  管道={Discovery.PipeName ?? "(未发现)"}");

        var cfg = TryLoadConfig(options, out _);
        if (cfg is not null)
        {
            Console.WriteLine();
            Console.WriteLine("配置:");
            Console.WriteLine($"  文件={Path.GetFileName(cfg.Path)}  保护组={cfg.Mihomo.ProtectedGroup}");
        }
        return 0;
    }

    // ----------------------------------------------------------------- audit
    public static int Audit(Dictionary<string, string?> options)
    {
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null)
        {
            Console.WriteLine(error);
            Console.WriteLine("先运行 `aeg recon` 查看环境，或提供 --config。");
            return 1;
        }

        var probe = options.ContainsKey("probe");
        var json = options.ContainsKey("json");

        using var facts = Discovery.CollectFacts();
        var outcome = PreflightRunner.Run(cfg, facts.RootElement, probe);
        var apps = outcome.Apps;
        var results = outcome.Results;
        var version = outcome.MihomoVersion;

        if (json) return PrintJson(results);

        Console.WriteLine($"AI Egress Guard 审计  {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        Console.WriteLine($"控制器版本: {version ?? "(不可用)"}   受保护对象: {apps.Count}   探测: {(probe ? "开启" : "关闭")}");
        Console.WriteLine();

        foreach (var r in results)
        {
            var color = r.Status switch
            {
                CheckStatus.Pass => ConsoleColor.Green,
                CheckStatus.Verified => ConsoleColor.DarkGreen,
                CheckStatus.Fail => ConsoleColor.Red,
                CheckStatus.Unverified => ConsoleColor.DarkYellow,
                CheckStatus.Gap => ConsoleColor.Magenta,
                _ => ConsoleColor.Gray
            };
            Console.ForegroundColor = color;
            var label = r.Status switch
            {
                CheckStatus.Pass => "PASS",
                CheckStatus.Verified => "VERIFIED",
                CheckStatus.Untested => "UNTESTED",
                CheckStatus.Gap => "GAP",
                CheckStatus.Fail => "FAIL",
                _ => "UNVERIFIED"
            };
            Console.Write($"{label,-11}");
            Console.ResetColor();
            Console.WriteLine($"{r.Id}  {r.Title}");
            if (r.Detail.Length > 0) Console.WriteLine($"           {r.Detail}");
        }

        var blocking = results.Where(r => r.BlocksLaunch).ToList();
        var counts = results.GroupBy(r => r.Status).ToDictionary(g => g.Key, g => g.Count());

        Console.WriteLine();
        Console.WriteLine($"汇总: PASS={counts.GetValueOrDefault(CheckStatus.Pass)} " +
                          $"VERIFIED={counts.GetValueOrDefault(CheckStatus.Verified)} " +
                          $"FAIL={counts.GetValueOrDefault(CheckStatus.Fail)} " +
                          $"UNVERIFIED={counts.GetValueOrDefault(CheckStatus.Unverified)} " +
                          $"GAP={counts.GetValueOrDefault(CheckStatus.Gap)} " +
                          $"UNTESTED={counts.GetValueOrDefault(CheckStatus.Untested)}");

        var decision = blocking.Count == 0 ? "允许启动" : "拒绝启动";
        Console.WriteLine($"结论: {decision}" +
                          (blocking.Count > 0 ? $"（{string.Join(",", blocking.Select(b => b.Id))}）" : ""));

        Discovery.LogAudit("preflight", results);
        return blocking.Count == 0 ? 0 : 2;
    }

    private static int PrintJson(IReadOnlyList<CheckResult> results)
    {
        var payload = new
        {
            at = DateTimeOffset.Now.ToString("o"),
            decision = results.Any(r => r.BlocksLaunch) ? "deny" : "allow",
            checks = results.Select(r => new
            {
                id = r.Id,
                title = r.Title,
                status = r.Status.ToString().ToLowerInvariant(),
                detail = r.Detail,
                evidence = r.Evidence
            })
        };
        Console.WriteLine(JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
        Discovery.LogAudit("preflight", results);
        return results.Any(r => r.BlocksLaunch) ? 2 : 0;
    }

    // ------------------------------------------------------------------- arm
    /// <summary>
    /// Writes the armed firewall rules and the NRPT rules in one go. Run elevated once; the
    /// launcher calls this through `aeg protect` (alias) as the single UAC prompt for policy.
    /// </summary>
    public static int ReauthorizeDesktop(Dictionary<string, string?> options)
    {
        if (!AdminCheck.IsElevated()) return 3;
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null) { Console.WriteLine(error); return 1; }
        using var held = ChangeLock.TryEnter(cfg, ChangeLock.GuiWaitMs);
        if (held is null) return 3;
        using var facts = Discovery.CollectFacts();
        var apps = ProtectedAppResolver.Resolve(cfg, facts.RootElement);
        var updates = DesktopUpdateClassifier.Discover(apps, facts.RootElement);
        var covered = DesktopUpdateClassifier.Rules(facts.RootElement);
        if (apps.Where(a => a.Kind is "claude-desktop" or "claude-code").SelectMany(a => a.Executables)
            .Any(p => FirewallPolicy.CoverageProblems(p, covered).Count > 0 && !updates.Contains(p, StringComparer.OrdinalIgnoreCase)))
        { Console.WriteLine("Desktop 或内置 Code 签名、发布者或包家族不符，请使用原有修复流程"); return 3; }
        foreach (var path in updates)
            if (!apps.SelectMany(a => a.Executables).Contains(path, StringComparer.OrdinalIgnoreCase))
                apps.Add(new ResolvedApp { Id = "desktop-update", Kind = DesktopUpdateClassifier.IsEmbeddedCodePath(path) ? "claude-code" : "claude-desktop", Executables = [path] });
        if (!DesktopUpdateSession.Stop(updates)) { Console.WriteLine("请手动关闭新版 Desktop 后重试"); return 3; }
        // Preserve unrelated quarantine. Only the update flow's state is cleared by the caller.
        var quarantined = FirewallPolicy.ReadRules().Any(r => r.Name.StartsWith("AEG-Q-", StringComparison.OrdinalIgnoreCase));
        var result = FirewallPolicy.Apply(quarantined ? FirewallPolicy.BuildQuarantine(apps) : FirewallPolicy.BuildArmed(apps));
        Console.WriteLine(result.Detail);
        if (!result.Ok) return 3;
        var readback = FirewallPolicy.ReadRules();
        return apps.SelectMany(a => a.Executables).All(p => FirewallPolicy.CoverageProblems(p, readback).Count == 0) ? 0 : 3;
    }

    public static int Arm(Dictionary<string, string?> options)
    {
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null) { Console.WriteLine(error); return 1; }
        using var maintenance = MaintenanceWindow.Begin("arm", 120);

        string? dnsHost = null;
        if (cfg.Clash.Mode == "builtin")
        {
            if (!cfg.BuiltinScopeAccepted) { Console.WriteLine("请先在启动器确认保护范围"); return 3; }
            var endpoint = Aeg.Core.Probe.DnsEndpoint.Parse(cfg.Dns.MihomoDnsListen);
            var validation = BuiltinDns.ValidateBeforeNrpt(cfg, endpoint.Address);
            if (!validation.Ok) { Console.WriteLine("DNS 验证失败：" + validation.Code); return 3; }
            dnsHost = endpoint.Address.ToString();
        }

        using var facts = Discovery.CollectFacts();
        var apps = ProtectedAppResolver.Resolve(cfg, facts.RootElement);
        if (apps.All(a => !a.Found))
        {
            Console.WriteLine("未发现任何受保护可执行文件，拒绝写入规则。");
            return 1;
        }

        foreach (var path in DesktopUpdateClassifier.Discover(apps, facts.RootElement))
            if (!apps.SelectMany(a => a.Executables).Contains(path, StringComparer.OrdinalIgnoreCase))
                apps.Add(new ResolvedApp { Id = "desktop-update", Kind = DesktopUpdateClassifier.IsEmbeddedCodePath(path) ? "claude-code" : "claude-desktop", Executables = [path] });

        var rules = FirewallPolicy.BuildArmed(apps);
        Console.WriteLine($"准备写入 {rules.Count} 条规则，覆盖 {apps.Where(a => a.Found).Sum(a => a.Executables.Count)} 个可执行文件。");

        // W43 A5: check the programs and the domain list together before anything is written, so a
        // bad entry cannot leave the firewall half done. Apply checks again for every other caller.
        var namespaces = cfg.Dns.NrptNamespaces().ToList();
        var invalid = FirewallPolicy.ProgramProblems(rules).Concat(NrptPolicy.Problems(namespaces, dnsHost ?? "127.0.0.1")).ToList();
        if (invalid.Count > 0)
        {
            Console.WriteLine("配置里有不合适的项目，没有写入任何规则：" + string.Join("；", invalid));
            return 3;
        }

        if (cfg.Clash.Mode == "builtin")
            GuardConfigStore.SetCompletionFlags(cfg, protectionIncomplete: true);

        var result = FirewallPolicy.Apply(rules);
        Console.WriteLine(result.Detail);
        foreach (var item in result.Evidence) Console.WriteLine("  " + item);

        if (!result.Ok) return 3;
        // W54 P1-14：重新写入防火墙规则后，旧的防火墙自检报告（尤其是临时断网导致的 7 天失败记录）随之失效。
        FirewallSelfTest.ClearSavedResult();

        // v2: NRPT covers the Claude domains (not the old ProtectedNamespaces list), so a
        // subscription change to claudeusercontent.com is picked up from the same source the
        // provisioner uses.
        var nrpt = dnsHost is null ? NrptPolicy.Apply(namespaces) : NrptPolicy.Apply(namespaces, dnsHost);
        Console.WriteLine("NRPT: " + nrpt.Detail);
        if (!nrpt.Ok) return 3;

        if (cfg.Clash.Mode == "builtin")
        {
            using var verifiedFacts = Discovery.CollectFacts();
            var nrptCheck = Preflight.EvaluateBuiltinNrpt(cfg, verifiedFacts.RootElement);
            if (nrptCheck.BlocksLaunch)
            {
                Console.WriteLine("NRPT 复核未通过：" + nrptCheck.Detail);
                return 3;
            }
            var dnsCheck = BuiltinDns.Validate(cfg, Aeg.Core.Probe.DnsEndpoint.Parse(cfg.Dns.MihomoDnsListen).Address);
            if (!dnsCheck.Ok)
            {
                Console.WriteLine("DNS 路径复核未通过：" + dnsCheck.Code + (string.IsNullOrWhiteSpace(dnsCheck.Detail) ? "" : " - " + dnsCheck.Detail));
                return 3;
            }
            if (!options.ContainsKey("setup-completion"))
            {
                // A pending account journal keeps the route closed until the launcher verifies and releases it.
                var completionOutcome = PreflightRunner.RunForCompletion(cfg, verifiedFacts.RootElement,
                    protectionRecovery: CoreHost.IsQuarantined() || Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _));
                if (!PreflightRunner.CanClearProtectionIncomplete(completionOutcome, out var blockers))
                {
                    Console.WriteLine("系统保护复核仍有阻断项：" + string.Join(", ", blockers));
                    return 3;
                }
                GuardConfigStore.SetCompletionFlags(cfg, protectionIncomplete: false);
            }
        }

        Discovery.LogAudit("arm", rules.Select(r => new { r.Name, program = Redact.Path(r.Program) }));
        return 0;
    }

    // ---------------------------------------------------------------- disarm
    public static int Disarm(Dictionary<string, string?> options)
    {
        using var maintenance = MaintenanceWindow.Begin("disarm", 120);
        var fw = FirewallPolicy.Remove();
        Console.WriteLine("防火墙: " + fw.Detail);
        var nrpt = NrptPolicy.Remove();
        Console.WriteLine("NRPT: " + nrpt.Detail);
        // Uninstall rides on this elevation so it needs one UAC, not two. Advisory: the
        // uninstaller's time zone step checks the result and elevates on its own if this failed.
        if (options.GetValueOrDefault("auto-timezone") == "on")
            Console.WriteLine("自动设置时区: " + (WindowsAutoTimeZone.Set(true) ? "已恢复" : "恢复失败"));
        Discovery.LogAudit("disarm", new { });
        return fw.Ok && nrpt.Ok ? 0 : 3;
    }

    // ---------------------------------------------------------------- status
    public static int Status(Dictionary<string, string?> options)
    {
        var view = FirewallPolicy.ReadActiveStore();
        var nrpt = NrptPolicy.QueryEffective();

        Console.WriteLine("规则组 AiEgressGuard:");
        Console.WriteLine($"  规则数={view.Names.Count}  IPv4 阻止={view.HasV4}  IPv6 阻止={view.HasV6}  隔离={view.HasQuarantine}");
        foreach (var name in view.Names.Take(20)) Console.WriteLine("  " + name);

        Console.WriteLine();
        Console.WriteLine("NRPT 有效策略:");
        foreach (var ns in nrpt) Console.WriteLine("  " + ns);

        Console.WriteLine();
        var cfg = TryLoadConfig(options, out _);
        if (cfg is null) { Console.WriteLine("(无配置，控制器状态未采集)"); return 0; }

        try
        {
            using var client = MihomoClient.FromConfig(cfg);
            Console.WriteLine($"控制器: {client.TransportDescription}  版本={client.TryGetVersion()}");
            var members = client.GetGroupMembers(cfg.Mihomo.ProtectedGroup);
            Console.WriteLine($"保护组成员数={members.Count}  当前={client.GetGroupNow(cfg.Mihomo.ProtectedGroup)}");
        }
        catch (Exception ex)
        {
            Console.WriteLine("控制器不可用: " + ex.GetType().Name);
        }

        return 0;
    }

    // ---------------------------------------------------------------- monitor
    public static int Monitor(Dictionary<string, string?> options)
    {
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null) { Console.WriteLine(error); return 1; }

        using var facts = Discovery.CollectFacts();
        var apps = ProtectedAppResolver.Resolve(cfg, facts.RootElement);
        if (apps.All(a => !a.Found))
        {
            Console.WriteLine("未发现任何受保护可执行文件。");
            return 1;
        }

        var audit = new AuditLog(AuditLog.UserDataDir());
        using var runner = new MonitorRunner(cfg, apps, audit);
        using var loopbackWatch = cfg.Clash.Mode == "builtin"
            ? new TrafficWatch(cfg, audit, () => apps.SelectMany(a => a.Executables).ToArray(), () => MaintenanceWindow.IsActive()) : null;
        if (loopbackWatch is not null) { loopbackWatch.ObserveLoopback(); loopbackWatch.Start(); runner.Watch = loopbackWatch; }

        if (!runner.ConnectController())
        {
            Console.WriteLine("无法连接 Mihomo 控制器。");
            return 1;
        }

        var once = options.ContainsKey("once");
        var ticks = once ? 1
            : options.TryGetValue("ticks", out var t) && int.TryParse(t, out var n) && n > 0 ? n
            : int.MaxValue;
        var intervalSec = MonitorRunner.PollIntervalSec(cfg);

        Console.WriteLine($"监控已启动。间隔 {intervalSec}s，受保护对象 {apps.Count} 个。");
        Console.WriteLine("Ctrl+C 退出。");
        Console.WriteLine();

        for (var i = 0; i < ticks; i++)
        {
            using var tickFacts = Discovery.CollectFacts();
            runner.Tick(tickFacts.RootElement);
            var report = runner.Report;

            var stateColor = report.State switch
            {
                GuardState.Running => ConsoleColor.Green,
                GuardState.Degraded => ConsoleColor.Yellow,
                GuardState.Quarantined or GuardState.Quarantining => ConsoleColor.Red,
                _ => ConsoleColor.Gray
            };

            Console.ForegroundColor = stateColor;
            Console.Write($"[{DateTime.Now:HH:mm:ss}] {report.State,-12}");
            Console.ResetColor();
            if (runner.InMaintenance) Console.Write(" [维护中]");

            var bad = report.Invariants.Where(x => !x.Ok).ToList();
            if (bad.Count == 0)
            {
                Console.WriteLine("  所有不变量正常");
            }
            else
            {
                Console.WriteLine();
                foreach (var item in bad)
                {
                    Console.ForegroundColor = item.IsViolation ? ConsoleColor.Red : ConsoleColor.Yellow;
                    Console.WriteLine($"    {item.Id}  {(item.IsViolation ? "违规" : "无法确认")}: {item.Detail}");
                    Console.ResetColor();
                }
            }

            if (report.State == GuardState.Quarantined)
            {
                var contained = report.LastQuarantine?.Contained == true;
                if (!contained)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine("未完全切断：" + report.LastQuarantine?.ContainmentReason + "；请手动关闭 Claude 并导出状态。");
                    Console.ResetColor();
                }
                else Console.WriteLine("已切断（保护组拒绝且进程已结束）。");
                Console.WriteLine("已进入隔离状态。需用户手动 Reset 并重新通过启动前检查。");
                audit.Write("monitor_stopped", new { reason = "quarantined", contained });
                return 2;
            }

            if (i < ticks - 1) Thread.Sleep(intervalSec * 1000);
        }

        return 0;
    }

    // ----------------------------------------------------------------- provision
    /// <summary>
    /// Writes the managed enhancement script and restarts Clash Verge so it takes effect.
    /// ClashManager.Restart opens a cross-process maintenance window, so a monitor running in
    /// the launcher or another console degrades during the restart instead of quarantining.
    /// </summary>
    public static int Provision(Dictionary<string, string?> options)
    {
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null) { Console.WriteLine(error); return 1; }

        if (cfg.Clash.Mode == "builtin")
        {
            // Dispatch before taking ChangeLock; only the launcher service holds it.
            var host = ClashHost.For(cfg);
            var staged = host.WriteConfig(options.ContainsKey("force"));
            var result = staged.Ok ? host.RestartAndVerify() : staged;
            Console.WriteLine(result.Detail);
            return result.Ok ? 0 : 4;
        }

        // 优先解析 Clash Verge 当前激活订阅绑定的增强脚本，避免切换订阅后沿用旧 scriptFile。
        var resolved = ClashProvisioner.ResolveScriptPath(cfg);
        if (resolved is null)
        {
            Console.WriteLine("找不到当前订阅的增强脚本；请在配置里设置 clash.scriptFile 或确认 clash.vergeDir 正确。");
            return 1;
        }
        cfg.Clash.ScriptFile = resolved;

        var write = ClashProvisioner.WriteScript(cfg, overwriteTampered: options.ContainsKey("force"));
        if (!write.Ok)
        {
            Console.WriteLine("写入脚本失败: " + write.Detail);
            return 3;
        }
        Console.WriteLine("脚本已写入: " + write.ScriptPath);

        Console.WriteLine("正在重启 Clash Verge 以应用配置（约 10-30 秒）…");
        var restart = ClashManager.Restart(cfg, readyTimeoutSec: 30);
        Console.WriteLine(restart.Ok ? "Clash Verge 已就绪。" : "重启未就绪: " + restart.Detail);

        Discovery.LogAudit("provision", new { ok = restart.Ok, detail = restart.Detail });
        return restart.Ok ? 0 : 4;
    }

    // ----------------------------------------------------------------- egress
    public static int Egress(Dictionary<string, string?> options)
    {
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null) { Console.WriteLine(error); return 1; }
        var sub = options.TryGetValue("sub", out var s) ? s : "list";

        if (sub == "confirm")
        {
            var ip = options.TryGetValue("ip", out var v) ? v?.Trim() : null;
            if (string.IsNullOrEmpty(ip) || !Aeg.Core.Probe.EgressProbe.LooksLikeIp(ip))
            {
                Console.WriteLine("需要 --ip <合法 IP>");
                return 1;
            }
            var node = options.TryGetValue("node", out var n) && !string.IsNullOrWhiteSpace(n) ? n! : cfg.Mihomo.PinnedEgress;
            if (node != cfg.Mihomo.PinnedEgress && !cfg.Mihomo.CandidateEgress.Contains(node))
            {
                Console.WriteLine("该节点既不是当前固定节点，也不在 candidateEgress 里。");
                return 1;
            }
            GuardConfigStore.AddConfirmedEgress(cfg, node, ip);
            Console.WriteLine($"已确认: {node} -> {ip}");
            return 0;
        }

        if (sub == "set")
        {
            if (options.TryGetValue("candidates", out var keys) && !string.IsNullOrWhiteSpace(keys))
            {
                // Keywords, not full names: node names carry emoji and '|'. Each keyword must match
                // exactly one subscription node, so a typo cannot silently pick the wrong exit.
                using var nodeClient = MihomoClient.FromConfig(cfg);
                var all = nodeClient.ListProxies();
                var picked = new List<string>();
                foreach (var key in keys!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var hits = all.Where(n => n.Contains(key, StringComparison.OrdinalIgnoreCase)
                                              && !n.StartsWith("AEG-", StringComparison.Ordinal)).ToList();
                    if (hits.Count != 1)
                    {
                        Console.WriteLine($"关键字 \"{key}\" 匹配到 {hits.Count} 个节点，需要恰好 1 个：{string.Join(" / ", hits.Take(5))}");
                        return 1;
                    }
                    picked.Add(hits[0]);
                }
                GuardConfigStore.SetCandidates(cfg, picked);
                Console.WriteLine("候选顺序: " + string.Join("  →  ", picked));
            }
            if (options.TryGetValue("asn", out var asn) && !string.IsNullOrWhiteSpace(asn))
            {
                var asns = asn!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(Aeg.Core.Probe.EgressPolicy.NormalizeAsn).ToList();
                var countries = options.TryGetValue("country", out var c) && !string.IsNullOrWhiteSpace(c)
                    ? c!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(x => x.ToUpperInvariant()).ToList()
                    : new List<string>();
                GuardConfigStore.SetNetworkRule(cfg, asns, countries);
                Console.WriteLine($"出口判定: 运营商 {string.Join(",", asns)}" + (countries.Count > 0 ? $"，国家 {string.Join(",", countries)}" : "（不限国家）"));
            }
            return 0;
        }

        if (sub == "sync")
        {
            using var syncClient = MihomoClient.FromConfig(cfg);
            var sync = NodeSync.Sync(cfg, syncClient, new AuditLog(AuditLog.UserDataDir()), ChangeLock.GuiWaitMs);
            Console.WriteLine(sync.Detail);
            if (sync.PinnedMissing) Console.WriteLine("注意：当前固定节点已不在订阅里。");
            return sync.State == NodeSyncState.Failed ? 4 : 0;
        }

        if (sub != "list") { Console.WriteLine("用法: aeg egress list | sync | set [--candidates k1,k2] [--asn AS1 --country CC] | confirm --ip <ip> [--node <name>]"); return 1; }

        MihomoClient? client = null;
        try { client = MihomoClient.FromConfig(cfg); if (client.TryGetVersion() is null) { client.Dispose(); client = null; } }
        catch { client = null; }
        using (client)
        {
            string Delay(string node) => client is null ? "控制器不可用"
                : client.TestNodeDelay(node) is { } d ? $"{d}ms" : "不通";
            var nodes = new[] { cfg.Mihomo.PinnedEgress }.Concat(cfg.Mihomo.CandidateEgress).Distinct().ToList();
            foreach (var node in nodes)
            {
                var tag = node == cfg.Mihomo.PinnedEgress ? "[固定]" : "[候选]";
                var confirmed = cfg.Egress.ConfirmedFor(node);
                Console.WriteLine($"{tag} {node}  延迟={Delay(node)}  已确认出口={(confirmed.Count == 0 ? "无" : string.Join(", ", confirmed))}");
            }
            if (client is not null)
            {
                // What the core is actually doing, as opposed to what the config says.
                var pinnedNow = client.TryGetGroup(ClashProvisioner.PinnedGroupName)?.Now ?? "(读不到)";
                var globalNow = client.TryGetGroup("GLOBAL")?.Now ?? "(读不到)";
                Console.WriteLine($"运行中：Claude 实际节点（{ClashProvisioner.PinnedGroupName}）= {pinnedNow}" +
                                  (pinnedNow == cfg.Mihomo.PinnedEgress ? "（与配置一致）" : "（与配置不一致！）"));
                Console.WriteLine($"运行中：GLOBAL 组当前 = {globalNow}（只在全局模式下生效，与 Claude 无关）");
            }
        }
        if (cfg.Mihomo.CandidateEgress.Count == 0)
            Console.WriteLine("未配置 mihomo.candidateEgress，自动切换不会启用。");
        Console.WriteLine(Aeg.Core.Probe.EgressPolicy.UsesNetworkRule(cfg.Egress)
            ? $"出口判定: 运营商 {string.Join(",", cfg.Egress.AllowedAsns)}" +
              (cfg.Egress.AllowedCountries.Count > 0 ? $"，国家 {string.Join(",", cfg.Egress.AllowedCountries)}" : "（不限国家）")
            : "出口判定: 每节点已确认 IP");
        return 0;
    }

    // ----------------------------------------------------------------- clash-service
    public static int ClashService(Dictionary<string, string?> options)
    {
        var config = TryLoadConfig(options, out _);
        if (config?.Clash.Mode == "builtin") { Console.WriteLine("自带内核不使用 Verge 服务"); return 1; }
        var r = ClashManager.StartService();
        Console.WriteLine(r.Detail);
        Discovery.LogAudit("clash_service_start", new { ok = r.Ok });
        return r.Ok ? 0 : 1;
    }

    // ----------------------------------------------------------------- failover
    public static int Failover(Dictionary<string, string?> options)
    {
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null) { Console.WriteLine(error); return 1; }
        var audit = new AuditLog(AuditLog.UserDataDir());

        FailoverResult result;
        if (options.TryGetValue("to", out var to) && !string.IsNullOrWhiteSpace(to))
        {
            if (!cfg.Mihomo.CandidateEgress.Contains(to!))
            {
                Console.WriteLine("--to 必须是 candidateEgress 里的节点。");
                return 1;
            }
            result = NodeFailover.SwitchTo(cfg, to!, audit);
        }
        else
        {
            using var client = MihomoClient.FromConfig(cfg);
            result = NodeFailover.TryFailover(cfg, client, audit);
        }

        foreach (var p in result.Probes)
            Console.WriteLine($"  候选 {p.Node}: {(p.DelayMs is { } d ? $"{d}ms" : "不通")}{(p.Verdict is null ? "" : "，" + p.Verdict)}");
        Console.WriteLine(result.Switched ? $"已切换到 {result.NewNode}。{result.Detail}" : result.Detail);
        Console.WriteLine(Aeg.Core.Probe.EgressPolicy.UsesNetworkRule(cfg.Egress)
            ? "请运行 aeg audit --probe 核对新出口；运营商/国家不在允许范围会阻止启动。"
            : "请运行 aeg audit --probe 核对新出口；未确认的出口会阻止启动。");
        return result.Ok ? 0 : 4;
    }

    // ----------------------------------------------------------------- browser
    public static int Browser(Dictionary<string, string?> options)
    {
        var sub = options.GetValueOrDefault("sub") ?? "status";

        switch (sub)
        {
            case "install":
            {
                var cfg = TryLoadConfig(options, out var err);
                if (cfg is null) { Console.WriteLine(err); return 1; }
                var r = BrowserManager.Install(cfg.Mihomo.ProtectedListener.Port, force: options.ContainsKey("force"), privateMode: cfg.BrowserPrivateMode, skipTermsOfUse: cfg.SkipFirefoxTerms);
                Console.WriteLine((r.Ok ? "安装成功：" : "安装失败：") + r.Detail);
                return r.Ok ? 0 : 3;
            }
            case "launch":
            {
                try
                {
                    var cfg = TryLoadConfig(options, out var err);
                    if (cfg is null) { Console.WriteLine(err); return 1; }
                    BrowserManager.Launch(cfg.BrowserPrivateMode);
                    Console.WriteLine("已启动专用浏览器。");
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("启动失败: " + ex.Message);
                    return 3;
                }
            }
            case "policies":
            {
                var cfg = TryLoadConfig(options, out var err);
                if (cfg is null) { Console.WriteLine(err); return 1; }
                var e = BrowserManager.WritePolicies(cfg.Mihomo.ProtectedListener.Port, cfg.BrowserPrivateMode, cfg.SkipFirefoxTerms);
                Console.WriteLine(e is null ? "policies written: " + BrowserManager.PoliciesFile : "failed: " + e);
                return e is null ? 0 : 3;
            }
            case "shortcut":
            {
                var removed = BrowserManager.RemoveInstallerShortcuts();
                var lnk = BrowserManager.CreateShortcut();
                Console.WriteLine($"removed generic shortcuts: {removed}");
                Console.WriteLine("created: " + lnk);
                return 0;
            }
            case "hash":
            {
                Console.WriteLine(BrowserManager.PolicyHash() ?? "(未安装)");
                return 0;
            }
            default:
            {
                Console.WriteLine("专用浏览器状态:");
                Console.WriteLine($"  已安装: {BrowserManager.IsInstalled}");
                Console.WriteLine($"  路径: {BrowserManager.FirefoxExe}");
                Console.WriteLine($"  版本: {BrowserManager.GetVersion() ?? "—"}");
                Console.WriteLine($"  策略哈希: {BrowserManager.PolicyHash() ?? "—"}");
                return 0;
            }
        }
    }

    // ----------------------------------------------------------------- reset
    /// <summary>
    /// Same code path as the launcher's "启动 Claude Desktop" button: gate, then AppLauncher.
    /// Exists so the launch path can be exercised headlessly.
    /// </summary>
    public static int Launch(Dictionary<string, string?> options)
    {
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null) { Console.WriteLine(error); return 1; }

        using var facts = Discovery.CollectFacts();
        var outcome = PreflightRunner.Run(cfg, facts.RootElement, includeProbe: true);
        if (outcome.DesktopUpdates is { Count: > 0 } updates)
        {
            DesktopUpdateSession.Stop(updates);
            Console.WriteLine(DesktopUpdateSession.Reason); return 2;
        }
        if (outcome.BlocksLaunch)
        {
            Console.WriteLine("拒绝启动：" + string.Join(",", outcome.Blocking.Select(b => b.Id)));
            return 2;
        }

        var result = AppLauncher.LaunchDesktop(cfg, outcome.Apps, options.ContainsKey("restart"));
        Console.WriteLine($"{result.Result}: {result.Detail}");
        Discovery.LogAudit("launch", new { result = result.Result.ToString() });
        return result.Result is LaunchResult.Started ? 0 : 3;
    }

    // ----------------------------------------------------------------- reset
    /// <summary>
    /// Leaves quarantine: restores the armed rule set (dropping only the quarantine rules) and
    /// re-selects the pinned egress. Refuses to run while a launch-gate check still fails, because
    /// resetting into a broken configuration is how the design would go from "isolated" to
    /// "quietly exposed".
    /// </summary>
    public static int Reset(Dictionary<string, string?> options)
    {
        var cfg = TryLoadConfig(options, out var error);
        if (cfg is null) { Console.WriteLine(error); return 1; }
        if (Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out var accountReason))
        { Console.WriteLine(accountReason); return 3; }
        if (!BuiltinSetup.CanLaunch(cfg))
        { Console.WriteLine("保护未完成，请先完成设置与布防。"); return 3; }
        using var held = cfg.Clash.Mode == "builtin" ? ChangeLock.TryEnter(cfg, ChangeLock.GuiWaitMs) : null;
        if (cfg.Clash.Mode == "builtin" && held is null) { Console.WriteLine("其他操作正在进行，稍后再试"); return 3; }

        using var facts = Discovery.CollectFacts();
        var apps = ProtectedAppResolver.Resolve(cfg, facts.RootElement);
        if (apps.All(a => !a.Found))
        {
            Console.WriteLine("未发现任何受保护可执行文件，拒绝重置。");
            return 1;
        }

        if (!AdminCheck.IsElevated())
            Console.WriteLine("提示：非管理员会话，防火墙规则可能无法写入。");

        var rules = FirewallPolicy.BuildArmedOnly(apps);
        var applied = FirewallPolicy.Apply(rules);
        Console.WriteLine("防火墙: " + applied.Detail);
        if (!applied.Ok)
        {
            Console.WriteLine("重置未完成：防火墙规则未写入，保持隔离。");
            return 3;
        }

        // W61 P0 #2: 写入武装防火墙后先闭门复核，保持 REJECT 不开组，通过后再先经 C2 预审出口并开门复核。
        using var closedFacts = Discovery.CollectFacts();
        var closedOutcome = PreflightRunner.RunForProtectionRecovery(cfg, closedFacts.RootElement);
        if (closedOutcome.BlocksLaunch)
        {
            Console.WriteLine("重置前闭门检查未通过（保持隔离）：" + string.Join(",", closedOutcome.Blocking.Select(b => b.Id)));
            return 3;
        }

        Discovery.LogAudit("reset", new { firewallOk = applied.Ok, rules = rules.Count, mode = cfg.Clash.Mode });

        if (cfg.Clash.Mode == "builtin")
        {
            var passed = false;
            try
            {
                held?.Dispose(); // Release before asking the launcher owner to vet & open runtime.
                var released = ClashHost.For(cfg).ReleaseForRecovery();
                if (!released.Ok)
                {
                    Console.WriteLine("放行前线路核验未通过（保持隔离）：" + released.Detail);
                }
                else
                {
                    using var verifiedFacts = Discovery.CollectFacts();
                    var outcome = PreflightRunner.Run(cfg, verifiedFacts.RootElement, includeProbe: true, quarantineRelease: true);
                    var valid = !outcome.BlocksLaunch;
                    if (valid)
                    {
                        ClashHost.SetQuarantined(cfg, false);
                        ClashHost.For(cfg).PersistSelection((cfg.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName));
                        passed = true;
                    }
                }
            }
            finally
            {
                if (!passed)
                {
                    held?.Dispose();
                    if (!ClashHost.EnforceQuarantine(cfg)) Console.WriteLine("隔离恢复失败，请手动关闭 Claude");
                }
            }
            if (!passed) { Console.WriteLine("重置未通过完整检查，保持隔离"); return 3; }
        }
        else
        {
            var passed = false;
            try
            {
                using var client = MihomoClient.FromConfig(cfg);
                var reselected = client.SelectProxy(cfg.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName);
                Console.WriteLine("代理组: " + (reselected ? "已切回固定出口" : "切回失败"));
                if (reselected)
                {
                    using var verifiedFacts = Discovery.CollectFacts();
                    var outcome = PreflightRunner.Run(cfg, verifiedFacts.RootElement, includeProbe: true);
                    if (!outcome.BlocksLaunch)
                    {
                        ClashHost.SetQuarantined(cfg, false);
                        ClashHost.For(cfg).PersistSelection((cfg.Mihomo.ProtectedGroup, ClashProvisioner.PinnedGroupName));
                        passed = true;
                    }
                }
            }
            catch (Exception ex) { Console.WriteLine("代理组: 控制器不可用（" + ex.GetType().Name + "）"); }
            finally
            {
                if (!passed)
                {
                    try { using var client = MihomoClient.FromConfig(cfg); client.SelectProxy(cfg.Mihomo.ProtectedGroup, cfg.Mihomo.RejectName); } catch { }
                    try { ClashHost.SetQuarantined(cfg, true); } catch { }
                }
            }
            if (!passed) { Console.WriteLine("重置未通过完整检查，保持隔离"); return 3; }
        }

        Console.WriteLine("已回到武装态。请运行 `aeg audit` 确认全部检查通过后再启动应用。");
        return 0;
    }

    // ------------------------------------------------------------------ watchdog (V3-C1/C2)
    public static int Watchdog(Dictionary<string, string?> options)
    {
        var leaseId = options.GetValueOrDefault("lease-id");
        if (string.IsNullOrWhiteSpace(leaseId))
        {
            Console.WriteLine("缺少 --lease-id 参数");
            return 1;
        }
        var config = TryLoadConfig(options, out var error);
        if (config is null)
        {
            Console.WriteLine(error);
            return 1;
        }
        return WatchdogRunner.Run(leaseId, config);
    }

    // ------------------------------------------------------------------ experiment (V3-E1/E2)
    public static int Experiment(Dictionary<string, string?> options)
    {
        var suite = (options.GetValueOrDefault("suite") ?? "all").ToLowerInvariant();
        var asJson = options.ContainsKey("json");
        var config = TryLoadConfig(options, out var error);
        if (config is null)
        {
            Console.WriteLine(error);
            return 1;
        }

        var existing = Aeg.Core.Experiments.ExperimentStore.Load();
        var e1 = suite is "all" or "e1"
            ? Aeg.Core.Experiments.AppContainerWfpExperiment.Run(config)
            : existing.AppContainerWfp;
        var e2 = suite is "all" or "e2"
            ? Aeg.Core.Experiments.PerClientTimeZoneExperiment.Run()
            : existing.PerClientTimeZone;

        var report = new Aeg.Core.Experiments.ExperimentSuiteReport(
            Aeg.Core.Experiments.ExperimentStore.CurrentSchemaVersion, e1, e2);
        Aeg.Core.Experiments.ExperimentStore.Save(report);

        if (asJson)
        {
            Console.WriteLine(JsonSerializer.Serialize(report, GuardConfig.JsonOptions));
        }
        else
        {
            if (e1 is not null)
            {
                Console.WriteLine($"[E1 AppContainer+WFP] Passed={e1.Passed}");
                foreach (var s in e1.Scenarios)
                    Console.WriteLine($"  - {s.Id}: {(s.Passed ? "PASS" : "FAIL")} | {s.Detail}");
            }
            if (e2 is not null)
            {
                Console.WriteLine($"[E2 PerClientTimeZone] Passed={e2.Passed}");
                foreach (var c in e2.Clients)
                    Console.WriteLine($"  - {c.ClientId}: Supported={c.Supported} Isolated={c.Isolated} | {c.Detail}");
            }
        }
        return (suite == "e1" && e1?.Passed == false) || (suite == "e2" && e2?.Passed == false) || (suite == "all" && (e1?.Passed != true || e2?.Passed != true)) ? 2 : 0;
    }
}
