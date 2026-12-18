using System.Text.Json;
using Aeg.Core.Apps;
using Aeg.Core.Mihomo;
using Aeg.Core.Probe;
using Aeg.Core.Win;

namespace Aeg.Core.Checks;

public sealed class PreflightContext
{
    public required GuardConfig Config { get; init; }
    public required JsonElement Facts { get; init; }
    public MihomoClient? Mihomo { get; init; }
    public RuntimeDnsConfig? Dns { get; init; }
    public List<RuntimeListener> Listeners { get; init; } = new();
    public bool IncludeProbe { get; init; }
    internal bool AccountRecovery { get; init; }
    internal bool ProtectionRecovery { get; init; }
    internal bool QuarantineRelease { get; init; }
    public string? MihomoVersion { get; init; }
    /// <summary>Raw egress IP PF-11 observed, if any. Set by the check; never logged unredacted.</summary>
    public string? ProbeObserved { get; set; }
    /// <summary>"CC · AS64500"-style label of an allowed egress, for the launcher's status line.</summary>
    public string? EgressSummary { get; set; }
    public string? EgressTimeZone { get; set; }
    public IReadOnlyList<string> DesktopUpdates { get; set; } = [];
    internal CheckResult? ReusedPf20 { get; init; }
    internal CheckResult? ReusedPf24 { get; init; }
}

/// <summary>
/// Launch gate. Every check is read-only. A single Fail or Unverified blocks launch:
/// "I could not verify it" must never be treated as "it is fine".
/// </summary>
public static class Preflight
{
    public static IReadOnlyList<CheckResult> Run(PreflightContext ctx)
        => RunWithApps(ctx).Results;

    internal static (IReadOnlyList<CheckResult> Results, List<ResolvedApp> Apps) RunWithApps(PreflightContext ctx)
    {
        var results = new List<CheckResult>();
        var facts = ctx.Facts;
        // 每轮在原检查位置重新解析。把 PF-10/PF-24 实际使用的路径交给启动和监控，
        // 避免另一份更早的扫描结果和本轮防火墙判定不一致。
        var apps = ProtectedAppResolver.Resolve(ctx.Config, facts);

        // W61 #5：先完成纯内存的 PF-16（NRPT 有效策略判定），确认 NRPT 生效后再允许 PF-17 向系统解析器发受保护域名探针（W43 D6）；
        // 其余独立耗时检查（PF-17 / PF-20 / PF-24）仍并发运行，最后按严格 PF-01..PF-29 顺序回填。
        var pf16Result = Safe("PF-16", "NRPT 有效策略指向本机 DNS", () => CheckNrptEffective(ctx, facts));
        var systemDnsProtected = pf16Result.Status is CheckStatus.Pass;
        var pf17Task = Task.Run(() => Safe("PF-17", "受保护域名实际解析路径", () => CheckDnsPath(ctx, facts, systemDnsProtected)));
        var pf20Task = ctx.ReusedPf20 is { Status: CheckStatus.Pass } cached20
            ? Task.FromResult(cached20)
            : Task.Run(() => Safe("PF-20", "引导用加密 DNS 可达", () => CheckEncryptedDnsReachable(ctx)));
        var pf24Task = ctx.ReusedPf24 is { Status: CheckStatus.Pass } cached24
            ? Task.FromResult(cached24)
            : Task.Run(() => Safe("PF-24", "专用浏览器完好", () => CheckDedicatedBrowser(ctx, apps)));
        var pf17Slot = -1;
        var pf20Slot = -1;
        var pf24Slot = -1;
        try
        {
            results.Add(Safe("PF-01", "控制器可达且身份可信", () => CheckController(ctx)));
            results.Add(Safe("PF-02", "专用监听器存在且绑定回环", () => CheckListener(ctx)));
            results.Add(Safe("PF-03", "保护组成员恰好是固定出口", () => CheckGroupMembers(ctx)));
            results.Add(Safe("PF-04", "保护组当前选择为固定出口", () => CheckGroupNow(ctx)));
            results.Add(Safe("PF-05", "空组行为为拒绝", () => CheckEmptyFallback(ctx)));
            results.Add(Safe("PF-06", "规则顺序不会把受保护流量导向直连", () => CheckRuleOrder(ctx)));
            results.Add(Safe("PF-07", "DNS 配置可解释", () => CheckDnsConfig(ctx)));
            results.Add(Safe("PF-08", "respect-rules 无循环依赖", () => CheckRespectRules(ctx)));
            results.Add(Safe("PF-09", "防火墙前提满足", () => CheckFirewallPrereqs(facts)));
            results.Add(Safe("PF-10", "防火墙规则覆盖当前可执行文件路径", () => CheckCoverage(ctx, apps, facts)));
            results.Add(Safe("PF-11", "出口探测经专用监听器且出口匹配", () => CheckEgressProbe(ctx)));
            results.Add(Safe("PF-12", "直连被系统层拒绝（负控制）", () => CheckFirewallSelfTest("PF-12", "直连被系统层拒绝（负控制）", "ipv4")));
            results.Add(Safe("PF-13", "IPv6 路径已覆盖", () => CheckFirewallSelfTest("PF-13", "IPv6 路径已覆盖", "ipv6")));
            results.Add(Safe("PF-14", "UDP/WebRTC 策略明确", () => CheckFirewallSelfTest("PF-14", "UDP/WebRTC 策略明确", "udp")));
            results.Add(Safe("PF-15", "新鲜 DNS 查询走预期链路", () => CheckFreshDns(facts)));
            results.Add(pf16Result);
            pf17Slot = results.Count;
            results.Add(null!);
            results.Add(Safe("PF-18", "DNS 不依赖校园网/系统解析器", () => CheckDnsDependency(ctx)));
            results.Add(Safe("PF-19", "Claude Code 为原生安装", () => CheckClaudeCodeNative(ctx, facts)));
            pf20Slot = results.Count;
            results.Add(null!);
            results.Add(Safe("PF-21", "Mihomo DNS 只监听回环", () => CheckDnsListenLoopback(ctx)));
            results.Add(Safe("PF-22", "Clash 处于规则模式", () => CheckRuleMode(ctx)));
            results.Add(Safe("PF-23", "系统代理状态（仅提示）", () => CheckSystemProxy(ctx)));
            pf24Slot = results.Count;
            results.Add(null!);
            results.Add(Safe("PF-25", "普通应用碰不到 Claude", () => CheckOrdinaryAppsBlocked(ctx, systemDnsProtected)));
            results.Add(Safe("PF-26", "探测通道关闭、普通流量组就绪", () => CheckAuxiliaryGroups(ctx)));
            results.Add(Safe("PF-27", "Claude Code 固定走保护端口", () => CheckCodeProxy(ctx, facts)));
            results.Add(Safe("PF-28", "增强脚本已生效且为当前版本", () => CheckScript(ctx)));
            results.Add(EvaluateTimeZone(ctx.EgressTimeZone, TimeZoneInfo.Local, ctx.Config.TimeZone));

            Task.WhenAll(pf17Task, pf20Task, pf24Task).GetAwaiter().GetResult();
            results[pf17Slot] = pf17Task.Result;
            results[pf20Slot] = pf20Task.Result;
            results[pf24Slot] = pf24Task.Result;
        }
        finally
        {
            if (!pf17Task.IsCompleted || !pf20Task.IsCompleted || !pf24Task.IsCompleted)
            {
                try { Task.WhenAll(pf17Task, pf20Task, pf24Task).GetAwaiter().GetResult(); } catch { }
            }
        }

        return (results, apps);
    }

    /// <summary>Start of the PF-03/PF-04 detail for this state; Remediation keys on it.</summary>
    public const string PinnedGoneDetail = "固定节点已不在订阅里";
    public const string PinnedUnavailableDetail = "固定节点当前不可用（已安全断网）";
    public const string RejectedDetail = "Claude 已断网（安全）。点「一键修复」恢复";
    /// <summary>Only the every-program Anthropic rule is missing (installs armed before 1.0.0): not a leak, the
    /// per-app rules and DNS protection still hold.</summary>
    public const string AnthropicRuleMissingDetail = "防火墙少了一条新的保护规则（不会泄露）";
    public const string BrowserPolicyOutdatedDetail = "专用浏览器的设置需要更新（不会泄露）";
    /// <summary>PF-11 (W43 D4): the exit changed and its provider / country could not be looked up.</summary>
    public const string EgressUnconfirmedDetail = "暂时查不到出口属于哪家运营商、哪个国家，而且出口和上次核验通过时不一样，没法确认是不是原来的线路。请稍后重试";
    /// <summary>PF-25 (W43 D6): the system DNS protection is not confirmed, so the system resolver was not asked.</summary>
    public const string OrdinaryAppsDnsUnconfirmedDetail = "系统的域名保护还没确认生效，所以这次没有用系统解析器检查（检查本身会把 Claude 的网址发给本地网络）";
    private static bool IsSafeDetail(string detail) => detail == PinnedUnavailableDetail || detail == RejectedDetail;

    public static CheckResult EvaluateBuiltinConfig(Clash.HostSnapshot host, bool runtimeMatches)
    {
        const string title = "受管配置已生效且为当前版本";
        if (host.ConfigState != Clash.ScriptState.Current)
            return Fail("PF-28", title, host.ConfigState == Clash.ScriptState.Stale ? "受管配置是旧版本，需要更新" : "受管配置缺失、手改或来源不明");
        return host.Running && host.IdentityTrusted && runtimeMatches
            ? Pass("PF-28", title, "当前受管配置及运行结构一致")
            : Fail("PF-28", title, "内核身份或运行结构与受管配置不符");
    }

    public static CheckResult EvaluateBuiltinAuxiliary(GuardConfig config, IReadOnlyList<RuntimeListener> listeners,
        GroupSnapshot? probe, GroupSnapshot? tools, IReadOnlyList<RuntimeRule> rules, string? findProcessMode)
    {
        const string title = "探测通道关闭、工具入口就绪";
        var spec = config.Mihomo.ProbeListener;
        var listener = listeners.FirstOrDefault(l => l.Name == spec.Name);
        var valid = findProcessMode == "always" && probe is not null && tools is not null
            && probe.Now == config.Mihomo.RejectName && probe.Members.Contains(config.Mihomo.RejectName)
            && tools.Now is not null && tools.Members.Contains(tools.Now)
            && listener is not null && listener.Type == "mixed" && listener.Port == spec.Port
            && listener.Listen == spec.BindHost && Clash.BuiltinConfig.ListenerTargets(config, listener, Clash.ClashProvisioner.ProbeGroupName)
            && ToolsListenerValid(listeners.FirstOrDefault(l => l.Name == config.Mihomo.ToolsListener.Name), config.Mihomo.ToolsListener)
            && Clash.BuiltinConfig.RuntimeRulesMatch(config, rules);
        return valid ? Pass("PF-26", title, "探测通道为拒绝，工具入口及拒绝前缀完整")
            : Fail("PF-26", title, "探测选择、工具组、监听器或拒绝规则不完整");
    }

    public static CheckResult EvaluateBuiltinNrpt(GuardConfig config, JsonElement facts)
    {
        const string title = "NRPT 有效策略指向已选 DNS";
        string expected;
        try { expected = DnsEndpoint.Parse(config.Dns.MihomoDnsListen).Address.ToString(); }
        catch { return Fail("PF-16", title, "已选 DNS 地址不合法"); }
        var effective = WindowsFacts.Arr(facts, "nrptEffective");
        foreach (var ns in config.Dns.NrptNamespaces())
        {
            var expectedNamespace = Policy.NrptPolicy.Normalize(ns);
            var hits = effective.Where(e => Policy.NrptPolicy.Normalize(WindowsFacts.Str(e, "namespace")) == expectedNamespace).ToArray();
            // More specific policies override the protected parent namespace in Windows.
            var covered = effective.Where(e =>
            {
                var name = Policy.NrptPolicy.Normalize(WindowsFacts.Str(e, "namespace"));
                return name == expectedNamespace || name.EndsWith("." + expectedNamespace, StringComparison.Ordinal);
            });
            if (hits.Length == 0 || covered.Any(e => WindowsFacts.StrArr(e, "servers").Count == 0
                || WindowsFacts.StrArr(e, "servers").Any(s => !System.Net.IPAddress.TryParse(s, out var ip) || ip.ToString() != expected)))
                return Fail("PF-16", title, "有效策略缺失或仍指向其他地址", leak: true);
        }
        return Pass("PF-16", title, "所有命名空间恰好定向到已选 DNS");
    }

    public static (CheckStatus Status, string Detail) EvaluatePinnedGroup(GroupSnapshot inner, string pinned, string reject)
    {
        if (inner.Members.Count == 0 || inner.Members.Any(m => m is "COMPATIBLE" or "DIRECT" or "PASS" || (m != pinned && m != reject)) ||
            inner.Now is "COMPATIBLE" or "DIRECT" or "PASS" ||
            (inner.Now != pinned && inner.Now != reject) || !inner.Members.Contains(inner.Now))
            return (CheckStatus.Fail, "固定出口组含未批准的成员或选择");
        return inner.Now == reject
            ? (CheckStatus.Fail, PinnedUnavailableDetail)
            : (CheckStatus.Pass, "固定出口组当前选择为固定节点");
    }

    public static (CheckStatus Status, string Detail) EvaluateProtectedPath(GroupSnapshot outer, GroupSnapshot inner, string group, string pinned, string reject)
    {
        // Exactly the approved members with REJECT selected is the contained state (isolation, watchdog
        // fallback after a crash): Claude is cut off, nothing can leak. Report it as such, not as a leak,
        // or reopening Aegis would "isolate" (and close) Claude over its own safety switch.
        if (outer.Members.Contains(group) && outer.Members.Contains(reject) && outer.Members.All(m => m == group || m == reject)
            && outer.Now == reject)
            return (CheckStatus.Fail, RejectedDetail);
        if (!outer.Members.Contains(group) || outer.Members.Any(m => m != group && m != reject) ||
            outer.Now != group || outer.Members.Any(m => m is "COMPATIBLE" or "DIRECT" or "PASS"))
            return (CheckStatus.Fail, "保护组含未批准的成员或选择");
        return EvaluatePinnedGroup(inner, pinned, reject);
    }

    public static CheckResult EvaluateScript(Clash.ScriptState state, bool? safeGroup, bool? protectedGroup, bool listener)
    {
        const string title = "增强脚本已生效且为当前版本";
        if (safeGroup == true) return Fail("PF-28", title, "增强脚本在 Clash Verge 中出错，已进入安全模式（Claude 断网但不泄露）");
        if (state == Clash.ScriptState.Stale) return Fail("PF-28", title, "保护配置是旧版本，需要更新");
        if (state == Clash.ScriptState.Current && safeGroup == false && protectedGroup == false && !listener) return Fail("PF-28", title, "增强脚本在 Clash Verge 中执行失败");
        if (state == Clash.ScriptState.Current && safeGroup == false && protectedGroup == true && listener) return Pass("PF-28", title, "当前版本已生效");
        return Unverified("PF-28", title, "无法确认增强脚本运行状态");
    }

    private static CheckResult CheckScript(PreflightContext ctx)
    {
        if (ctx.Config.Clash.Mode == "builtin")
        {
            var host = Clash.ClashHost.For(ctx.Config);
            return EvaluateBuiltinConfig(host.Inspect(), host.RuntimeHealthy(ctx.QuarantineRelease));
        }
        var state = Clash.ClashHost.For(ctx.Config).Inspect().ConfigState;
        if (ctx.Mihomo is null) return EvaluateScript(state, null, null, false);
        try
        {
            var safe = ctx.Mihomo.TryGetGroup(Clash.ScriptRecovery.SafeGroup) is not null;
            var group = ctx.Mihomo.TryGetGroup(ctx.Config.Mihomo.ProtectedGroup) is not null;
            var b8Active = Monitor.HostRoutePolicy.IsB8Active(ctx.Config);
            var listener = ctx.Listeners.Any(l => l.Port == ctx.Config.Mihomo.ProtectedListener.Port &&
                (ctx.Config.Clash.Mode == "builtin"
                    ? Clash.BuiltinConfig.ListenerTargets(ctx.Config, l, ctx.Config.Mihomo.ProtectedGroup)
                    : (b8Active ? string.IsNullOrEmpty(l.Proxy) && string.IsNullOrEmpty(l.Rule) && Monitor.HostRoutePolicy.PrefixMatches(ctx.Config, ctx.Mihomo.GetRules(), 0, out _)
                                : l.Proxy == ctx.Config.Mihomo.ProtectedGroup)));
            return EvaluateScript(state, safe, group, listener);
        }
        catch { return EvaluateScript(state, null, null, false); }
    }

    // ------------------------------------------------------------------ PF-01
    private static CheckResult CheckController(PreflightContext ctx)
    {
        if (ctx.Mihomo is null)
            return Fail("PF-01", "控制器可达且身份可信", "无法连接控制器");

        var version = ctx.Mihomo.TryGetVersion();
        if (string.IsNullOrEmpty(version))
            return Fail("PF-01", "控制器可达且身份可信", "控制器无版本字段");

        // TryGetVersion proves the pipe (or loopback HTTP) answers as a Mihomo controller with a
        // valid version field — that is the identity check. The transport description carries the
        // *resolved* pipe name (Clash Verge appends a hash to the configured name).
        var evidence = new List<string>
        {
            $"transport={ctx.Mihomo.TransportDescription}",
            $"version={version}"
        };

        return string.IsNullOrWhiteSpace(ctx.Config.Mihomo.ControllerPipe)
            ? Pass("PF-01", "控制器可达且身份可信", "HTTP 控制器（回环）+ secret 鉴权", evidence)
            : Pass("PF-01", "控制器可达且身份可信", "命名管道可达且应答 /version", evidence);
    }

    // ------------------------------------------------------------------ PF-02
    private static CheckResult CheckListener(PreflightContext ctx)
    {
        var b8Active = Monitor.HostRoutePolicy.IsB8Active(ctx.Config);
        if (ctx.Config.Clash.Mode == "builtin")
        {
            var identity = Clash.CoreHost.ReadIdentity(ctx.Config);
            var specBuiltin = ctx.Config.Mihomo.ProtectedListener;
            var listener = ctx.Listeners.FirstOrDefault(l => l.Name == specBuiltin.Name);
            var endpoint = new System.Net.IPEndPoint(System.Net.IPAddress.Parse(specBuiltin.BindHost), specBuiltin.Port);
            var b8Ok = !b8Active || (ctx.Mihomo is not null && ClaudeRejectRules.TryStripManagedPrefix(ctx.Config, ctx.Mihomo.GetRules(), out _, out _));
            return identity is not null && listener is not null && listener.Port == specBuiltin.Port
                && listener.Listen == specBuiltin.BindHost && Clash.BuiltinConfig.ListenerTargets(ctx.Config, listener, ctx.Config.Mihomo.ProtectedGroup)
                && b8Ok
                && Clash.BuiltinDns.Owns(endpoint, System.Net.Sockets.ProtocolType.Tcp, TcpOwners.ReadListeners(), identity)
                ? Pass("PF-02", "专用监听器存在且绑定回环", b8Active ? "专用入口由 B8 受管前缀接管且与内核身份匹配" : "专用入口与自有内核身份匹配")
                : Fail("PF-02", "专用监听器存在且绑定回环", "专用入口结构、B8 前缀或进程身份不符", leak: true);
        }
        var spec = ctx.Config.Mihomo.ProtectedListener;
        var fromConfig = ctx.Listeners.FirstOrDefault(l =>
            l.Name.Equals(spec.Name, StringComparison.OrdinalIgnoreCase) || l.Port == spec.Port);

        var fromOs = WindowsFacts.Arr(ctx.Facts, "listeners")
            .FirstOrDefault(l => WindowsFacts.Int(l, "port") == spec.Port);

        if (fromConfig is null && fromOs.ValueKind != JsonValueKind.Object)
            return Fail("PF-02", "专用监听器存在且绑定回环", $"未找到监听 {spec.Name}:{spec.Port}");

        var evidence = new List<string>();
        if (fromConfig is not null)
        {
            evidence.Add($"config listener name={fromConfig.Name} type={fromConfig.Type} port={fromConfig.Port}");
            if (b8Active)
            {
                if (!string.IsNullOrEmpty(fromConfig.Proxy) || !string.IsNullOrEmpty(fromConfig.Rule))
                    return Fail("PF-02", "专用监听器存在且绑定回环",
                        "启用 B8 改道后专用 listener 不应保留直绑目标", evidence.ToArray(), leak: true);
                if (ctx.Mihomo is null || !Monitor.HostRoutePolicy.PrefixMatches(ctx.Config, ctx.Mihomo.GetRules(), 0, out _))
                    return Fail("PF-02", "专用监听器存在且绑定回环",
                        "7901 受管前缀规则不完整或顺序与策略不一致", evidence.ToArray(), leak: true);
            }
            else if (!fromConfig.Proxy.Equals(ctx.Config.Mihomo.ProtectedGroup, StringComparison.Ordinal))
                return Fail("PF-02", "专用监听器存在且绑定回环",
                    "listener 的 proxy 未指向保护组", evidence.ToArray(), leak: true);

            var bindOk = fromConfig.Listen is "127.0.0.1" or "::1" or "localhost";
            if (!bindOk && fromConfig.Listen.Length > 0)
                return Fail("PF-02", "专用监听器存在且绑定回环",
                    "listener 未绑定回环", evidence.ToArray());
        }

        if (fromOs.ValueKind == JsonValueKind.Object)
        {
            var addr = WindowsFacts.Str(fromOs, "address");
            var proc = WindowsFacts.Str(fromOs, "process");
            evidence.Add($"os listener addr={addr} process={proc}");
            if (addr is not ("127.0.0.1" or "::1"))
                return Fail("PF-02", "专用监听器存在且绑定回环", "监听地址不是回环", evidence.ToArray());
            if (!proc.Contains("mihomo", StringComparison.OrdinalIgnoreCase))
                return Fail("PF-02", "专用监听器存在且绑定回环", "端口被其他进程占用", evidence.ToArray(), leak: true);
        }

        if (fromConfig is null)
            return Verified("PF-02", "专用监听器存在且绑定回环",
                "端口在监听，但运行配置不可读，无法确认 proxy 指向保护组", evidence);

        return Pass("PF-02", "专用监听器存在且绑定回环", "专用 listener 绑定回环并固定到保护组", evidence);
    }

    // ------------------------------------------------------------------ PF-03
    /// <summary>
    /// The protected group may hold the pinned node directly, or hold a single-node selector
    /// that holds it (one extra indirection). The indirect form is preferred because a
    /// subscription refresh can rename nodes, and the indirection keeps the listener binding
    /// stable across that. Either way the invariant is the same: there is exactly one
    /// reachable egress and it is the pinned one.
    /// </summary>
    private static CheckResult CheckGroupMembers(PreflightContext ctx)
    {
        if (ctx.Mihomo is null)
            return Fail("PF-03", "保护组成员恰好是固定出口", "无法连接控制器");

        var group = ctx.Config.Mihomo.ProtectedGroup;

        GroupSnapshot? snapshot;
        try
        {
            snapshot = ctx.Mihomo.TryGetGroup(group);
        }
        catch (Exception ex)
        {
            return Unverified("PF-03", "保护组成员恰好是固定出口", "读取保护组失败：" + ex.GetType().Name);
        }

        if (snapshot is null)
            return Fail("PF-03", "保护组成员恰好是固定出口", "保护组不存在（尚未创建专用代理组）");

        snapshot = ForAccountRecovery(ctx, snapshot);
        var members = snapshot.Members;
        if (members.Count == 0)
            return Fail("PF-03", "保护组成员恰好是固定出口", "保护组为空");
        if (snapshot.Now is null || !members.Contains(snapshot.Now) || snapshot.Now is "COMPATIBLE" or "DIRECT" or "PASS" ||
            members.Any(m => m is "COMPATIBLE" or "DIRECT" or "PASS"))
            return Fail("PF-03", "保护组成员恰好是固定出口", "保护组含未批准的成员或选择", leak: true);

        var allowed = new List<string> { ctx.Config.Mihomo.PinnedEgress };
        if (ctx.Config.Mihomo.AllowRejectMember) allowed.Add(ctx.Config.Mihomo.RejectName);

        var unexpected = members.Where(m => !allowed.Contains(m)).ToList();
        if (!members.Contains(ctx.Config.Mihomo.PinnedEgress) && unexpected.Count == 1)
        {
            // Allow one level of indirection, but only if it resolves to exactly one node and
            // that round-trip is itself verified below.
            var inner = TryResolveIndirection(ctx, unexpected[0], snapshot);
            if (inner is not null)
                return inner.Value.Status == CheckStatus.Pass
                    ? Pass("PF-03", "保护组成员恰好是固定出口", inner.Value.Detail)
                    : Fail("PF-03", "保护组成员恰好是固定出口", inner.Value.Detail, leak: !IsSafeDetail(inner.Value.Detail));
        }

        var evidence = new[] { $"members={members.Count}", $"unexpected={unexpected.Count}" };

        if (!members.Contains(ctx.Config.Mihomo.PinnedEgress))
            return Fail("PF-03", "保护组成员恰好是固定出口", "保护组不含固定出口", evidence);
        if (unexpected.Count > 0)
            return Fail("PF-03", "保护组成员恰好是固定出口",
                "保护组含未批准成员（直连/自动选择/其他节点）", evidence, leak: true);

        return Pass("PF-03", "保护组成员恰好是固定出口", "成员只有固定出口（和 REJECT）", evidence);
    }

    /// <summary>
    /// Resolves the optional single-node selector between the protected group and the node.
    /// Returns null when the member is not such a selector.
    /// </summary>
    private static (CheckStatus Status, string Detail)? TryResolveIndirection(PreflightContext ctx, string candidate, GroupSnapshot outer)
    {
        if (!ctx.Config.Mihomo.AllowIndirectPinnedGroup) return null;
        if (ctx.Mihomo is null) return null;

        GroupSnapshot? inner;
        try { inner = ctx.Mihomo.TryGetGroup(candidate); }
        catch { return null; }

        if (inner is null) return null; // not a group: it is an unexpected node name

        return EvaluateProtectedPath(outer, inner, candidate, ctx.Config.Mihomo.PinnedEgress, ctx.Config.Mihomo.RejectName);
    }

    // ------------------------------------------------------------------ PF-04
    // Recovery validates the intended route without opening the transaction's physical gate.
    // Only the expected REJECT selection is projected; members and the inner pinned group
    // still go through the ordinary checks below.
    private static GroupSnapshot ForAccountRecovery(PreflightContext ctx, GroupSnapshot snapshot) =>
        (ctx.ProtectionRecovery || ctx.AccountRecovery && ctx.Config.Clash.Mode == "builtin") && snapshot.Now == ctx.Config.Mihomo.RejectName
            && snapshot.Members.Contains(ctx.Config.Mihomo.RejectName)
            ? snapshot with { Now = snapshot.Members.Contains(Clash.ClashProvisioner.PinnedGroupName)
                ? Clash.ClashProvisioner.PinnedGroupName : ctx.Config.Mihomo.PinnedEgress } : snapshot;

    private static CheckResult CheckGroupNow(PreflightContext ctx)
    {
        if (ctx.Mihomo is null)
            return Fail("PF-04", "保护组当前选择为固定出口", "无法连接控制器");

        GroupSnapshot? snapshot;
        try { snapshot = ctx.Mihomo.TryGetGroup(ctx.Config.Mihomo.ProtectedGroup); }
        catch (Exception ex)
        {
            return Unverified("PF-04", "保护组当前选择为固定出口", "读取保护组失败：" + ex.GetType().Name);
        }

        if (snapshot is null)
            return Fail("PF-04", "保护组当前选择为固定出口", "保护组不存在（尚未创建专用代理组）");

        snapshot = ForAccountRecovery(ctx, snapshot);
        var permitted = new[] { ctx.Config.Mihomo.PinnedEgress, ctx.Config.Mihomo.RejectName, Clash.ClashProvisioner.PinnedGroupName };
        if (snapshot.Members.Count == 0 || snapshot.Members.Any(m => !permitted.Contains(m) || m is "COMPATIBLE" or "DIRECT" or "PASS") ||
            snapshot.Now is null || !snapshot.Members.Contains(snapshot.Now) || snapshot.Now is "COMPATIBLE" or "DIRECT" or "PASS")
            return Fail("PF-04", "保护组当前选择为固定出口", "保护组含未批准的成员或选择", leak: true);

        var now = snapshot.Now;
        if (now is null) return Fail("PF-04", "保护组当前选择为固定出口", "读取当前选择失败");

        if (now == ctx.Config.Mihomo.RejectName)
            return Fail("PF-04", "保护组当前选择为固定出口", RejectedDetail);

        if (now == ctx.Config.Mihomo.PinnedEgress)
            return Pass("PF-04", "保护组当前选择为固定出口", "当前选择为固定出口");

        // Indirect form: the protected group points at a single-node selector.
        if (ctx.Config.Mihomo.AllowIndirectPinnedGroup && !snapshot.Members.Contains(ctx.Config.Mihomo.PinnedEgress))
        {
            var inner = TryResolveIndirection(ctx, now, snapshot);
            if (inner is not null && inner.Value.Status == CheckStatus.Pass)
                return Pass("PF-04", "保护组当前选择为固定出口",
                    $"当前选择经中间组 {now} 落到唯一节点");
            if (inner is not null)
                return Fail("PF-04", "保护组当前选择为固定出口", inner.Value.Detail, leak: !IsSafeDetail(inner.Value.Detail));
        }

        return Fail("PF-04", "保护组当前选择为固定出口", "当前选择不是固定出口", leak: true);
    }

    // ------------------------------------------------------------------ PF-05
    private static CheckResult CheckEmptyFallback(PreflightContext ctx)
    {
        const string title = "空组行为为拒绝";
        if (ctx.Mihomo is null) return Fail("PF-05", title, "无法连接控制器");
        return EvaluateEmptyFallback(ctx.Mihomo.TryGetGroup(ctx.Config.Mihomo.ProtectedGroup),
            ctx.Mihomo.TryGetGroup(Clash.ClashProvisioner.PinnedGroupName),
            ctx.Mihomo.TryGetGroup(Clash.ClashProvisioner.ProbeGroupName), ctx.Config.Mihomo.RejectName);
    }

    public static CheckResult EvaluateEmptyFallback(GroupSnapshot? outer, GroupSnapshot? inner, GroupSnapshot? probe, string reject)
    {
        const string title = "空组行为为拒绝";
        foreach (var group in new[] { outer, inner })
        {
            if (group is null || group.Members.Count == 0 || group.Now is null ||
                group.Members.Append(group.Now).Any(m => m is "COMPATIBLE" or "DIRECT" or "PASS"))
                return Fail("PF-05", title, "保护路径存在不安全的组或选择", leak: group is not null && group.Members.Append(group.Now ?? "").Any(m => m is "COMPATIBLE" or "DIRECT" or "PASS"));
        }
        return probe?.Now == reject
            ? Pass("PF-05", title, "保护路径不会退化为直连")
            : Fail("PF-05", title, "探测通道未关闭");
    }

    // ------------------------------------------------------------------ PF-06
    private static CheckResult CheckRuleOrder(PreflightContext ctx)
    {
        if (ctx.Mihomo is null) return Fail("PF-06", "规则顺序不会把受保护流量导向直连", "无法连接控制器");

        JsonDocument doc;
        try
        {
            doc = ctx.Mihomo.GetJson("/rules");
        }
        catch (Exception ex)
        {
            return Unverified("PF-06", "规则顺序不会把受保护流量导向直连",
                "规则列表解析失败：" + ex.GetType().Name);
        }

        using (doc)
        {
            if (!doc.RootElement.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array)
                return Unverified("PF-06", "规则顺序不会把受保护流量导向直连", "规则列表结构不符合预期");

            var total = rules.GetArrayLength();
            if (total == 0)
                return Untested("PF-06", "规则顺序不会把受保护流量导向直连",
                    "控制器返回空规则列表（可能由规则集承载）；需结合专用监听器判断");

            var directBeforeGroup = 0;
            foreach (var rule in rules.EnumerateArray())
            {
                var proxy = rule.TryGetProperty("proxy", out var p) ? p.GetString() ?? "" : "";
                if (proxy.Equals(ctx.Config.Mihomo.ProtectedGroup, StringComparison.Ordinal))
                    break;
                if (proxy.Equals("DIRECT", StringComparison.Ordinal)) directBeforeGroup++;
            }

            var evidence = new[] { $"rules={total}", $"direct-rules-before-group={directBeforeGroup}" };

            var parsed = rules.EnumerateArray()
                .Select(r => new RuntimeRule(
                    r.TryGetProperty("type", out var rt) ? rt.GetString() ?? "" : "",
                    r.TryGetProperty("payload", out var rp) ? rp.GetString() ?? "" : "",
                    r.TryGetProperty("proxy", out var rx) ? rx.GetString() ?? "" : ""))
                .ToList();
            var b8Active = Monitor.HostRoutePolicy.IsB8Active(ctx.Config);

            var dedicated = ctx.Listeners.FirstOrDefault(l => l.Port == ctx.Config.Mihomo.ProtectedListener.Port);
            if (dedicated is not null)
            {
                if (b8Active)
                {
                    var listenerOk = ctx.Config.Clash.Mode == "builtin"
                        ? Clash.BuiltinConfig.ListenerTargets(ctx.Config, dedicated, ctx.Config.Mihomo.ProtectedGroup)
                        : string.IsNullOrEmpty(dedicated.Proxy) && string.IsNullOrEmpty(dedicated.Rule);
                    var prefixOk = ClaudeRejectRules.TryStripManagedPrefix(ctx.Config, parsed, out _, out var prefixErr);
                    return listenerOk && prefixOk
                        ? Pass("PF-06", "规则顺序不会把受保护流量导向直连",
                            "B8 7901 受管前缀规则完整位于订阅规则之前，无放行规则抢先", evidence)
                        : Fail("PF-06", "规则顺序不会把受保护流量导向直连", prefixErr ?? "监听器不应保留直绑或前缀校验失败", evidence, leak: true);
                }
                return (ctx.Config.Clash.Mode == "builtin" ? Clash.BuiltinConfig.ListenerTargets(ctx.Config, dedicated, ctx.Config.Mihomo.ProtectedGroup)
                    : dedicated.Proxy.Equals(ctx.Config.Mihomo.ProtectedGroup, StringComparison.Ordinal))
                    ? Pass("PF-06", "规则顺序不会把受保护流量导向直连",
                        "专用监听器直接固定到保护组，规则不参与决策", evidence)
                    : Fail("PF-06", "规则顺序不会把受保护流量导向直连", "监听器 proxy 不是保护组", evidence, leak: true);
            }

            return Untested("PF-06", "规则顺序不会把受保护流量导向直连",
                "运行配置不可读，无法确认监听器是否绕过规则", evidence);
        }
    }

    // ------------------------------------------------------------------ PF-07
    private static CheckResult CheckDnsConfig(PreflightContext ctx)
    {
        var dns = ctx.Dns;
        if (dns is null)
            return Untested("PF-07", "DNS 配置可解释",
                "运行配置路径未设置或不可读，无法核对 DNS 出口");

        var forbidden = ctx.Config.Dns.ForbiddenNameserverSchemes;
        var violations = new List<string>();

        foreach (var server in dns.DefaultNameserver.Concat(dns.Nameserver)
                     .Concat(dns.ProxyServerNameserver).Concat(dns.Fallback))
        {
            if (RuntimeDnsConfig.IsForbiddenScheme(server, forbidden)) violations.Add("forbidden-scheme");
        }

        var evidence = new[] { $"default={dns.DefaultNameserver.Count}", $"nameserver={dns.Nameserver.Count}", $"policy={dns.NameserverPolicyKeys.Count}" };

        if (violations.Count > 0)
            return Fail("PF-07", "DNS 配置可解释", "DNS 配置引用了系统/DHCP 解析器", evidence);

        return Verified("PF-07", "DNS 配置可解释", "DNS 配置项可解释，运行效果需 PF-17 实测", evidence);
    }

    // ------------------------------------------------------------------ PF-08
    private static CheckResult CheckRespectRules(PreflightContext ctx)
    {
        var dns = ctx.Dns;
        if (dns?.RespectRules != true)
            return Verified("PF-08", "respect-rules 无循环依赖", "未启用 respect-rules，无循环依赖");

        if (dns.ProxyServerNameserver.Count == 0)
            return Fail("PF-08", "respect-rules 无循环依赖", "启用 respect-rules 但缺少 proxy-server-nameserver");

        var allEncrypted = dns.ProxyServerNameserver.All(RuntimeDnsConfig.IsEncrypted);
        return allEncrypted
            ? Verified("PF-08", "respect-rules 无循环依赖", "节点解析使用加密上游")
            : Fail("PF-08", "respect-rules 无循环依赖", "节点解析存在明文上游，可能循环或泄露");
    }

    // ------------------------------------------------------------------ PF-09
    private static CheckResult CheckFirewallPrereqs(JsonElement facts)
    {
        var evidence = new List<string>();
        var problems = new List<string>();

        var mpsSvc = WindowsFacts.Str(facts, "mpsSvc");
        evidence.Add($"MpsSvc={mpsSvc}");
        if (mpsSvc != "Running") problems.Add("防火墙服务未运行");

        var profiles = WindowsFacts.Arr(facts, "profiles");
        evidence.Add($"profiles={profiles.Count}");
        foreach (var profile in profiles)
        {
            var name = WindowsFacts.Str(profile, "name");
            if (!WindowsFacts.Str(profile, "enabled").Equals("True", StringComparison.OrdinalIgnoreCase))
                problems.Add($"{name} 配置文件未启用");
            if (!WindowsFacts.Str(profile, "allowLocalRules").Equals("True", StringComparison.OrdinalIgnoreCase))
                problems.Add($"{name} 禁止本地规则");
        }

        if (WindowsFacts.Bool(facts, "allowLocalRulesGpoDisabled"))
            problems.Add("组策略禁止本地防火墙规则");

        var thirdParty = WindowsFacts.StrArr(facts, "thirdPartyFirewall");
        if (thirdParty.Count > 0) problems.Add("存在第三方防火墙，无法验证规则实际生效");

        return problems.Count == 0
            ? Pass("PF-09", "防火墙前提满足", "防火墙服务与三个配置文件均满足前提", evidence)
            : Fail("PF-09", "防火墙前提满足", string.Join("；", problems), evidence);
    }

    // ------------------------------------------------------------------ PF-10
    public static CheckResult CheckCoverage(PreflightContext ctx, List<ResolvedApp> apps, JsonElement facts, Func<string, DesktopSignature>? signature = null)
    {
        var ruleCount = WindowsFacts.Int(facts, "aegRuleCount");
        var evidence = new List<string> { $"aeg-rules={ruleCount}" };

        if (apps.Any(a => a.Kind == "dedicated-browser" && !a.Found))
            return Fail("PF-10", "防火墙规则覆盖当前可执行文件路径", Browser.BrowserRepair.MissingDetail, evidence.ToArray());

        if (ruleCount == 0)
            return Fail("PF-10", "防火墙规则覆盖当前可执行文件路径", "尚未写入任何规则（未 arm）", evidence.ToArray(), leak: true);

        var rules = DesktopUpdateClassifier.Rules(facts);
        ctx.DesktopUpdates = DesktopUpdateClassifier.Discover(apps, facts, signature);
        var missing = new List<string>();

        foreach (var app in apps.Where(a => a.Found))
        {
            foreach (var exe in app.Executables)
            {
                  if (Policy.FirewallPolicy.CoverageProblems(exe, rules).Count != 0
                      && !ctx.DesktopUpdates.Contains(exe, StringComparer.OrdinalIgnoreCase)) missing.Add(app.Id);
            }
        }

        evidence.Add($"apps={apps.Count}");
        evidence.Add($"uncovered={missing.Count}");

        if (apps.All(a => !a.Found))
            return Fail("PF-10", "防火墙规则覆盖当前可执行文件路径", "未发现任何受保护可执行文件", evidence.ToArray());

        if (missing.Count == 0 && !Policy.FirewallPolicy.HasAnthropicRule(rules))
            return Fail("PF-10", "防火墙规则覆盖当前可执行文件路径", AnthropicRuleMissingDetail, evidence);

        return missing.Count == 0
            ? Pass("PF-10", "防火墙规则覆盖当前可执行文件路径", ctx.DesktopUpdates.Count > 0 ? DesktopUpdateSession.Reason : "当前路径均已被阻止规则覆盖", evidence)
            : Fail("PF-10", "防火墙规则覆盖当前可执行文件路径",
                "以下受保护对象未被覆盖：" + string.Join(",", missing.Distinct()), evidence, leak: true);
    }

    // ------------------------------------------------------------------ PF-11
    /// <summary>
    /// v2 three-way classification (PLAN-v2 4.5):
    ///  1. pinned node delay test fails  -> "node unreachable" (block, offer retry / change node)
    ///  2. node up, no endpoint returned an IP -> "endpoint unusable" (do NOT block: the probe
    ///     site is down, that is not the guard's fault)
    ///  3. endpoint answered but IP differs -> "egress mismatch" (block, confirm new egress)
    /// </summary>
    public static CheckResult CheckEgressProbe(PreflightContext ctx, Func<int?>? delay = null, Func<EgressInfo?>? observe = null,
        EgressPassRecord? passRecord = null)
    {
        ctx.EgressTimeZone = null;
        // Injected probes (tests) never touch the real record unless they bring their own.
        var record = passRecord ?? (observe is null ? new EgressPassRecord() : null);
        if (!ctx.IncludeProbe)
            return Untested("PF-11", "出口探测经专用监听器且出口匹配", "未启用探测（--probe）");

        // 1. Node reachability first. This separates "the proxy is down" from "the probe site is down".
        // One retry: right after a Clash restart the first test often times out while the core is
        // still bootstrapping DNS (W7 acceptance hit exactly this).
        var nodeDelay = delay is not null ? delay() : ctx.Mihomo?.TestNodeDelay(ctx.Config.Mihomo.PinnedEgress)
                        ?? ctx.Mihomo?.TestNodeDelay(ctx.Config.Mihomo.PinnedEgress);
        if (nodeDelay is null)
        {
            return Fail("PF-11", "出口探测经专用监听器且出口匹配",
                "固定节点当前连不上（延迟测试超时）。可能：校园网暂时拦截该节点端口、节点故障、或节点被下线。" + (ctx.Config.Mihomo.FailoverMode == "fixed" ? "已设为不自动切换。" : ""),
                new[] { $"node={ctx.Config.Mihomo.PinnedEgress}" });
        }

        // 2. Probe egress through the dedicated listener (same path the protected apps use).
        ProbeOutcome outcome;
        EgressInfo? info;
        if (observe is null) info = EgressProbe.Observe(ctx.Config.Egress, ctx.Config.Mihomo.ProtectedListener.Port, out outcome);
        else { info = observe(); outcome = ProbeOutcome.Fail("injected"); }

        if (info is null)
        {
            // Node is up but no endpoint returned a usable IP: the probe site is down/captive.
            // This must NOT block launch.
            return Untested("PF-11", "出口探测经专用监听器且出口匹配",
                "节点可达，但探测网站不可用（超时/返回非 IP/被验证码劫持）。这不算防护失效，仅无法自动核验出口。",
                new[] { $"nodeDelay={nodeDelay}ms", $"detail={outcome.Detail}" });
        }

        // 3. Judge: network rule (ASN + country) or the per-node confirmed IP set.
        var networkRule = EgressPolicy.UsesNetworkRule(ctx.Config.Egress);
        var verdict = EgressPolicy.Judge(ctx.Config.Egress, ctx.Config.Mihomo.PinnedEgress, info, out var reason);
        var evidence = new[]
        {
            $"nodeDelay={nodeDelay}ms",
            $"observed={Redact.Ip(info.Ip)}",
            $"rule={(networkRule ? "asn+country" : "confirmed-ip")}"
        };

        switch (verdict)
        {
            case EgressVerdict.Unknown:
                // The labels could not be looked up (W43 D4). Waving that through would let a swapped
                // node pass whenever the lookup site is down. Same IP as the last pass under this rule:
                // nothing changed, allow. Otherwise: cannot confirm, do not launch (not a leak).
                if (record?.Matches(ctx.Config.Egress, info.Ip) == true)
                    return Pass("PF-11", "出口探测经专用监听器且出口匹配",
                        $"暂时查不到出口的运营商和国家，但出口和上次核验通过时相同（节点延迟 {nodeDelay}ms）",
                        evidence.Append("labels=unavailable,same-as-last-pass"));
                return Unverified("PF-11", "出口探测经专用监听器且出口匹配",
                    EgressUnconfirmedDetail, evidence.Append("labels=unavailable,ip-changed-or-unknown"));
            case EgressVerdict.Rejected:
                // Only the confirmed-IP mode can be fixed by confirming this exact IP.
                if (!networkRule) ctx.ProbeObserved = info.Ip;
                return Fail("PF-11", "出口探测经专用监听器且出口匹配",
                    networkRule
                        ? reason + "。节点可能被替换成了别的地区/机房，请检查订阅。"
                        : reason + "（节点换了 IP，或刚切换到新节点）。核对后点\"确认为新出口\"；不认识这个出口就不要确认。",
                    evidence, leak: networkRule);
            default:
                if (networkRule) record?.Remember(ctx.Config.Egress, info.Ip);
                ctx.EgressTimeZone = info.TimeZone;
                ctx.EgressSummary = string.Join(" · ", new[] { info.Country, info.Asn }.Where(s => !string.IsNullOrEmpty(s)));
                return Pass("PF-11", "出口探测经专用监听器且出口匹配",
                    $"{reason}（节点延迟 {nodeDelay}ms）", evidence);
        }
    }

    public static CheckResult EvaluateTimeZone(string? exitIana, TimeZoneInfo current, TimeZoneSection settings, bool? autoTimeZone = null, string? choice = null)
    {
        if (autoTimeZone ?? Install.TzUtilSystem.IsAutoTimeZoneEnabled())
            return Gap("PF-29", "时区与出口一致", "Windows 的『自动设置时区』已打开，请在 设置 → 时间和语言 里关闭后再试");
        var plan = Install.TimeZoneSync.Plan(exitIana, current, DateTimeOffset.UtcNow, settings, choice);
        const string title = "时区与出口一致";
        var detail = $"当前时区 {current.Id}，出口时区 {exitIana ?? "未知"}";
        return plan.State switch {
            Install.TimeZonePlanState.Unknown => Untested("PF-29", title, detail),
            Install.TimeZonePlanState.Matched => Pass("PF-29", title, detail),
            _ => Gap("PF-29", title, detail)
        };
    }

    // ------------------------------------------------------------------ PF-12
    public static CheckResult EvaluateFirewallSelfTest(string id, string title, string item, Policy.SelfTestReport? report, DateTimeOffset now)
    {
        var state = Policy.FirewallSelfTest.Evaluate(report, item, now);
        var detail = state is CheckStatus.Pass or CheckStatus.Fail or CheckStatus.Gap ? $"来自防火墙自检（{report!.Time:yyyy-MM-dd}）：{report.Items.GetValueOrDefault(item)?.Detail ?? "检查未完成"}" : "请在‘更多’里运行防火墙自检";
        return new CheckResult { Id = id, Title = title, Status = state, Detail = detail, Leak = (id is "PF-12" or "PF-14") && state == CheckStatus.Fail && report?.Items.GetValueOrDefault(item)?.Status == "fail" };
    }
    private static CheckResult CheckFirewallSelfTest(string id, string title, string item)
        => EvaluateFirewallSelfTest(id, title, item, Policy.FirewallSelfTest.Read(), DateTimeOffset.Now);

    // ------------------------------------------------------------------ PF-13

    // ------------------------------------------------------------------ PF-14

    // ------------------------------------------------------------------ PF-15
    private static CheckResult CheckFreshDns(JsonElement facts)
    {
        var logEnabled = WindowsFacts.Bool(facts, "dnsClientLogEnabled");
        return logEnabled
            ? Untested("PF-15", "新鲜 DNS 查询走预期链路", "需要执行随机子域名查询并与日志比对")
            : Gap("PF-15", "新鲜 DNS 查询走预期链路", "DNS Client 操作日志未启用，无法观察系统解析器路径");
    }

    // ------------------------------------------------------------------ PF-16
    private static CheckResult CheckNrptEffective(PreflightContext ctx, JsonElement facts)
    {
        if (ctx.Config.Clash.Mode == "builtin") return EvaluateBuiltinNrpt(ctx.Config, facts);
        var expected = ctx.Config.Dns.MihomoDnsListen;
        var effective = WindowsFacts.Arr(facts, "nrptEffective");
        // v2: NRPT covers the Claude domains (the ones whose local resolution must fail closed).
        var namespaces = ctx.Config.Dns.BlockedDomains();
        var missing = new List<string>();
        var evidence = new List<string> { $"namespaces={namespaces.Count}", $"nrpt-rules={effective.Count}" };

        foreach (var ns in namespaces)
        {
            // NRPT returns namespaces with a leading dot (".claude.ai"); compare in one
            // normalised form so the dot never decides the outcome.
            // 与自带内核模式对齐：同时拒绝同规则混入外部 DNS 或更具体子域规则覆盖父域。
            var want = Policy.NrptPolicy.Normalize(ns);
            var hits = effective.Where(e => Policy.NrptPolicy.Normalize(WindowsFacts.Str(e, "namespace")) == want).ToArray();
            var covered = effective.Where(e =>
            {
                var name = Policy.NrptPolicy.Normalize(WindowsFacts.Str(e, "namespace"));
                return name == want || name.EndsWith("." + want, StringComparison.Ordinal);
            });

            if (hits.Length == 0 || covered.Any(e =>
                {
                    var servers = WindowsFacts.StrArr(e, "servers");
                    return servers.Count == 0 || servers.Any(s => s != "127.0.0.1" && s != "::1");
                }))
                missing.Add(ns);
        }

        if (missing.Count > 0)
            return Fail("PF-16", "NRPT 有效策略指向本机 DNS",
                "以下命名空间未定向到本机 DNS：" + string.Join(",", missing), evidence.ToArray(), leak: true);

        evidence.Add($"expected-listen={Redact.Ip(expected)}");
        return Pass("PF-16", "NRPT 有效策略指向本机 DNS", "受保护命名空间均已定向到本机", evidence);
    }

    // ------------------------------------------------------------------ PF-17
    /// <summary>
    /// v2 real test: the local resolver (Mihomo on 127.0.0.1:53) must REFUSE or not answer for
    /// the Claude domains, and must resolve a normal domain. This proves the fail-closed DNS
    /// path actually holds, rather than trusting the config alone.
    /// </summary>
    internal static CheckResult CheckDnsPath(PreflightContext ctx, JsonElement facts, bool systemDnsProtected,
        Func<string, bool?>? systemResolve = null)
    {
        if (ctx.Config.Clash.Mode == "builtin")
        {
            var endpoint = DnsEndpoint.Parse(ctx.Config.Dns.MihomoDnsListen);
            var result = Clash.BuiltinDns.Validate(ctx.Config, endpoint.Address, checkSystem: systemDnsProtected);
            var detected = NetworkInterferers.Detect();
            if (!result.Ok)
                return DnsPathCheckResult(false, result.Code, result.Detail, result.Evidence ?? Array.Empty<string>(), detected);
            if (!systemDnsProtected)
                return Unverified("PF-17", "受保护域名实际解析路径", "NRPT 系统规则尚未生效，已跳过系统解析验证（本机 53 端口已拒绝）",
                    result.Evidence ?? Array.Empty<string>());
            return DnsPathCheckResult(true, result.Code, result.Detail, result.Evidence ?? Array.Empty<string>(), detected);
        }
        var listen = ctx.Config.Dns.MihomoDnsListen;
        var hostPort = ParseListen(listen);
        if (hostPort is null)
            return Untested("PF-17", "受保护域名实际解析路径", "无法解析 DNS 监听地址 " + listen);

        var (host, port) = hostPort.Value;
        var verdict = DnsPathVerdict.Evaluate(host, port, ctx.Config.Dns.BlockedDomains(), DnsQuery.QueryValidated, DnsQuery.QueryTcp,
            systemResolve ?? Clash.BuiltinDns.SystemResolve, checkSystem: systemDnsProtected);
        var vergeDetected = NetworkInterferers.Detect();
        if (!verdict.Ok)
            return DnsPathCheckResult(false, verdict.Code, verdict.Detail, verdict.Evidence, vergeDetected);
        if (!systemDnsProtected)
            return Unverified("PF-17", "受保护域名实际解析路径", "NRPT 系统规则尚未生效，已跳过系统解析验证（本机 53 端口已拒绝）", verdict.Evidence);
        return DnsPathCheckResult(true, verdict.Code, verdict.Detail, verdict.Evidence, vergeDetected);
    }

    public static CheckResult DnsPathCheckResult(bool ok, string code, string detail, IReadOnlyList<string> evidence, IReadOnlyList<string> detected)
    {
        var bothBlocked = evidence.Any(e => e.Contains("UDP=blocked；TCP=blocked"));
        var mention = detected.Count == 0 ? "" : "（检测到：" + string.Join("、", detected) + "）";
        if (bothBlocked) detail += "；可能是游戏加速器或其他代理软件拦截了本机 DNS，请先暂停或退出它们，再点重新检查";
        if (bothBlocked || ok && code.Contains("validated-tcp")) detail += mention;
        return ok ? Pass("PF-17", "受保护域名实际解析路径", detail, evidence)
            : Fail("PF-17", "受保护域名实际解析路径", detail, evidence, leak: code is "dns-leak" or "dns-system-leak");
    }

    private static (string host, int port)? ParseListen(string listen)
    {
        if (string.IsNullOrWhiteSpace(listen)) return null;
        var v = listen.Trim();
        string host;
        int port;
        if (v.StartsWith('['))
        {
            var close = v.IndexOf(']');
            if (close < 0) return null;
            host = v[1..close];
            if (!v[(close + 1)..].StartsWith(':')) return null;
            if (!int.TryParse(v[(close + 2)..], out port)) return null;
        }
        else
        {
            var colon = v.LastIndexOf(':');
            if (colon < 0) return null;
            host = v[..colon];
            if (!int.TryParse(v[(colon + 1)..], out port)) return null;
        }
        if (host == "0.0.0.0" || host == "::") host = "127.0.0.1";
        return (host, port);
    }

    // ------------------------------------------------------------------ PF-18
    private static CheckResult CheckDnsDependency(PreflightContext ctx)
    {
        var dns = ctx.Dns;
        if (dns is null)
            return Untested("PF-18", "DNS 不依赖校园网/系统解析器", "运行配置不可读");

        var forbidden = ctx.Config.Dns.ForbiddenNameserverSchemes;
        var problems = new List<string>();

        if (dns.DefaultNameserver.Any(s => RuntimeDnsConfig.IsForbiddenScheme(s, forbidden)))
            problems.Add("default-nameserver 含系统/DHCP 解析");
        if (dns.ProxyServerNameserver.Count == 0)
            problems.Add("缺少 proxy-server-nameserver（节点解析会走系统 DNS）");
        if (dns.ProxyServerNameserver.Any(s => RuntimeDnsConfig.IsForbiddenScheme(s, forbidden)))
            problems.Add("proxy-server-nameserver 含系统/DHCP 解析");
        if (dns.ProxyServerNameserver.Any(RuntimeDnsConfig.IsPlainUdp))
            problems.Add("proxy-server-nameserver 含明文 UDP（会被校园网劫持）");

        // v2: the Claude domains must be refused locally, not resolved through any upstream.
        var coversAll = ctx.Config.Dns.BlockedDomains().All(ns =>
            dns.NameserverPolicyKeys.Any(k =>
                k.TrimStart('+', '.').Equals(ns.TrimStart('.'), StringComparison.OrdinalIgnoreCase)));
        if (!coversAll)
            problems.Add("受保护命名空间未全部纳入 nameserver-policy");

        var evidence = new[] { $"default={dns.DefaultNameserver.Count}", $"proxy-ns={dns.ProxyServerNameserver.Count}", $"policy={dns.NameserverPolicyKeys.Count}" };

        return problems.Count == 0
            ? Pass("PF-18", "DNS 不依赖校园网/系统解析器", "受保护域名本地拒绝、节点解析走加密上游", evidence)
            : Fail("PF-18", "DNS 不依赖校园网/系统解析器", string.Join("；", problems), evidence);
    }

    // ------------------------------------------------------------------ PF-19
    private static CheckResult CheckClaudeCodeNative(PreflightContext ctx, JsonElement facts)
    {
        var result = CheckClaudeCodeNative(facts);
        // W54 P1-16：账号恢复期间不让无关的旧版 npm Claude Code 阻断回滚事务。
        if (ctx.AccountRecovery && result.Status == CheckStatus.Fail)
            return Gap("PF-19", result.Title, result.Detail + "（账号恢复期间暂不阻断回滚）");
        return result;
    }

    public static CheckResult CheckClaudeCodeNative(JsonElement facts)
    {
        if (!facts.TryGetProperty("claudeCode", out _))
            return Unverified("PF-19", "Claude Code 为原生安装", "无法读取 Claude Code 安装状态");

        if (ProtectedAppResolver.StandaloneClaudeCodeInstalled(facts) == false)
            return Pass("PF-19", "Claude Code 为原生安装", "未安装 Claude Code，已跳过（以后安装后在主界面重新检查）");
        var (ok, detail) = ProtectedAppResolver.CheckClaudeCodeIsNative(facts);
        return ok
            ? Pass("PF-19", "Claude Code 为原生安装", detail)
            : Fail("PF-19", "Claude Code 为原生安装", detail);
    }

    // ------------------------------------------------------------------ PF-20
    private static CheckResult CheckEncryptedDnsReachable(PreflightContext ctx)
    {
        var dns = ctx.Dns;
        if (dns is null)
            return Untested("PF-20", "引导用加密 DNS 可达", "运行配置不可读");

        var bootstrap = dns.ProxyServerNameserver.Concat(dns.DefaultNameserver)
            .Where(RuntimeDnsConfig.IsEncrypted).Distinct().ToList();

        if (bootstrap.Count == 0)
            return Fail("PF-20", "引导用加密 DNS 可达", "没有可用的加密引导解析器");

        // W54 P1-16：账号事务回滚/恢复允许在断网环境下完成，只核验已配置加密引导解析器，不做外网 TLS 探测。
        if (ctx.AccountRecovery)
            return Untested("PF-20", "引导用加密 DNS 可达", "账号恢复期间跳过外网连通性探测", new[] { $"bootstrap={bootstrap.Count}" });

        var results = Task.WhenAll(bootstrap.Select(entry => Task.Run(() => DnsReachability.CanConnectTls(entry).ok))).GetAwaiter().GetResult();
        var reachable = results.Count(ok => ok);

        var evidence = new[] { $"bootstrap={bootstrap.Count}", $"reachable={reachable}" };
        if (reachable == 0)
            return Fail("PF-20", "引导用加密 DNS 可达", "所有加密引导解析器均不可达（校园网可能屏蔽）", evidence);

        return Pass("PF-20", "引导用加密 DNS 可达", "至少一个加密引导解析器可达", evidence);
    }

    // ------------------------------------------------------------------ PF-21
    private static CheckResult CheckDnsListenLoopback(PreflightContext ctx)
    {
        if (ctx.Config.Clash.Mode == "builtin")
        {
            try
            {
                var endpoint = DnsEndpoint.Parse(ctx.Config.Dns.MihomoDnsListen);
                var identity = Clash.CoreHost.ReadIdentity(ctx.Config);
                var listeners = TcpOwners.ReadListeners();
                return identity is not null && ctx.Dns is not null && DnsEndpoint.Parse(ctx.Dns.Listen).Equals(endpoint)
                    && new[] { System.Net.Sockets.ProtocolType.Tcp, System.Net.Sockets.ProtocolType.Udp }
                        .All(p => Clash.BuiltinDns.Owns(endpoint, p, listeners, identity))
                    ? Pass("PF-21", "Mihomo DNS 只监听回环", "TCP/UDP 地址与自有内核身份匹配")
                    : Fail("PF-21", "Mihomo DNS 只监听回环", "DNS 运行地址或监听归属不符");
            }
            catch { return Fail("PF-21", "Mihomo DNS 只监听回环", "DNS 地址不合法"); }
        }
        var configured = ctx.Config.Dns.MihomoDnsListen;
        var configOk = configured.StartsWith("127.", StringComparison.Ordinal) || configured.StartsWith("[::1]", StringComparison.Ordinal);

        var runtimeListen = ctx.Dns?.Listen;
        var runtimeOk = runtimeListen is null
            || runtimeListen.StartsWith("127.", StringComparison.Ordinal)
            || runtimeListen.StartsWith("[::1]", StringComparison.Ordinal);

        var evidence = new[] { $"configured={Redact.Ip(configured.Split(':')[0])}", $"runtime={Redact.Ip(runtimeListen)}" };

        if (!configOk)
            return Fail("PF-21", "Mihomo DNS 只监听回环", "配置的 DNS 监听地址不是回环", evidence);
        if (!runtimeOk)
            return Fail("PF-21", "Mihomo DNS 只监听回环", "运行时 DNS 监听不是回环（局域网可用）", evidence);
        if (runtimeListen is null)
            return Untested("PF-21", "Mihomo DNS 只监听回环", "运行配置不可读，无法核验实际监听", evidence);

        return Pass("PF-21", "Mihomo DNS 只监听回环", "DNS 监听仅绑定回环", evidence);
    }

    // ---------------------------------------------------------------- helpers
    // ------------------------------------------------------------------ PF-22
    /// <summary>global mode sends everything through the selected proxy and direct mode bypasses
    /// every REJECT rule; only rule mode enforces the Claude-domain rejects for ordinary apps.</summary>
    private static CheckResult CheckRuleMode(PreflightContext ctx)
    {
        if (ctx.Mihomo is null) return Fail("PF-22", ctx.Config.Clash.Mode == "builtin" ? "自带内核处于规则模式" : "Clash 处于规则模式", "无法连接控制器");
        var mode = ctx.Mihomo.GetMode();
        return EvaluateRuleMode(mode);
    }

    public static CheckResult EvaluateRuleMode(string? mode)
    {
        if (mode is null) return Unverified("PF-22", "Clash 处于规则模式", "读不到运行模式");
        return mode.Equals("rule", StringComparison.OrdinalIgnoreCase)
            ? Pass("PF-22", "Clash 处于规则模式", "运行模式为 rule", new[] { $"mode={mode}" })
            : Fail("PF-22", "Clash 处于规则模式",
                $"运行模式是 {mode}，Claude 域名的拒绝规则不生效。点\"切回规则模式\"修复。", new[] { $"mode={mode}" }, leak: mode.Equals("global", StringComparison.OrdinalIgnoreCase) || mode.Equals("direct", StringComparison.OrdinalIgnoreCase));
    }

    // ------------------------------------------------------------------ PF-23
    /// <summary>Informational only: both states are safe (PLAN-v2 4.4), so this never blocks.</summary>
    private static CheckResult CheckSystemProxy(PreflightContext ctx)
    {
        const string title = "系统代理状态（仅提示）";
        if (ctx.Config.Clash.Mode == "builtin") return Untested("PF-23", title, "不适用：系统代理由原软件管理");
        var s = Clash.SystemProxy.Read(ctx.Config);
        var evidence = new[] { $"verge={s.VergeSetting?.ToString() ?? "unknown"}", $"registry={s.RegistryEnabled}" };
        var routed = !string.IsNullOrEmpty(ctx.Config.Mihomo.GeneralNode);
        var text = s.RegistryEnabled
            ? (routed ? "开：其他应用走所选节点" : "开：普通应用经 Clash 直连") + "，Claude 域名被规则拒绝；Clash 停止时普通应用也会断网"
            : "关：普通应用直连，Claude 域名靠系统 DNS 拒绝解析挡住";
        if (routed && string.Equals(ctx.Config.Mihomo.GeneralNode, ctx.Config.Mihomo.PinnedEgress, StringComparison.OrdinalIgnoreCase))
            text += "（其他应用和 Claude 共用同一出口 IP，有账号关联风险）";
        if (routed && !s.RegistryEnabled)
            return Verified("PF-23", title, text + "（\"其他应用\"选了节点，但系统代理没开，选的节点没有生效）", evidence);
        if (s.VergeSetting is { } v && v != s.RegistryEnabled)
            return Verified("PF-23", title, text + $"（Verge 设置为{(v ? "开" : "关")}，与实际不一致，重启 Clash 后以 Verge 设置为准）", evidence);
        return Pass("PF-23", title, text, evidence);
    }

    // ------------------------------------------------------------------ PF-24
    /// <summary>
    /// The dedicated browser is only as safe as its locked policies: proxy pinned to the
    /// listener, WebRTC off, extensions blocked. Checks the binary is Mozilla-signed, the policy
    /// file is exactly what we generate, and the browser is on the protected list (so PF-10's
    /// firewall coverage includes it). Not installed is not a failure: Desktop and Code do not
    /// need it.
    /// </summary>
    private static CheckResult CheckDedicatedBrowser(PreflightContext ctx, List<ResolvedApp> apps)
    {
        const string title = "专用浏览器完好";
        if (!Browser.BrowserManager.IsInstalled)
            return Untested("PF-24", title, "专用浏览器未安装（只影响\"打开 Claude 网页\"，不影响 Desktop / Code）");

        var evidence = new List<string> { $"version={Browser.BrowserManager.GetVersion() ?? "?"}" };
        var problems = new List<string>();

        var (signed, signer) = Browser.BrowserManager.VerifyInstalledSignature();
        evidence.Add(signed ? "signature=mozilla" : "signature=" + signer);
        if (!signed) problems.Add("firefox.exe 签名无效或不是 Mozilla 签名（" + signer + "）");

        var policy = Browser.BrowserManager.CheckPolicies(ctx.Config.Mihomo.ProtectedListener.Port, ctx.Config.BrowserPrivateMode, ctx.Config.SkipFirefoxTerms);
        evidence.Add($"policies={policy}");
        if (policy == Browser.BrowserManager.PolicyState.Missing) problems.Add("策略文件 policies.json 不存在（代理、WebRTC 都没锁定）");
        if (policy == Browser.BrowserManager.PolicyState.Differs) problems.Add("策略文件 policies.json 与启动器生成的不一致（被修改，或启动器升级后需重写）");
        if (policy == Browser.BrowserManager.PolicyState.Outdated) problems.Add(BrowserPolicyOutdatedDetail);

        var browserApp = apps.FirstOrDefault(a => a.Executables.Any(e =>
            string.Equals(e, Browser.BrowserManager.FirefoxExe, StringComparison.OrdinalIgnoreCase)));
        evidence.Add($"protected={(browserApp is not null)}");
        if (browserApp is null) problems.Add("专用浏览器不在受保护列表里，防火墙规则不会覆盖它（配置缺 dedicated-browser 条目）");

        return problems.Count == 0
            ? Pass("PF-24", title, "Mozilla 签名有效，策略文件与生成的一致，已纳入防火墙保护（覆盖情况见 PF-10）", evidence)
            : Fail("PF-24", title, string.Join("；", problems), evidence, leak: !signed || policy is Browser.BrowserManager.PolicyState.Missing or Browser.BrowserManager.PolicyState.Differs);
    }

    // ------------------------------------------------------------------ PF-25
    /// <summary>
    /// Negative control for the whole model: an ordinary app (this process is one: it is not on
    /// the protected list) must not be able to reach Claude, neither directly nor through Clash's
    /// general port. Deliberately sends NOTHING to Anthropic: a live request would itself leak the
    /// campus IP in exactly the case it is meant to catch. Instead:
    ///  - direct path: the system resolver (what any app uses, NRPT applies) returns no address
    ///    for any Claude domain, so there is nothing to connect to;
    ///  - general port: the core is in rule mode and the rules it actually enforces reject every
    ///    Claude domain before anything can route it out;
    ///  - positive control: a neutral site through the general port works, so the port is real.
    /// </summary>
    internal static CheckResult CheckOrdinaryAppsBlocked(PreflightContext ctx, bool systemDnsProtected,
        Func<string, System.Net.IPAddress[]?>? resolve = null)
    {
        const string title = "普通应用碰不到 Claude";
        if (ctx.Config.Clash.Mode == "builtin") return Verified("PF-25", title, "外部代理不受管，普通浏览器可能经原代理访问 Claude；受管入口由 PF-26/28 检查");
        var problems = new List<string>();
        var evidence = new List<string>();

        // W43 D6: the system resolver is asked only once the system DNS protection is confirmed
        // (PF-16 passed). Without it the query itself goes out in the clear to the local network's
        // DNS, i.e. exactly the leak this check exists to catch.
        if (systemDnsProtected)
        {
            resolve ??= SystemResolve;
            foreach (var domain in ctx.Config.Dns.BlockedDomains())
            {
                var resolved = resolve(domain);
                evidence.Add($"system-dns {domain}={(resolved is null ? "failed" : resolved.Length + " addr")}");
                if (resolved is { Length: > 0 }) problems.Add($"系统解析器能解析 {domain}（普通程序可以直连 Claude）");
            }
        }
        else evidence.Add("system-dns skipped (system DNS protection not confirmed)");

        if (ctx.Mihomo is null)
            return Fail("PF-25", title, "无法连接控制器，无法确认 Clash 普通端口的规则", evidence, leak: problems.Count > 0);

        var mode = ctx.Mihomo.GetMode() ?? "unknown";
        evidence.Add($"mode={mode}");
        if (!mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
            problems.Add($"Clash 运行模式是 {mode}，经普通端口访问 Claude 不会被拒绝");

        var rules = ctx.Mihomo.GetRules();
        if (!ClaudeRejectRules.TryStripManagedPrefix(ctx.Config, rules, out var effectiveRules, out var prefixError))
            problems.Add(prefixError!);
        var rulesOk = ClaudeRejectRules.Evaluate(effectiveRules, ctx.Config.Dns.BlockedDomains(),
            ctx.Config.Mihomo.RejectName, out var rulesDetail);
        evidence.Add("rules: " + rulesDetail);
        if (!rulesOk) problems.Add(rulesDetail);
        var expectedPatterns = ctx.Config.Clash.Mode == "builtin"
            ? (IReadOnlyList<string>)ctx.Config.Mihomo.ProtectedProcessPatterns
            : Clash.BuiltinConfig.ProcessPatterns(ctx.Config);
        var processOk = ClaudeRejectRules.EvaluateProcessRules(effectiveRules, expectedPatterns,
            ctx.Config.Mihomo.RejectName, out var processDetail);
        evidence.Add("process rules: " + processDetail);
        if (!processOk) problems.Add(processDetail);
        var cidrOk = ClaudeRejectRules.EvaluateCidrRejectRules(effectiveRules, ctx.Config.Dns.EffectiveBlockedCidrs(),
            ctx.Config.Mihomo.RejectName, out var cidrDetail);
        evidence.Add("cidr rules: " + cidrDetail);
        if (!cidrOk) problems.Add(cidrDetail);

        if (problems.Count > 0)
            return Fail("PF-25", title, string.Join("；", problems), evidence, leak: problems.Count > 0);
        // The Clash side is fine, but the direct path was not looked at: cannot confirm (blocks, not a leak).
        if (!systemDnsProtected)
            return Unverified("PF-25", title, OrdinaryAppsDnsUnconfirmedDetail, evidence);

        var port = ctx.Mihomo.GetGeneralProxyPort();
        if (port <= 0)
            return Pass("PF-25", title, "系统解析器拒绝 Claude 域名；Clash 未开放普通代理端口", evidence);

        var control = PositiveControlThrough(port);
        evidence.Add($"control via {port}={control.Detail}");
        return control.Ok
            ? Pass("PF-25", title, $"系统解析器拒绝 Claude 域名；普通端口 {port} 规则拒绝 Claude、普通网站可用", evidence)
            : Verified("PF-25", title, $"拒绝条件都满足，但经普通端口 {port} 访问普通网站也失败（{control.Detail}），正向对照不成立", evidence);
    }

    // ------------------------------------------------------------------ PF-26
    /// <summary>
    /// The groups around the protected path: the probe channel must be closed (REJECT) and bound
    /// to loopback, and the other-apps group must exist. Claude does not depend on them, but a
    /// channel left open lets any local process out through an unvetted node, and without them
    /// the guard cannot vet candidates. Missing means the Clash config predates them.
    /// </summary>
    private static CheckResult CheckAuxiliaryGroups(PreflightContext ctx)
    {
        var title = ctx.Config.Clash.Mode == "builtin" ? "探测通道关闭、工具入口就绪" : "探测通道关闭、普通流量组就绪";
        if (ctx.Mihomo is null) return Fail("PF-26", title, "无法连接控制器");

        string? findProcess = null;
        try
        {
            using var configs = ctx.Mihomo.GetJson("/configs");
            if (configs.RootElement.TryGetProperty("find-process-mode", out var value)) findProcess = value.GetString();
        }
        catch { }
        if (findProcess is null && File.Exists(ctx.Config.Mihomo.RuntimeConfigPath))
        {
            var text = File.ReadAllText(ctx.Config.Mihomo.RuntimeConfigPath!);
            var match = System.Text.RegularExpressions.Regex.Match(text, @"(?im)^\s*find-process-mode\s*:\s*['"" ]?([a-z]+)");
            if (match.Success) findProcess = match.Groups[1].Value;
        }
        if (!string.Equals(findProcess, "always", StringComparison.OrdinalIgnoreCase))
            return Fail("PF-26", title, "进程查询未设为 always，需要重新写入");

        var probe = ctx.Mihomo.TryGetGroup(Clash.ClashProvisioner.ProbeGroupName);
        if (ctx.Config.Clash.Mode == "builtin") return EvaluateBuiltinAuxiliary(ctx.Config, ctx.Listeners, probe,
            ctx.Mihomo.TryGetGroup(Clash.ClashProvisioner.ToolsGroupName), ctx.Mihomo.GetRules(), findProcess);
        var general = ctx.Mihomo.TryGetGroup(Clash.ClashProvisioner.GeneralGroupName);
        if (probe is null || general is null)
            return Fail("PF-26", title, "Clash 配置是旧版，缺少探测通道或普通流量组，需要重新写入");

        var spec = ctx.Config.Mihomo.ProbeListener;
        var listener = ctx.Listeners.FirstOrDefault(l => l.Name.Equals(spec.Name, StringComparison.OrdinalIgnoreCase));
        if (listener is null || listener.Port != spec.Port || (ctx.Config.Clash.Mode == "builtin" ? !Clash.BuiltinConfig.ListenerTargets(ctx.Config, listener, Clash.ClashProvisioner.ProbeGroupName) : listener.Proxy != Clash.ClashProvisioner.ProbeGroupName))
            return Fail("PF-26", title, "探测监听器缺失或被改动，需要重新写入");
        if (listener.Listen is not ("127.0.0.1" or "::1" or "localhost"))
            return Fail("PF-26", title, "探测监听器不是回环地址，需要重新写入");

        var tools = ctx.Config.Mihomo.ToolsListener;
        var toolsListener = ctx.Listeners.FirstOrDefault(l => l.Name.Equals(tools.Name, StringComparison.OrdinalIgnoreCase));
        if (!ToolsListenerValid(toolsListener, tools) || ctx.Mihomo.TryGetGroup(Clash.ClashProvisioner.ToolsGroupName) is null)
            return Fail("PF-26", title, "开发工具监听器或路由组缺失或不安全，需要重新写入");
        var rules = ctx.Mihomo.GetRules();
        if (!Monitor.HostRoutePolicy.PrefixMatches(ctx.Config, rules, 0, out var b8PrefixCount))
            return Fail("PF-26", title, "7901 受管规则前缀不完整或被改动，需要重新写入");
        var effectiveAfterPrefix = rules.Skip(b8PrefixCount).ToList();
        if (!ClaudeRejectRules.EvaluateCidrRejectRules(effectiveAfterPrefix, ctx.Config.Dns.EffectiveBlockedCidrs(), ctx.Config.Mihomo.RejectName, out _))
            return Fail("PF-26", title, "受管 IP 段拒绝规则缺失或顺序不正确，需要重新写入");
        var prefix = b8PrefixCount + Clash.BuiltinConfig.ProcessPatterns(ctx.Config).Count + ctx.Config.Dns.BlockedDomains().Count + ctx.Config.Dns.EffectiveBlockedCidrs().Count;
        if (!ToolsRuleValid(rules, prefix, tools.Name))
            return Fail("PF-26", title, "开发工具入口规则位置不正确，需要重新写入");

        if (probe.Now != ctx.Config.Mihomo.RejectName)
            return Fail("PF-26", title, "探测通道当前选择不是拒绝（上次探测可能中断了）");
        return Pass("PF-26", title, "探测通道处于拒绝状态，普通流量组存在");
    }

    public static bool ToolsListenerValid(RuntimeListener? listener, ListenerSpec expected) => listener is not null && listener.Port == expected.Port && listener.Name.Equals(expected.Name, StringComparison.OrdinalIgnoreCase) && listener.Type.Equals("mixed", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(listener.Proxy) && listener.Listen is "127.0.0.1" or "::1" or "localhost";
    public static bool ToolsRuleValid(IReadOnlyList<RuntimeRule> rules, int prefix, string name) => prefix >= 0 && rules.Count > prefix && new[] { "IN-NAME", "InName", "InboundName" }.Contains(rules[prefix].Type, StringComparer.OrdinalIgnoreCase) && rules[prefix].Payload == name && rules[prefix].Proxy == Clash.ClashProvisioner.ToolsGroupName;

    // ------------------------------------------------------------------ PF-27
    /// <summary>
    /// Passing the gate has to mean Claude can work. Without this, Claude Code follows whatever
    /// HTTPS_PROXY the user's environment holds, and on Clash's general port the rules refuse it.
    /// Safe, but it looks exactly like a broken network.
    /// </summary>
    private static CheckResult CheckCodeProxy(PreflightContext ctx, JsonElement facts)
    {
        const string title = "Claude Code 固定走保护端口";
        if (ProtectedAppResolver.StandaloneClaudeCodeInstalled(facts) == false)
            return Pass("PF-27", title, "未安装 Claude Code，已跳过");
        var port = ctx.Config.Mihomo.ProtectedListener.Port;
        return Apps.CodeProxy.IsPinned(Apps.CodeProxy.ReadSettings(), port)
            ? Pass("PF-27", title, $"Claude Code（含 Desktop 内置）的代理固定为 127.0.0.1:{port}")
            : Fail("PF-27", title, "Claude Code（含 Desktop 内置）没有固定走保护端口，规则模式下会连不上", leak: true);
    }

    private static System.Net.IPAddress[]? SystemResolve(string host)
    {
        try
        {
            var task = System.Net.Dns.GetHostAddressesAsync(host);
            return task.Wait(5000) ? task.Result : null;
        }
        catch { return null; }
    }

    private static (bool Ok, string Detail) PositiveControlThrough(int port)
    {
        try
        {
            using var handler = new System.Net.Http.HttpClientHandler
            {
                Proxy = new System.Net.WebProxy($"http://127.0.0.1:{port}"),
                UseProxy = true,
                AllowAutoRedirect = false
            };
            using var http = new System.Net.Http.HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
            var failures = new List<string>();
            foreach (var url in new[] { "http://www.msftconnecttest.com/connecttest.txt", "https://www.gstatic.com/generate_204" })
            {
                try
                {
                    using var resp = http.GetAsync(url).GetAwaiter().GetResult();
                    var status = (int)resp.StatusCode;
                    if (resp.IsSuccessStatusCode) return (true, $"{url}: {status}");
                    failures.Add($"{url}: {status}");
                }
                catch (Exception ex) { failures.Add($"{url}: {ex.GetType().Name}"); }
            }
            return (false, string.Join(", ", failures));
        }
        catch (Exception ex) { return (false, ex.GetType().Name); }
    }

    private static CheckResult Safe(string id, string title, Func<CheckResult> check)
    {
        try { return check(); }
        catch (Exception ex)
        {
            return Unverified(id, title, "检查执行失败：" + ex.GetType().Name + ": " + Short(ex.Message));
        }
    }

    private static string Short(string s) => s.Length > 160 ? s[..160] : s;

    private static CheckResult Pass(string id, string title, string detail, IEnumerable<string>? evidence = null)
        => new() { Id = id, Title = title, Status = CheckStatus.Pass, Detail = detail, Evidence = evidence?.ToArray() ?? Array.Empty<string>() };

    private static CheckResult Verified(string id, string title, string detail, IEnumerable<string>? evidence = null)
        => new() { Id = id, Title = title, Status = CheckStatus.Verified, Detail = detail, Evidence = evidence?.ToArray() ?? Array.Empty<string>() };

    private static CheckResult Untested(string id, string title, string detail, IEnumerable<string>? evidence = null)
        => new() { Id = id, Title = title, Status = CheckStatus.Untested, Detail = detail, Evidence = evidence?.ToArray() ?? Array.Empty<string>() };

    private static CheckResult Gap(string id, string title, string detail, IEnumerable<string>? evidence = null)
        => new() { Id = id, Title = title, Status = CheckStatus.Gap, Detail = detail, Evidence = evidence?.ToArray() ?? Array.Empty<string>() };

    private static CheckResult Fail(string id, string title, string detail, IEnumerable<string>? evidence = null, bool leak = false)
        => new() { Id = id, Title = title, Status = CheckStatus.Fail, Detail = detail, Evidence = evidence?.ToArray() ?? Array.Empty<string>(), Leak = leak };

    private static CheckResult Unverified(string id, string title, string detail, IEnumerable<string>? evidence = null)
        => new() { Id = id, Title = title, Status = CheckStatus.Unverified, Detail = detail, Evidence = evidence?.ToArray() ?? Array.Empty<string>() };
}
