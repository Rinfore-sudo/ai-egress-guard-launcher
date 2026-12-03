namespace Aeg.Core.Probe;

public sealed record DnsPathResult(bool Ok, string Code, string Detail, IReadOnlyList<string> Evidence);

public static class DnsPathVerdict
{
    public static DnsPathResult Evaluate(string host, int port, IReadOnlyList<string> domains,
        Func<string, int, string, int, DnsQuery.Answer> udp, Func<string, int, string, int, DnsQuery.Answer> tcp,
        Func<string, bool?> system, bool checkSystem = true)
    {
        var evidence = new List<string>();
        static (string Status, string? Leak, List<string> Evidence) Check(string label, string host, int port, IReadOnlyList<string> domains,
            Func<string, int, string, int, DnsQuery.Answer> query, int timeout)
        {
            var local = new List<string>();
            var positive = query(host, port, "www.baidu.com", timeout);
            local.Add($"{label} 正控制: {DnsQuery.Describe(positive)}");
            if (positive.Rcode < 0) return ("blocked", null, local);
            if (positive.AnswerCount <= 0) return ("upstream-fail", null, local);

            // 正控制通过后并发探测全部受保护域名的负控制响应，按原始顺序收集全部证据再做最高优先级判定，
            // 防止前序域名超时（blocked/unknown）掩盖后续域名的真实解析泄露（leak）。
            var negResults = Task.WhenAll(domains.Select(domain => Task.Run(() =>
                (Domain: domain, Answer: query(host, port, "aeg-" + Guid.NewGuid().ToString("N") + "." + domain, 4000))
            ))).GetAwaiter().GetResult();

            string? firstBlocked = null;
            string? firstNegFail = null;
            foreach (var (domain, answer) in negResults)
            {
                local.Add($"{label} {domain}: {DnsQuery.Describe(answer)}");
                if (answer.AnswerCount > 0)
                    return ("leak", domain + " 被解析出地址（应该拒绝）", local);
                if (answer.Rcode < 0) firstBlocked ??= "blocked";
                else if (answer.Rcode is not (3 or 5) || answer.AnswerCount != 0) firstNegFail ??= "negative-fail";
            }
            if (firstBlocked is not null) return (firstBlocked, null, local);
            if (firstNegFail is not null) return (firstNegFail, null, local);
            return ("ok", null, local);
        }

        var udpTask = Task.Run(() => Check("UDP", host, port, domains, udp, 2000));
        var tcpTask = Task.Run(() => Check("TCP", host, port, domains, tcp, 4000));
        Task.WhenAll(udpTask, tcpTask).GetAwaiter().GetResult();
        var udpRes = udpTask.Result;
        var tcpRes = tcpTask.Result;

        evidence.AddRange(udpRes.Evidence);
        if (udpRes.Leak is null) evidence.AddRange(tcpRes.Evidence);
        var u = udpRes.Status;
        var t = udpRes.Leak is null ? tcpRes.Status : "未检查";
        var leak = udpRes.Leak ?? tcpRes.Leak;
        evidence.Add($"UDP={u}；TCP={t}");
        if (leak is not null) return new(false, "dns-leak", leak, evidence);
        var fallback = (u == "ok" && t == "blocked") || (t == "ok" && u == "blocked");
        if (!(u == "ok" && t == "ok") && !fallback)
            return new(false, u == "upstream-fail" || t == "upstream-fail" || u == "blocked" && t == "blocked" ? "dns-positive" : "dns-negative", "DNS 实际路径检查失败", evidence);
        if (checkSystem)
        {
            if (system("www.baidu.com") != true) return new(false, "dns-system-positive", "系统解析器正控制失败", evidence);
            var probes = domains
                .SelectMany(d => new[] { (Domain: d, Name: "aeg-" + Guid.NewGuid().ToString("N") + "." + d), (Domain: d, Name: d) })
                .ToArray();
            var sysResults = Task.WhenAll(probes.Select(p => Task.Run(() => (p.Domain, Resolved: system(p.Name))))).GetAwaiter().GetResult();
            string? nonFalseDomain = null;
            foreach (var (domain, resolved) in sysResults)
            {
                if (resolved == true)
                    return new(false, "dns-system-leak", "系统解析器解析出了 " + domain + " 的地址（应该拒绝）", evidence);
                if (resolved != false && nonFalseDomain is null)
                    nonFalseDomain = domain;
            }
            if (nonFalseDomain is not null)
                return new(false, "dns-system-negative", "系统解析器负控制失败：" + nonFalseDomain, evidence);
        }
        var detail = fallback ? (u == "blocked" ? "本机 DNS 的 UDP 查询被其他软件拦截（常见于游戏加速器或其他代理软件），已改用 TCP 验证：普通域名正常解析，Claude 域名全部被拒绝" : "本机 DNS 的 TCP 查询被其他软件拦截，已改用 UDP 验证：普通域名正常解析，Claude 域名全部被拒绝")
            : "普通域名正常解析，Claude 域名全部被拒绝（fail-closed）";
        return new(true, checkSystem ? (fallback ? "dns-validated-tcp" : "dns-validated") : (fallback ? "dns-resolver-validated-tcp" : "dns-resolver-validated"), detail, evidence);
    }
}
