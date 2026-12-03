using Aeg.Core;
using Aeg.Core.Install;
using Aeg.Core.Monitor;
using Aeg.Core.Policy;

namespace Aeg.Tests;

internal static partial class Program
{
    // W47 small fixes found in the W46 review (name-rule order, script path symbols, child processes).
    private static void TestW47Fixes()
    {
        // 1. PowerShell fallback: add the new name rules before removing the old ones that point elsewhere.
        var script = PowerShellNrptBackend.ApplyScript;
        var add = script.IndexOf("Add-DnsClientNrptRule -Namespace", StringComparison.Ordinal);
        var firstRemove = script.IndexOf("Remove-DnsClientNrptRule", StringComparison.Ordinal);
        var moveRemove = script.IndexOf("$moving | Where-Object { $created -notcontains $_.Name } | Remove-DnsClientNrptRule", StringComparison.Ordinal);
        Check("W47 NRPT script: new rules are added before any old rule is removed", add > 0 && firstRemove > add && moveRemove > add);
        Check("W47 NRPT script: keep-on-failure is only set after the new rules exist",
            script.IndexOf("$keepOnFailure = $true", StringComparison.Ordinal) > add
            && script.IndexOf("$keepOnFailure = $false", StringComparison.Ordinal) is var off && off > 0 && off < add
            && !script.Contains("$keepOnFailure = $moving.Count", StringComparison.Ordinal));
        Check("W47 NRPT script: verification comes after the old rules are removed",
            script.IndexOf("$effective = @(Get-DnsClientNrptPolicy", StringComparison.Ordinal) > moveRemove);
        Check("W47 NRPT script: ASCII only", script.All(c => c < 128));

        // 2. Scripts whose path has cmd special characters are refused (add and start); exe is not affected.
        var config = new GuardConfig(); config.Clash.Mode = "verge";
        var sys = @"C:\Windows\System32";
        var spaced = @"C:\My Tools\a&b.cmd";
        var tight = @"C:\Tools\x|y.bat";
        Check("W47 script path: spaces + symbol refused with the plain message",
            !ToolPrograms.Validate(spaced, config, out var r1) && r1 == "这个文件的路径里有特殊符号，请换个位置或改名后再添加");
        Check("W47 script path: no spaces + symbol refused", new[] { tight, @"C:\T\a^b.cmd", @"C:\T\100%.cmd", @"C:\T\go!.bat", @"C:\T\a>b.cmd", @"C:\T\a<b.bat" }
            .All(p => !ToolPrograms.Validate(p, config, out var r) && r == ToolPrograms.UnsafeScriptPathText));
        Check("W47 script path: normal script paths still allowed", ToolPrograms.Validate(@"C:\My Tools\build.cmd", config, out _) && ToolPrograms.Validate(@"C:\Tools\run.bat", config, out _));
        bool Throws(string p) { try { ToolPrograms.StartCommand(new(p, "x"), 7903, sys); return false; } catch (InvalidOperationException e) { return e.Message == ToolPrograms.UnsafeScriptPathText; } }
        Check("W47 script path: start refuses symbol paths (spaced and tight)", Throws(spaced) && Throws(tight));
        Check("W47 script path: normal script and exe-with-symbol still start",
            !Throws(@"C:\My Tools\build.cmd") && !Throws(@"C:\Tools\a&b.exe") && ToolPrograms.Validate(@"C:\Tools\a&b.exe", config, out _));

        // 3. Child processes: curl.exe (System32) started from a listed PowerShell counts for PowerShell.
        var ps = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        var curl = @"C:\Windows\System32\curl.exe";
        var table = new Dictionary<int, (int Parent, string? Path)>
        {
            [100] = (4, @"C:\Windows\explorer.exe"), [200] = (100, ps), [300] = (200, curl), [400] = (100, curl),
            [500] = (501, curl), [501] = (500, @"C:\loop.exe"),
        };
        (int Parent, string? Path)? Lookup(int pid) => table.TryGetValue(pid, out var e) ? e : null;
        var t0 = DateTimeOffset.Parse("2026-11-18T10:00:00+08:00");
        var watch = new ToolLaunchWatch();
        watch.Started(ps, "Windows PowerShell", t0);
        watch.Observe("aeg-tools", "aeg-tools", curl, t0.AddSeconds(5), 400, Lookup);
        Check("W47 child: a sibling started elsewhere (same grandparent, not under PowerShell) does not count",
            watch.Poll(t0.AddSeconds(6), 7903).Count == 0);
        watch.Observe("aeg-tools", "aeg-tools", curl, t0.AddSeconds(10), 300, Lookup);
        Check("W47 child: curl.exe whose parent is the listed PowerShell counts",
            watch.Poll(t0.AddSeconds(11), 7903) is [var m] && m.Contains("已经看到 Windows PowerShell"));
        Check("W47 child: ancestor walk stops on a parent loop", ToolLaunchWatch.AncestorPaths(500, Lookup).Count == 1);
        var other = new ToolLaunchWatch();
        other.Started(ps, "Windows PowerShell", t0);
        other.Observe("aeg-proxy", "aeg-tools", curl, t0.AddSeconds(5), 300, Lookup);
        other.Observe("aeg-tools", "aeg-tools", curl, t0.AddSeconds(5), null, Lookup);
        Check("W47 child: other listeners, or no pid, are not counted", other.Poll(t0.AddSeconds(6), 7903).Count == 0);
    }
}
