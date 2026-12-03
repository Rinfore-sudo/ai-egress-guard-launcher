using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.WebUi;
using Aeg.Core.Win;
using YamlDotNet.RepresentationModel;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestToolPrograms()
    {
        var c = Bootstrap.CreateBuiltinDraft("");
        bool Rejected(string path, string reason) => !ToolPrograms.Validate(path, c, out var actual) && actual == reason;
        Check("tool programs path validation", Rejected(@"relative.exe", "请选择绝对路径") && Rejected(@"C:\x.txt", "请选择 exe、cmd 或 bat 程序") /* W46: scripts allowed */
            && Rejected(@"C:\x,y.exe", "路径不能包含逗号或换行") && Rejected(@"C:\.local\bin\claude.exe", "不能添加受保护的程序")
            && Rejected(@"C:\AegLauncher.exe", "不能添加保护器、内核或专用浏览器程序")
            && Rejected(@"C:\aeg.exe", "不能添加保护器、内核或专用浏览器程序")
            && Rejected(@"C:\AiEgressGuard\browser\chrome.exe", "不能添加受保护的程序")
            && ToolPrograms.Validate(@"C:\Program Files (x86)\X\x.exe", c, out _));
        c.Mihomo.ToolsRestrict = true;
        Check("tool programs empty effective restriction", !ToolPrograms.EffectiveRestrict(c));
        c.Mihomo.ToolsPrograms = Enumerable.Range(0, 20).Select(i => new ToolProgram($@"C:\x{i}.exe", "x")).ToList();
        c.Clash.Mode = "verge";
        Check("tool programs verge restriction disabled", !ToolPrograms.EffectiveRestrict(c));
        var snapshot = new SessionSnapshot(Aeg.Core.Monitor.GuardState.Ready, null, false, new(""), false, null, [], [], "", 7903, false, false, false, ToolsPrograms: c.Mihomo.ToolsPrograms, ToolsRestrict: true, ToolsRestrictSupported: false);
        var view = MainViewBuilder.BuildView(snapshot, "");
        Check("tool programs verge restriction unavailable", !view.Tools.RestrictAvailable && !view.Tools.Restrict);
        c.Clash.Mode = "builtin";
        Check("tool programs limit and duplicate", Rejected(@"C:\other.exe", "最多添加 20 个程序") && Rejected(@"c:\X0.exe", "程序已经在列表中"));
        var env = ToolPrograms.BuildLaunchEnvironment(new Dictionary<string, string?> { ["HTTPS_PROXY"] = "http://127.0.0.1:7901", ["other"] = "kept" }, 7903);
        Check("tool programs environment", env["HTTPS_PROXY"] == "http://127.0.0.1:7903" && env["HTTP_PROXY"] == env["ALL_PROXY"] && env["NO_PROXY"] == "localhost,127.0.0.1,::1" && env["other"] == "kept");
        var nodes = ClashSubscription.Parse("proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080}]");
        c.Mihomo.PinnedEgress = "fixture"; c.Mihomo.ToolsPrograms.Clear(); c.Mihomo.ToolsRestrict = false;
        var original = BuiltinConfig.Build(c, nodes);
        c.Mihomo.ToolsRestrict = true;
        Check("tool programs disabled output unchanged", BuiltinConfig.Build(c, nodes) == original);
        var path = @"C:\Program Files (x86)\X\x.exe";
        c.Mihomo.ToolsPrograms.Add(new(path, "X"));
        var yaml = BuiltinConfig.Build(c, nodes); var root = ReadYaml(yaml);
        var listener = (YamlMappingNode)((YamlSequenceNode)root["listeners"]).Children[2];
        var rules = Values(((YamlMappingNode)root["sub-rules"])["aeg-tools-rules"]);
        var expected = c.Mihomo.ProtectedProcessPatterns.Select(p => "PROCESS-PATH-REGEX," + p + ",REJECT")
            .Concat(c.Dns.BlockedDomains().Select(d => "DOMAIN-SUFFIX," + d + ",REJECT"))
            .Concat(c.Dns.EffectiveBlockedCidrs().Select(cidr => DnsSection.CidrRuleType(cidr) + "," + cidr + ",REJECT,no-resolve"))
            .Concat(["PROCESS-PATH," + path + ",AEG-TOOLS", "MATCH,REJECT"]);
        Check("tool programs restricted rules", Value(listener["rule"]) == "aeg-tools-rules" && rules.SequenceEqual(expected));
        var exe = @"C:\Program Files\Clash Verge\verge-mihomo.exe";
        if (!File.Exists(exe)) Console.WriteLine("tool programs kernel validation skipped: core not found");
        else
        {
            var dir = Path.Combine(Path.GetTempPath(), "aeg-tools-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
            try { var file = Path.Combine(dir, "config.yaml"); File.WriteAllText(file, yaml); using var child = ProcessStarter.StartInJob(exe, $"-t -d \"{dir}\" -f \"{file}\"", dir, new Dictionary<string, string>()); Check("tool programs kernel validation", child.Process.WaitForExit(10000) && child.Process.ExitCode == 0); }
            finally { Directory.Delete(dir, true); }
        }
        bool Accept(UiCommandKind kind, params (string, string)[] args) => CommandSchema.ValidateArgs(kind, args.ToDictionary(x => x.Item1, x => x.Item2), out _);
        Check("tool programs command schema", Accept(UiCommandKind.AddToolProgram) && !Accept(UiCommandKind.AddToolProgram, ("x", "y"))
            && new[] { UiCommandKind.RemoveToolProgram, UiCommandKind.LaunchToolProgram }.All(k => Accept(k, ("path", path)) && !Accept(k) && !Accept(k, ("path", "a,b")) && !Accept(k, ("path", new string('x', 261))))
            && Accept(UiCommandKind.SetToolsRestrict, ("on", "true")) && Accept(UiCommandKind.SetToolsRestrict, ("on", "false")) && !Accept(UiCommandKind.SetToolsRestrict, ("on", "yes")));
    }
}
