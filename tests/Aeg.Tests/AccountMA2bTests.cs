using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Aeg.Core;
using Aeg.Core.Accounts;
using Aeg.Core.Apps;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestAccountsMA2b()
    {
        using var fixture = new AccountFixture();
        var desktop = Path.Combine(fixture.DirectoryPath, "Claude Desktop (test)", "Claude.exe");
        var code = Path.Combine(fixture.DirectoryPath, "standalone Code (test)", "claude.exe");
        var embedded = Path.Combine(fixture.DirectoryPath, "Claude-Data", "test", "claude-code", "v1", "bin", "claude.exe");
        foreach (var path in new[] { desktop, code, embedded })
        { Directory.CreateDirectory(Path.GetDirectoryName(path)!); File.WriteAllText(path, "fixture"); }
        var config = Bootstrap.CreateBuiltinDraft("");
        using var facts = JsonDocument.Parse(JsonSerializer.Serialize(new {
            claudeDesktop = new { squirrel = new[] { Path.GetDirectoryName(desktop) } },
            claudeCode = new { nativeBin = code }
        }));
        var apps = ProtectedAppResolver.Resolve(config, facts.RootElement, fixture.DirectoryPath);
        var paths = apps.Where(a => a.Kind is "claude-desktop" or "claude-code").SelectMany(a => a.Executables).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        Check("accounts resolver covers desktop standalone and embedded Code", new[] { desktop, code, embedded }.All(paths.Contains));

        var f = new TransactionFixture();
        var snapshot = f.Files.Read(f.Paths.Config).ToArray();
        var owner = new OwnerRules(f.Config, f.Transaction(), () => apps);
        Check("accounts owner config byte snapshot unchanged", owner.Apply(true) && f.Files.Read(f.Paths.Config).SequenceEqual(snapshot));
        Check("accounts nonowner rules transaction verifies", owner.Apply(false) && f.Runtime.Validations == 2 && f.Runtime.Reads >= 2);
        var restricted = Encoding.UTF8.GetString(f.Files.Read(f.Paths.Config));
        var expected = paths.Select(p => "PROCESS-PATH-REGEX,(?i)^" + Regex.Escape(p) + "$" + ",REJECT").ToArray();
        var rules = Values(ReadYaml(restricted)["rules"]);
        Check("accounts rejection prefix exact escaped paths", rules.Take(expected.Length).SequenceEqual(expected)
            && rules.Skip(expected.Length).SequenceEqual(Values(ReadYaml(Encoding.UTF8.GetString(snapshot))["rules"])));
        Check("accounts escaped spaces parentheses case insensitive exact match", expected.All(r => r.Contains(@"\ ") || r.Contains("Claude-Data"))
            && BuiltinConfig.OwnerPatterns(f.Config).All(p => paths.Any(path => Regex.IsMatch(path.ToUpperInvariant(), p)))
            && BuiltinConfig.OwnerPatterns(f.Config).All(p => !Regex.IsMatch(desktop + ".other", p)));
        Check("accounts builtin owner state survives later configuration transaction", f.Transaction().Apply(f.Config, null, null, false, tools: ([], false)).Ok
            && Values(ReadYaml(Encoding.UTF8.GetString(f.Files.Read(f.Paths.Config)))["rules"]).Take(expected.Length).SequenceEqual(expected));
        Check("accounts returning owner restores exact snapshot", owner.Apply(true) && f.Files.Read(f.Paths.Config).SequenceEqual(snapshot));

        foreach (var failure in new[] { "validation", "start", "readback" })
        {
            f = new TransactionFixture(); var before = f.Original();
            if (failure == "validation") f.Runtime.Valid = false;
            if (failure == "start") f.StartFailures = 1;
            if (failure == "readback") f.Runtime.ReadFailures = 1;
            Check("accounts owner rules rollback on " + failure, !new OwnerRules(f.Config, f.Transaction(), () => apps).Apply(false) && f.Restored(before));
        }

        // Read the generated listener sub-rules through the same parser as runtime verification.
        var candidate = Path.Combine(fixture.DirectoryPath, "owner-rules.yaml");
        File.WriteAllText(candidate, restricted, new UTF8Encoding(false));
        config = JsonSerializer.Deserialize<GuardConfig>(JsonSerializer.Serialize(new TransactionFixture().Config, GuardConfig.JsonOptions), GuardConfig.JsonOptions)!;
        config.Mihomo.OwnerRejectPaths = paths;
        var listeners = RuntimeListeners.TryLoad(candidate);
        Check("accounts all fixed listeners enforce owner rules before group routing", BuiltinConfig.ListenerTargets(config, listeners[0], ClashProvisioner.ProtectedGroupName)
            && BuiltinConfig.ListenerTargets(config, listeners[1], ClashProvisioner.ProbeGroupName)
            && listeners.Take(2).All(l => l.Proxy.Length == 0 && l.Rules.Take(expected.Length).SequenceEqual(expected)));
        Check("accounts listener missing rejection cannot verify", !BuiltinConfig.ListenerTargets(config,
            new RuntimeListener { Name = listeners[0].Name, Rule = listeners[0].Rule, Rules = ["MATCH," + ClashProvisioner.ProtectedGroupName] }, ClashProvisioner.ProtectedGroupName));
        TestAccountsKernel(candidate, fixture.DirectoryPath);

        var catalog = fixture.Store.Catalog().Accounts;
        var lines = MainViewBuilder.AccountLines(["A1", "A2", "B1", "unused", "A1"], catalog);
        var view = new MainAccounts(true, null, true, fixture.From.Id, null, null, false, [], lines);
        using var json = JsonDocument.Parse(UiJson.Serialize(view));
        var serialized = json.RootElement.GetProperty("lines");
        Check("accounts lines serialization region and unique current candidates", serialized.GetArrayLength() == 4
            && serialized[0].GetProperty("name").GetString() == "A1" && serialized[0].GetProperty("region").ValueKind == JsonValueKind.Null);
        Check("accounts lines usedBy primary backup unused", lines[0].UsedBy.SequenceEqual(["A"]) && lines[1].UsedBy.SequenceEqual(["A"])
            && lines[2].UsedBy.SequenceEqual(["B"]) && lines[3].UsedBy.Count == 0);
        fixture.Store.SetLine(fixture.To.Id, new("B1", ["A2"]), ["A1", "A2", "B1"], true);
        Check("accounts lines usedBy includes all sharing accounts", MainViewBuilder.AccountLines(["A2"], fixture.Store.Catalog().Accounts)[0].UsedBy.SequenceEqual(["A", "B"]));

        foreach (var mode in new[] { "builtin", "verge" })
        {
            var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, []), mode);
            var fake = new FakeUninstall();
            Uninstaller.Execute(plan, fake, "unused");
            Check("accounts uninstall optional defaults preserve " + mode, !plan.Steps.Single(s => s.Id == "accounts").DefaultExecute && !fake.Calls.Contains("accounts"));
        }
        var onlyAccounts = new UninstallPlan([new("data", "fixture", Optional: true, DefaultExecute: false), new("accounts", "fixture", Optional: true, DefaultExecute: false)], new(null, ScriptState.Missing, null, []));
        var confirmed = false; var prompts = 0;
        var executor = new UninstallExecutor(null, onlyAccounts, fixture.DirectoryPath, fixture.DirectoryPath, "unused", _ => { },
            () => { prompts++; return confirmed; }, fixture.Store);
        // Call the real deletion step, without network, firewall, registry or recovery actions.
        var step = onlyAccounts.Steps.Single(s => s.Id == "accounts");
        Check("accounts uninstall no second confirmation preserves profiles", executor.Execute(step).Status == UninstallStatus.Skipped
            && Directory.Exists(fixture.Store.Root) && File.Exists(Path.Combine(fixture.Claimed, "login-marker")));
        confirmed = true;
        Check("accounts uninstall confirmed removes root and registered owner profile", executor.Execute(step).Status == UninstallStatus.Success && prompts == 2
            && !Directory.Exists(fixture.Store.Root) && !Directory.Exists(fixture.Claimed));

        var profile = Path.Combine(fixture.DirectoryPath, "profile with spaces (test)");
        Check("accounts profile command quoted spaces", AccountBrowser.Profile("\"C:\\Program Files\\Firefox\\firefox.exe\" -no-remote -profile \"" + profile + "\" https://claude.ai") == profile);
        Check("accounts profile command quoted argument", AccountBrowser.Profile("firefox.exe \"-PROFILE\" \"" + profile + "\"") == profile);
        var plain = Path.Combine(fixture.DirectoryPath, "plain");
        Check("accounts profile command unquoted path", AccountBrowser.Profile("firefox.exe -profile " + plain + " -no-remote") == plain);
        Check("accounts profile command missing argument", AccountBrowser.Profile("firefox.exe -no-remote") is null && AccountBrowser.Profile("firefox.exe -profile") is null
            && AccountBrowser.Profile("firefox.exe -profile \"unterminated") is null && AccountBrowser.Profile(null) is null);
    }

    private static void TestAccountsKernel(string candidate, string directory)
    {
        var source = new[] { BuiltinPaths.For(AuditLog.UserDataDir()).Exe, @"C:\Program Files\Clash Verge\verge-mihomo.exe" }.FirstOrDefault(File.Exists);
        if (source is null) { Console.WriteLine("  SKIP  accounts kernel -t: local kernel not found"); return; }
        var exe = Path.Combine(directory, "accounts-mihomo.exe"); File.Copy(source, exe);
        var info = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = directory };
        foreach (var arg in new[] { "-t", "-d", directory, "-f", candidate }) info.ArgumentList.Add(arg);
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync(); var error = process.StandardError.ReadToEndAsync();
        var exited = process.WaitForExit(10000);
        if (!exited) { process.Kill(true); process.WaitForExit(); }
        Check("accounts local kernel copy -t validates all owner rules", exited && process.ExitCode == 0);
        if (exited && process.ExitCode != 0) Console.WriteLine(output.GetAwaiter().GetResult() + error.GetAwaiter().GetResult());
    }
}
