using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Install;
using Aeg.Core.Probe;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private sealed class FakeZone : ITimeZoneSystem
    {
        public string Id = "China Standard Time";
        public int Sets;
        public bool Ignore;
        public bool ReportFailure;
        public bool AutoTimeZoneEnabled { get; set; }
        public Action? OnSet;
        public string Current() => Id;
        public bool Set(string id) { OnSet?.Invoke(); Sets++; if (!Ignore) Id = id; return !ReportFailure; }
    }
    private static void TestTimeZone()
    {
        static string? Parse(string value) => EgressProbe.ParseLookup(System.Text.Json.JsonSerializer.Serialize(new { ip = "1.2.3.4", timezone = value }), out _)?.TimeZone;
        Check("timezone lookup", Parse("Asia/Taipei") == "Asia/Taipei" && Parse("Asia/Tai pei") is null && Parse("../Tokyo") is null && Parse("Asia/" + new string('a', 130)) is null);
        var current = TimeZoneInfo.FindSystemTimeZoneById("China Standard Time");
        var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var settings = new TimeZoneSection();
        string? choice = null;
        TimeZonePlan P(string id) => TimeZoneSync.Plan(id, current, now, settings, choice);
        // The app runs with InvariantGlobalization: the built-in table must cover common exits.
        Check("timezone table without icu", new[] { "Asia/Singapore", "America/Los_Angeles", "Europe/London", "Asia/Seoul" }
            .All(z => TimeZoneSync.Plan(z, current, now, new TimeZoneSection()).State != TimeZonePlanState.Unknown));
        Check("timezone chinese city names", TimeZoneSync.CityName(current) == "北京"
            && TimeZoneSync.CityName(TimeZoneInfo.FindSystemTimeZoneById("Tokyo Standard Time")) == "东京");
        Check("timezone plan same offset", P("Asia/Taipei") is { State: TimeZonePlanState.AutoSwitch, ClockChanges: false });
        Check("timezone plan ask", P("Asia/Tokyo") is { State: TimeZonePlanState.Ask, ClockChanges: true });
        choice = "switch";
        Check("timezone plan accept", P("Asia/Tokyo") is { State: TimeZonePlanState.AutoSwitch, ClockChanges: true });
        choice = "keep";
        Check("timezone plan decline", P("Asia/Tokyo").State == TimeZonePlanState.Declined);
        settings.Mode = "off";
        Check("timezone plan off matched unknown", P("Asia/Tokyo").State == TimeZonePlanState.Off && P("Asia/Shanghai").State == TimeZonePlanState.Matched && P("Invalid/Zone").State == TimeZonePlanState.Unknown);
        var dir = Path.Combine(Path.GetTempPath(), "aeg-tz-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new TimeZoneFileStore(Path.Combine(dir, "state.json"));
            var fake = new FakeZone(); var sync = new TimeZoneSync(fake, store);
            fake.ReportFailure = true;
            Check("timezone failed set readback records actual target", sync.Apply("Taipei Standard Time") && store.Read()?.Applied == "Taipei Standard Time");
            fake.ReportFailure = false; sync.Restore();
            var writtenFirst = false; fake.OnSet = () => writtenFirst = store.Read() is not null;
            Check("timezone apply records first", sync.Apply("Taipei Standard Time") && writtenFirst);
            Check("timezone apply preserves original", sync.Apply("Tokyo Standard Time") && store.Read()?.Original == "China Standard Time");
            Check("timezone restore", sync.Restore() && fake.Id == "China Standard Time" && store.Read() is null);
            sync.Apply("Taipei Standard Time"); fake.Ignore = true;
            Check("timezone second switch fails preserves applied", !sync.Apply("Tokyo Standard Time") && store.Read() is { Original: "China Standard Time", Applied: "Taipei Standard Time", Pending: null });
            fake.Ignore = false;
            Check("timezone second switch failure restore", sync.Restore() && fake.Id == "China Standard Time");
            store.Write(new("China Standard Time", "Taipei Standard Time", now, "Tokyo Standard Time")); fake.Id = "Tokyo Standard Time";
            Check("timezone pending crash restore", sync.Restore() && fake.Id == "China Standard Time");
            store.Write(new("China Standard Time", "Taipei Standard Time", now));
            var failed = false;
            using (var held = new FileStream(Path.Combine(dir, "state.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
                try { store.Write(new("Other", "Tokyo Standard Time", now)); }
                catch (IOException) { failed = true; }
                catch (UnauthorizedAccessException) { failed = true; }
            Check("timezone atomic write preserves complete ledger", failed && store.Read()?.Original == "China Standard Time" && Directory.GetFiles(dir, "*.tmp").Length == 0);
            store.Delete();
            fake.AutoTimeZoneEnabled = true; var autoSets = fake.Sets;
            Check("timezone auto setting blocks apply", !sync.Apply("Taipei Standard Time") && fake.Sets == autoSets && store.Read() is null);
            fake.AutoTimeZoneEnabled = false;
            sync.Apply("Tokyo Standard Time"); fake.Id = "Other"; var sets = fake.Sets;
            Check("timezone user change", sync.Restore() && fake.Sets == sets && store.Read() is null);
            fake.Ignore = true;
            Check("timezone readback failure", !sync.Apply("Tokyo Standard Time"));
            fake.Ignore = false; sync.Apply("Tokyo Standard Time"); fake.Ignore = true;
            Check("timezone restore readback failure", !sync.Restore() && store.Read() is not null);
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
        Check("timezone PF-29 never blocks", new[] { "Asia/Taipei", "Asia/Tokyo", "Invalid/Zone" }.All(x => !Preflight.EvaluateTimeZone(x, current, settings).BlocksLaunch));
        Check("recovery script timezone and cleanup", Recovery.Script.Contains(@"System32\tzutil.exe") && Recovery.Script.Contains("$tz.pending") && Recovery.Script.Contains(@"AiEgressGuard\kyc-tmp") && Recovery.Script.All(c => c < 128));
        Check("timezone PF-29 automatic setting message", Preflight.EvaluateTimeZone("Asia/Taipei", current, settings, true) is { BlocksLaunch: false, Detail: var detail } && detail.Contains("自动设置时区"));
        foreach (var (kind, key, good, bad) in new[] { (UiCommandKind.SetTimeZoneChoice, "choice", "accept", "acceptx"), (UiCommandKind.SetTimeZoneMode, "mode", "off", "offx") })
            Check("timezone command " + key, CommandSchema.ValidateArgs(kind, new Dictionary<string, string> { [key] = good }, out _) && !CommandSchema.ValidateArgs(kind, new Dictionary<string, string> { [key] = bad }, out _) && !CommandSchema.ValidateArgs(kind, new Dictionary<string, string>(), out _) && !CommandSchema.ValidateArgs(kind, new Dictionary<string, string> { [key] = good, ["extra"] = "x" }, out _));
    }
}
