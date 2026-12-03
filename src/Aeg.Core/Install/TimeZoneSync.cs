using System.Diagnostics;
using System.Text.Json;

namespace Aeg.Core.Install;

public enum TimeZonePlanState { Unknown, Matched, Off, AutoSwitch, Ask, Declined }
public sealed record TimeZonePlan(TimeZonePlanState State, string? TargetId, bool ClockChanges);
public sealed record TimeZoneState(string Original, string Applied, DateTimeOffset AppliedAtUtc, string? Pending = null,
    bool AutoTimeZoneOriginal = false, bool AutoDisabledNotice = false, bool AutoNoticePending = false);
public sealed record TimeZoneSnapshot(string Current, TimeZoneState? Ledger);

public interface ITimeZoneSystem
{
    bool AutoTimeZoneEnabled => false;
    bool SetAutomatic(bool enabled) => false;
    string Current();
    bool Set(string id);
}
public interface ITimeZoneStore
{
    TimeZoneState? Read();
    void Write(TimeZoneState state);
    void Delete();
}

public sealed class TimeZoneSync
{
    private readonly ITimeZoneSystem system;
    private readonly ITimeZoneStore store;
    private readonly Func<bool, bool> setAutomatic;
    public bool AutoDisableBlocked { get; private set; }
    public TimeZoneSync(ITimeZoneSystem system, ITimeZoneStore store, Func<bool, bool>? setAutomatic = null)
    { this.system = system; this.store = store; this.setAutomatic = setAutomatic ?? system.SetAutomatic; }
    public static TimeZoneSync CreateDefault(Func<bool, bool>? setAutomatic = null) => new(new TzUtilSystem(), new TimeZoneFileStore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AiEgressGuard", "timezone-state.json")), setAutomatic);
    // This is deliberately outside the account timezone transaction: refusal is advisory.
    public bool PrepareForChange(string target, bool retry = false)
    {
        if (retry) AutoDisableBlocked = false;
        TimeZoneState? old = null;
        var recorded = false;
        try
        {
            if (AutoDisableBlocked) return false;
            if (!system.AutoTimeZoneEnabled || string.Equals(system.Current(), target, StringComparison.OrdinalIgnoreCase)) return true;
            old = store.Read();
            var current = system.Current();
            store.Write((old ?? new(current, current, DateTimeOffset.UtcNow)) with { AutoTimeZoneOriginal = true, AutoNoticePending = true });
            recorded = true;
            if (setAutomatic(false) && !system.AutoTimeZoneEnabled) return true;
        }
        catch { }
        // Keep the durable restoration obligation if the elevated helper actually changed it.
        try
        {
            if (recorded && system.AutoTimeZoneEnabled) { if (old is null) store.Delete(); else store.Write(old); }
        }
        catch { }
        AutoDisableBlocked = true;
        return false;
    }
    public void DismissAutoTimeZoneNotice()
    { if (store.Read() is { } state) store.Write(state with { AutoDisabledNotice = false }); }
    /// <summary>
    /// IANA → Windows id for common exit locations (CLDR windowsZones). The app runs with
    /// InvariantGlobalization, where TimeZoneInfo.TryConvertIanaIdToWindowsId always fails, so
    /// this table is the primary source; the .NET conversion is only a fallback.
    /// </summary>
    internal static readonly IReadOnlyDictionary<string, string> IanaToWindows = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        // 东亚 / 东南亚 / 南亚 / 中东
        ["Asia/Taipei"] = "Taipei Standard Time",
        ["Asia/Singapore"] = "Singapore Standard Time", ["Asia/Kuala_Lumpur"] = "Singapore Standard Time",
        ["Asia/Manila"] = "Singapore Standard Time", ["Asia/Brunei"] = "Singapore Standard Time",
        ["Asia/Hong_Kong"] = "China Standard Time", ["Asia/Macau"] = "China Standard Time", ["Asia/Shanghai"] = "China Standard Time",
        ["Asia/Tokyo"] = "Tokyo Standard Time", ["Asia/Osaka"] = "Tokyo Standard Time", ["Asia/Seoul"] = "Korea Standard Time",
        ["Asia/Bangkok"] = "SE Asia Standard Time", ["Asia/Ho_Chi_Minh"] = "SE Asia Standard Time", ["Asia/Saigon"] = "SE Asia Standard Time",
        ["Asia/Jakarta"] = "SE Asia Standard Time", ["Asia/Phnom_Penh"] = "SE Asia Standard Time",
        ["Asia/Kolkata"] = "India Standard Time", ["Asia/Calcutta"] = "India Standard Time",
        ["Asia/Dubai"] = "Arabian Standard Time", ["Asia/Riyadh"] = "Arab Standard Time", ["Asia/Jerusalem"] = "Israel Standard Time",
        // 欧洲
        ["Europe/London"] = "GMT Standard Time", ["Europe/Dublin"] = "GMT Standard Time", ["Europe/Lisbon"] = "GMT Standard Time",
        ["Europe/Berlin"] = "W. Europe Standard Time", ["Europe/Amsterdam"] = "W. Europe Standard Time", ["Europe/Frankfurt"] = "W. Europe Standard Time",
        ["Europe/Zurich"] = "W. Europe Standard Time", ["Europe/Stockholm"] = "W. Europe Standard Time", ["Europe/Rome"] = "W. Europe Standard Time",
        ["Europe/Vienna"] = "W. Europe Standard Time", ["Europe/Oslo"] = "W. Europe Standard Time", ["Europe/Luxembourg"] = "W. Europe Standard Time",
        ["Europe/Paris"] = "Romance Standard Time", ["Europe/Madrid"] = "Romance Standard Time", ["Europe/Brussels"] = "Romance Standard Time",
        ["Europe/Copenhagen"] = "Romance Standard Time",
        ["Europe/Warsaw"] = "Central European Standard Time", ["Europe/Prague"] = "Central European Standard Time", ["Europe/Budapest"] = "Central European Standard Time",
        ["Europe/Helsinki"] = "FLE Standard Time", ["Europe/Tallinn"] = "FLE Standard Time", ["Europe/Riga"] = "FLE Standard Time",
        ["Europe/Vilnius"] = "FLE Standard Time", ["Europe/Kiev"] = "FLE Standard Time", ["Europe/Kyiv"] = "FLE Standard Time",
        ["Europe/Athens"] = "GTB Standard Time", ["Europe/Bucharest"] = "GTB Standard Time", ["Europe/Sofia"] = "GTB Standard Time",
        ["Europe/Istanbul"] = "Turkey Standard Time", ["Europe/Moscow"] = "Russian Standard Time",
        // 北美 / 南美
        ["America/New_York"] = "Eastern Standard Time", ["America/Toronto"] = "Eastern Standard Time",
        ["America/Montreal"] = "Eastern Standard Time", ["America/Detroit"] = "Eastern Standard Time",
        ["America/Miami"] = "Eastern Standard Time", ["America/Atlanta"] = "Eastern Standard Time",
        ["America/Chicago"] = "Central Standard Time", ["America/Dallas"] = "Central Standard Time", ["America/Winnipeg"] = "Central Standard Time",
        ["America/Denver"] = "Mountain Standard Time", ["America/Edmonton"] = "Mountain Standard Time",
        ["America/Phoenix"] = "US Mountain Standard Time",
        ["America/Los_Angeles"] = "Pacific Standard Time", ["America/Vancouver"] = "Pacific Standard Time",
        ["America/Seattle"] = "Pacific Standard Time", ["America/San_Francisco"] = "Pacific Standard Time",
        ["America/Anchorage"] = "Alaskan Standard Time", ["Pacific/Honolulu"] = "Hawaiian Standard Time",
        ["America/Sao_Paulo"] = "E. South America Standard Time", ["America/Mexico_City"] = "Central Standard Time (Mexico)",
        ["America/Argentina/Buenos_Aires"] = "Argentina Standard Time", ["America/Buenos_Aires"] = "Argentina Standard Time",
        ["America/Bogota"] = "SA Pacific Standard Time", ["America/Lima"] = "SA Pacific Standard Time",
        ["America/Santiago"] = "Pacific SA Standard Time",
        // 大洋洲 / 非洲
        ["Australia/Sydney"] = "AUS Eastern Standard Time", ["Australia/Melbourne"] = "AUS Eastern Standard Time",
        ["Australia/Brisbane"] = "E. Australia Standard Time", ["Australia/Adelaide"] = "Cen. Australia Standard Time",
        ["Australia/Perth"] = "W. Australia Standard Time",
        ["Pacific/Auckland"] = "New Zealand Standard Time",
        ["Africa/Johannesburg"] = "South Africa Standard Time",
    };

    private static readonly IReadOnlyDictionary<string, string> ChineseCity = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["China Standard Time"] = "北京", ["Taipei Standard Time"] = "台北", ["Singapore Standard Time"] = "新加坡",
        ["Tokyo Standard Time"] = "东京", ["Korea Standard Time"] = "首尔", ["SE Asia Standard Time"] = "曼谷",
        ["India Standard Time"] = "印度", ["Arabian Standard Time"] = "迪拜", ["Arab Standard Time"] = "利雅得", ["Israel Standard Time"] = "耶路撒冷",
        ["GMT Standard Time"] = "伦敦", ["W. Europe Standard Time"] = "柏林", ["Romance Standard Time"] = "巴黎",
        ["Central European Standard Time"] = "华沙", ["FLE Standard Time"] = "赫尔辛基", ["GTB Standard Time"] = "雅典",
        ["Turkey Standard Time"] = "伊斯坦布尔", ["Russian Standard Time"] = "莫斯科",
        ["Eastern Standard Time"] = "纽约", ["Central Standard Time"] = "芝加哥", ["Mountain Standard Time"] = "丹佛",
        ["US Mountain Standard Time"] = "凤凰城", ["Pacific Standard Time"] = "洛杉矶",
        ["Alaskan Standard Time"] = "阿拉斯加", ["Hawaiian Standard Time"] = "夏威夷",
        ["E. South America Standard Time"] = "圣保罗", ["Central Standard Time (Mexico)"] = "墨西哥城",
        ["Argentina Standard Time"] = "布宜诺斯艾利斯", ["SA Pacific Standard Time"] = "波哥大", ["Pacific SA Standard Time"] = "圣地亚哥",
        ["AUS Eastern Standard Time"] = "悉尼", ["E. Australia Standard Time"] = "布里斯班",
        ["Cen. Australia Standard Time"] = "阿德莱德", ["W. Australia Standard Time"] = "珀斯",
        ["New Zealand Standard Time"] = "奥克兰", ["South Africa Standard Time"] = "约翰内斯堡",
    };

    /// <summary>Short Chinese city name for UI; falls back to the part of DisplayName after ")".</summary>
    public static string CityName(TimeZoneInfo zone)
    {
        if (ChineseCity.TryGetValue(zone.Id, out var city)) return city;
        var name = zone.DisplayName; var i = name.IndexOf(')');
        return (i >= 0 ? name[(i + 1)..] : name).Trim();
    }

    internal static string? WindowsIdFor(string? iana)
    {
        if (string.IsNullOrEmpty(iana)) return null;
        if (IanaToWindows.TryGetValue(iana, out var id)) return id;
        try { return TimeZoneInfo.TryConvertIanaIdToWindowsId(iana, out var converted) ? converted : null; } catch { return null; }
    }

    public static TimeZonePlan Plan(string? exitIana, TimeZoneInfo current, DateTimeOffset now, TimeZoneSection settings, string? choice = null)
    {
        if (WindowsIdFor(exitIana) is not { } id) return new(TimeZonePlanState.Unknown, null, false);
        if (string.Equals(id, current.Id, StringComparison.OrdinalIgnoreCase)) return new(TimeZonePlanState.Matched, id, false);
        if (settings.Mode == "off") return new(TimeZonePlanState.Off, id, false);
        TimeZoneInfo target;
        try { target = TimeZoneInfo.FindSystemTimeZoneById(id); } catch (TimeZoneNotFoundException) { return new(TimeZonePlanState.Unknown, null, false); } catch (InvalidTimeZoneException) { return new(TimeZonePlanState.Unknown, null, false); }
        var changes = target.GetUtcOffset(now) != current.GetUtcOffset(now);
        if (!changes) return new(TimeZonePlanState.AutoSwitch, id, false);
        return new(choice == "switch" ? TimeZonePlanState.AutoSwitch : choice == "keep" ? TimeZonePlanState.Declined : TimeZonePlanState.Ask, id, true);
    }
    public TimeZoneState? ReadState() => store.Read();
    internal static TimeZonePlan AccountPlan(string? exit, TimeZoneInfo current, DateTimeOffset now,
        TimeZoneSection settings, TimeZoneState? ledger, string? choice = null)
    {
        return Plan(exit, current, now, settings, choice);
    }
    public TimeZonePlan Reconcile(string? exit, TimeZoneInfo current, DateTimeOffset now, TimeZoneSection settings,
        string? choice, Action<string, string, bool>? changed = null)
    {
        var plan = Plan(exit, current, now, settings, choice);
        if (plan.State == TimeZonePlanState.AutoSwitch && plan.TargetId is { } target && PrepareForChange(target))
        {
            var from = system.Current();
            var ok = Apply(target);
            changed?.Invoke(from, target, ok);
        }
        return plan;
    }
    public TimeZoneSnapshot Snapshot() => new(system.Current(), store.Read());
    public bool RestoreSnapshot(TimeZoneSnapshot snapshot, Action<string, string, bool>? changed = null)
    {
        var from = system.Current();
        var ok = false;
        try
        {
            if (!string.Equals(system.Current(), snapshot.Current, StringComparison.OrdinalIgnoreCase)
                && (!system.Set(snapshot.Current) || !string.Equals(system.Current(), snapshot.Current, StringComparison.OrdinalIgnoreCase))) return false;
            var ledger = SnapshotLedger(snapshot);
            if (ledger is null) store.Delete(); else store.Write(ledger);
            return ok = MatchesSnapshot(snapshot);
        }
        catch { return false; }
        finally
        {
            if (!string.Equals(from, snapshot.Current, StringComparison.OrdinalIgnoreCase))
                changed?.Invoke(from, snapshot.Current, ok);
        }
    }
    private TimeZoneState? SnapshotLedger(TimeZoneSnapshot snapshot) => store.Read() is { AutoTimeZoneOriginal: true } owned
        ? (snapshot.Ledger ?? new(snapshot.Current, snapshot.Current, owned.AppliedAtUtc)) with
            { AutoTimeZoneOriginal = true, AutoDisabledNotice = owned.AutoDisabledNotice }
        : snapshot.Ledger;
    public bool MatchesSnapshot(TimeZoneSnapshot snapshot) => system.Current() == snapshot.Current && store.Read() == SnapshotLedger(snapshot);
    public bool AutoTimeZoneEnabled => system.AutoTimeZoneEnabled;
    public bool Apply(string target)
    {
        TimeZoneState? pending = null;
        string? before = null;
        try
        {
            before = system.Current();
            if (string.Equals(before, target, StringComparison.OrdinalIgnoreCase)) return true;
            if (system.AutoTimeZoneEnabled) return false;
            var old = store.Read();
            pending = new(old?.Original ?? before, old?.Applied ?? before, DateTimeOffset.UtcNow, target,
                old?.AutoTimeZoneOriginal ?? false, old?.AutoDisabledNotice ?? false, old?.AutoNoticePending ?? false);
            store.Write(pending);
            system.Set(target);
            if (!string.Equals(system.Current(), target, StringComparison.OrdinalIgnoreCase))
            { store.Write(pending with { Applied = before, Pending = null }); return false; }
            store.Write(pending with { Applied = target, Pending = null,
                AutoDisabledNotice = pending.AutoDisabledNotice || pending.AutoNoticePending, AutoNoticePending = false });
            return true;
        }
        catch
        {
            if (pending is not null && before is not null)
                try { var current = system.Current(); var ok = string.Equals(current, target, StringComparison.OrdinalIgnoreCase);
                    store.Write(pending with { Applied = current, Pending = null,
                        AutoDisabledNotice = pending.AutoDisabledNotice || ok && pending.AutoNoticePending, AutoNoticePending = !ok && pending.AutoNoticePending }); return ok; } catch { }
            return false;
        }
    }
    public bool Restore(bool restoreAutomatic = false)
    {
        try
        {
            var state = store.Read();
            if (state is null) return true;
            var current = system.Current();
            if ((string.Equals(current, state.Applied, StringComparison.OrdinalIgnoreCase) || string.Equals(current, state.Pending, StringComparison.OrdinalIgnoreCase)) && !string.Equals(current, state.Original, StringComparison.OrdinalIgnoreCase))
                if (!system.Set(state.Original) || !string.Equals(system.Current(), state.Original, StringComparison.OrdinalIgnoreCase)) return false;
            if (state.AutoTimeZoneOriginal && restoreAutomatic)
            {
                if (!system.AutoTimeZoneEnabled) setAutomatic(true);
                if (!system.AutoTimeZoneEnabled) return false;
            }
            if (state.AutoTimeZoneOriginal && !restoreAutomatic)
                store.Write(state with { Applied = system.Current(), Pending = null });
            else store.Delete();
            AutoDisableBlocked = false;
            return true;
        }
        catch { return false; }
    }
    // Exit puts the clock back (no admin needed) but leaves Windows automatic time zone off and
    // keeps the ownership record, so the next start needs no UAC; uninstall / recovery re-enable it.
    // 0.19.12 VM: exit skipped the time zone too and left the PC on the exit's zone.
    public bool RestoreOnExit() => Restore(restoreAutomatic: false);
}
public sealed class TimeZoneFileStore(string path) : ITimeZoneStore
{
    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };
    public TimeZoneState? Read() => File.Exists(path) ? JsonSerializer.Deserialize<TimeZoneState>(File.ReadAllText(path), Options) : null;
    public void Write(TimeZoneState state)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            { stream.Write(JsonSerializer.SerializeToUtf8Bytes(state, Options)); stream.Flush(true); }
            if (File.Exists(path)) File.Replace(temp, path, null); else File.Move(temp, path);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    public void Delete() { if (File.Exists(path)) File.Delete(path); }
}
public sealed class TzUtilSystem : ITimeZoneSystem
{
    public bool SetAutomatic(bool enabled) => WindowsAutoTimeZone.Set(enabled);
    public bool AutoTimeZoneEnabled => IsAutoTimeZoneEnabled();
    public static bool IsAutoTimeZoneEnabled()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\tzautoupdate");
        return key?.GetValue("Start") is int start && start == 3;
    }
    private static (bool ok, string output) Run(params string[] args)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "tzutil.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync();
        if (!process.WaitForExit(10000)) { try { process.Kill(entireProcessTree: true); } catch { } return (false, ""); }
        return (process.ExitCode == 0, output.GetAwaiter().GetResult().Trim());
    }
    public string Current() { var result = Run("/g"); if (!result.ok) throw new InvalidOperationException("tzutil /g failed"); return result.output; }
    public bool Set(string id) { var result = Run("/s", id); TimeZoneInfo.ClearCachedData(); return result.ok; }
}
