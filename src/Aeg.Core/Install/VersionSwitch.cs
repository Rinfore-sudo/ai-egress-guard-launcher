using System.Text;

namespace Aeg.Core.Install;

public static class VersionSwitch
{
    public static IReadOnlyList<string> DirectoriesToRemove(IEnumerable<string> existing, string current)
    {
        var versions = existing.Where(s => Version.TryParse(s, out _)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (!Version.TryParse(current, out var active)) return Array.Empty<string>();
        var previous = versions.Where(v => Version.Parse(v) < active).OrderByDescending(v => Version.Parse(v)).FirstOrDefault();
        return versions.Where(v => !v.Equals(current, StringComparison.OrdinalIgnoreCase) && v != previous).ToArray();
    }
    public static void Commit(string root, string version, string staged, Action configure)
    {
        var app = InstallRules.App(root);
        var target = InstallRules.VersionDirectory(root, version);
        var old = target + ".old-" + Guid.NewGuid().ToString("N");
        var current = Path.Combine(app, "current.txt");
        var previous = File.Exists(current) ? File.ReadAllBytes(current) : null;
        var movedOld = false;
        var movedNew = false;
        try
        {
            if (Directory.Exists(target)) { Directory.Move(target, old); movedOld = true; }
            Directory.Move(staged, target); movedNew = true;
            configure();
            File.WriteAllText(current, version, new UTF8Encoding(false));
        }
        catch
        {
            if (movedNew && Directory.Exists(target)) Directory.Delete(target, true);
            if (movedOld && Directory.Exists(old)) Directory.Move(old, target);
            if (previous is null) { if (File.Exists(current)) File.Delete(current); }
            else File.WriteAllBytes(current, previous);
            throw;
        }
        if (movedOld) { try { Directory.Delete(old, true); } catch (Exception ex) { System.Diagnostics.Trace.WriteLine("旧版本清理：" + ex.Message); } }
    }
}
