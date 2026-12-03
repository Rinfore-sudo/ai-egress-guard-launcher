namespace Aeg.Core.Install;

/// <summary>One program offered by the "添加程序" dialog. Index is what the page sends back.</summary>
public sealed record ToolCandidate(int Index, string Name, string Path, string? Kind, string Group);

/// <summary>A dialog's worth of candidates. The page may only send back (Id, Index).</summary>
public sealed record ToolCandidateList(string Id, IReadOnlyList<ToolCandidate> Items)
{
    public ToolCandidate? Find(string id, int index) => id == Id && index >= 0 && index < Items.Count ? Items[index] : null;
}

/// <summary>File system seam for the lookup (tests use a fake).</summary>
public interface IToolFileSystem
{
    bool FileExists(string path);
    IEnumerable<string> Directories(string parent);
    IEnumerable<string> Files(string root, string pattern);
    string Expand(string text);
}

public sealed class RealToolFileSystem : IToolFileSystem
{
    public bool FileExists(string path) { try { return File.Exists(path); } catch { return false; } }
    public IEnumerable<string> Directories(string parent) { try { return Directory.Exists(parent) ? Directory.GetDirectories(parent) : []; } catch { return []; } }
    public IEnumerable<string> Files(string root, string pattern)
    {
        try { return Directory.Exists(root) ? Directory.EnumerateFiles(root, pattern, new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 6 }).Take(2000).ToArray() : []; }
        catch { return []; }
    }
    public string Expand(string text) => Environment.ExpandEnvironmentVariables(text);
}

/// <summary>
/// W46 A2: the programs a person probably wants on the development-tools line. Known tools are looked
/// up at their usual install places; everything else comes from Start-menu shortcuts.
/// </summary>
public static class ToolCandidates
{
    public sealed record Known(string Name, string? Kind, params string[] Locations);

    /// <summary>"*" in a directory segment matches any sub-directory (the newest by name wins).</summary>
    public static readonly IReadOnlyList<Known> Table =
    [
        new("VS Code", "electron", @"%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe", @"%ProgramFiles%\Microsoft VS Code\Code.exe"),
        new("VS Code Insiders", "electron", @"%LOCALAPPDATA%\Programs\Microsoft VS Code Insiders\Code - Insiders.exe", @"%ProgramFiles%\Microsoft VS Code Insiders\Code - Insiders.exe"),
        new("Cursor", "electron", @"%LOCALAPPDATA%\Programs\cursor\Cursor.exe", @"%ProgramFiles%\Cursor\Cursor.exe"),
        new("Windsurf", "electron", @"%LOCALAPPDATA%\Programs\Windsurf\Windsurf.exe", @"%ProgramFiles%\Windsurf\Windsurf.exe"),
        new("Trae", "electron", @"%LOCALAPPDATA%\Programs\Trae\Trae.exe", @"%ProgramFiles%\Trae\Trae.exe"),
        new("Zed", null, @"%LOCALAPPDATA%\Programs\Zed\Zed.exe", @"%ProgramFiles%\Zed\Zed.exe"),
        new("IntelliJ IDEA", null, @"%ProgramFiles%\JetBrains\IntelliJ IDEA*\bin\idea64.exe", @"%LOCALAPPDATA%\Programs\IntelliJ IDEA*\bin\idea64.exe", @"%LOCALAPPDATA%\JetBrains\Toolbox\apps\IDEA-U\ch-0\*\bin\idea64.exe", @"%LOCALAPPDATA%\JetBrains\Toolbox\apps\IDEA-C\ch-0\*\bin\idea64.exe"),
        new("PyCharm", null, @"%ProgramFiles%\JetBrains\PyCharm*\bin\pycharm64.exe", @"%LOCALAPPDATA%\Programs\PyCharm*\bin\pycharm64.exe", @"%LOCALAPPDATA%\JetBrains\Toolbox\apps\PyCharm-P\ch-0\*\bin\pycharm64.exe", @"%LOCALAPPDATA%\JetBrains\Toolbox\apps\PyCharm-C\ch-0\*\bin\pycharm64.exe"),
        new("WebStorm", null, @"%ProgramFiles%\JetBrains\WebStorm*\bin\webstorm64.exe", @"%LOCALAPPDATA%\Programs\WebStorm*\bin\webstorm64.exe", @"%LOCALAPPDATA%\JetBrains\Toolbox\apps\WebStorm\ch-0\*\bin\webstorm64.exe"),
        new("GoLand", null, @"%ProgramFiles%\JetBrains\GoLand*\bin\goland64.exe", @"%LOCALAPPDATA%\Programs\GoLand*\bin\goland64.exe", @"%LOCALAPPDATA%\JetBrains\Toolbox\apps\Goland\ch-0\*\bin\goland64.exe"),
        new("Rider", null, @"%ProgramFiles%\JetBrains\JetBrains Rider*\bin\rider64.exe", @"%LOCALAPPDATA%\Programs\Rider*\bin\rider64.exe", @"%LOCALAPPDATA%\JetBrains\Toolbox\apps\Rider\ch-0\*\bin\rider64.exe"),
        new("CLion", null, @"%ProgramFiles%\JetBrains\CLion*\bin\clion64.exe", @"%LOCALAPPDATA%\Programs\CLion*\bin\clion64.exe", @"%LOCALAPPDATA%\JetBrains\Toolbox\apps\CLion\ch-0\*\bin\clion64.exe"),
        new("Visual Studio", null, @"%ProgramFiles%\Microsoft Visual Studio\*\*\Common7\IDE\devenv.exe"),
        new("Android Studio", null, @"%ProgramFiles%\Android\Android Studio\bin\studio64.exe", @"%LOCALAPPDATA%\Programs\Android Studio\bin\studio64.exe"),
        new("Windows Terminal", null, @"%LOCALAPPDATA%\Microsoft\WindowsApps\wt.exe"),
        new("PowerShell 7", null, @"%ProgramFiles%\PowerShell\7\pwsh.exe"),
        new("Windows PowerShell", null, @"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"),
        new("Git Bash", null, @"%ProgramFiles%\Git\git-bash.exe", @"%LOCALAPPDATA%\Programs\Git\git-bash.exe"),
        new("GitHub Desktop", "electron", @"%LOCALAPPDATA%\GitHubDesktop\GitHubDesktop.exe"),
        new("Docker Desktop", null, @"%ProgramFiles%\Docker\Docker\Docker Desktop.exe"),
        new("Postman", "electron", @"%LOCALAPPDATA%\Postman\Postman.exe"),
        new("Node.js", null, @"%ProgramFiles%\nodejs\node.exe"),
        new("Python", null, @"%LOCALAPPDATA%\Programs\Python\Python3*\python.exe", @"%ProgramFiles%\Python3*\python.exe"),
    ];

    public static string? Locate(string pattern, IToolFileSystem fs)
    {
        var expanded = fs.Expand(pattern);
        if (expanded.Contains('%')) return null; // an unknown variable
        var parts = expanded.Split('\\');
        IEnumerable<string> current = [parts[0] + "\\"];
        for (var i = 1; i < parts.Length - 1; i++)
        {
            var part = parts[i];
            current = current.SelectMany<string, string>(dir => part.Contains('*')
                ? fs.Directories(dir).Where(d => Matches(System.IO.Path.GetFileName(d), part)).OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase).ToArray()
                : new[] { System.IO.Path.Combine(dir, part) }).ToArray();
        }
        return current.Select(dir => System.IO.Path.Combine(dir, parts[^1])).FirstOrDefault(fs.FileExists);
    }

    private static bool Matches(string name, string pattern)
        => System.Text.RegularExpressions.Regex.IsMatch(name, "^" + System.Text.RegularExpressions.Regex.Escape(pattern).Replace("\\*", ".*") + "$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    private static readonly string[] SkipWords = ["uninstall", "unins", "卸载", "help", "帮助", "readme", "manual", "说明", "website", "网站", "documentation", "文档", "release notes", "license"];
    private static readonly string[] WindowsAllowed = ["powershell.exe", "powershell_ise.exe", "cmd.exe", "notepad.exe"];

    /// <summary>Whether a Start-menu shortcut (name, target) belongs in the list.</summary>
    public static bool KeepShortcut(string shortcutName, string? target, string windowsDir, Func<string, bool> exists, Func<string, bool> excluded)
    {
        if (string.IsNullOrWhiteSpace(target) || !System.IO.Path.IsPathFullyQualified(target) || !ToolPrograms.IsLaunchable(target)) return false;
        var label = (shortcutName + " " + System.IO.Path.GetFileName(target)).ToLowerInvariant();
        if (SkipWords.Any(label.Contains)) return false;
        var windows = windowsDir.TrimEnd('\\') + "\\";
        if (target.StartsWith(windows, StringComparison.OrdinalIgnoreCase) && !WindowsAllowed.Contains(System.IO.Path.GetFileName(target), StringComparer.OrdinalIgnoreCase)) return false;
        return exists(target) && !excluded(target);
    }

    /// <summary>
    /// Builds the list: known tools found here first, then the other Start-menu programs by name. One
    /// entry per program; a shortcut that cannot be read is skipped. Programs Aegis refuses to add
    /// (Claude's own, Aegis, the dedicated browser) are left out.
    /// </summary>
    public static ToolCandidateList Build(GuardConfig config, IToolFileSystem fs, Func<string, string?> shortcutTarget, string listId)
    {
        bool Excluded(string path)
        {
            var probe = new GuardConfig { Clash = config.Clash, Mihomo = new() { ProtectedProcessPatterns = config.Mihomo.ProtectedProcessPatterns } };
            return !ToolPrograms.Validate(path, probe, out _);
        }
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var items = new List<(string Name, string Path, string? Kind, string Group)>();
        foreach (var known in Table)
        {
            string? found = null;
            foreach (var location in known.Locations) { try { found = Locate(location, fs); } catch { found = null; } if (found is not null) break; }
            if (found is not null && !Excluded(found) && seen.Add(found)) items.Add((known.Name, found, known.Kind, "known"));
        }
        var windowsDir = fs.Expand("%SystemRoot%");
        var others = new List<(string Name, string Path)>();
        foreach (var root in new[] { @"%APPDATA%\Microsoft\Windows\Start Menu\Programs", @"%ProgramData%\Microsoft\Windows\Start Menu\Programs" })
        {
            foreach (var link in fs.Files(fs.Expand(root), "*.lnk"))
            {
                string? target;
                try { target = shortcutTarget(link); } catch { continue; }
                var name = System.IO.Path.GetFileNameWithoutExtension(link);
                if (target is null || !KeepShortcut(name, target, windowsDir, fs.FileExists, Excluded) || !seen.Add(target)) continue;
                others.Add((name, target));
            }
        }
        items.AddRange(others.OrderBy(o => o.Name, StringComparer.CurrentCultureIgnoreCase).Select(o => (o.Name, o.Path, (string?)null, "start")));
        return new(listId, items.Take(300).Select((x, i) => new ToolCandidate(i, x.Name, x.Path, x.Kind, x.Group)).ToArray());
    }
}
