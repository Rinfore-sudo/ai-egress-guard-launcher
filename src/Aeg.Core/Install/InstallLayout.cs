namespace Aeg.Core.Install;

public static class InstallLayout
{
    public static bool TryGetUninstallTarget(string baseDir, out string appDir)
    {
        appDir = "";
        try
        {
            var version = new DirectoryInfo(Path.GetFullPath(baseDir));
            var app = version.Parent;
            if (app is null || app.Parent is null || !app.Name.Equals("app", StringComparison.OrdinalIgnoreCase) ||
                !Version.TryParse(version.Name, out _) || !File.Exists(Path.Combine(app.FullName, "current.txt"))) return false;
            appDir = app.FullName;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException) { return false; }
    }
}
