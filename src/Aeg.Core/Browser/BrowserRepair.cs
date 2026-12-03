using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace Aeg.Core.Browser;

public static class BrowserRepair
{
    // Wording decided by the user (2026-11-14).
    public const string MissingDetail = "未找到专用浏览器程序，请修复";
    public const string SwitchDenied = "未找到专用浏览器程序，请修复（更多 → 修复专用浏览器），修复前不能切换账号";
    private sealed record InstalledBrowser(string Sha256);
    private static string Manifest(string directory) => Path.Combine(directory, "installed-browser.json");

    internal static void RecordInstalled(string directory)
    {
        using var stream = File.OpenRead(Path.Combine(directory, "firefox.exe"));
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new InstalledBrowser(Convert.ToHexString(SHA256.HashData(stream))));
        File.WriteAllBytes(Manifest(directory) + ".tmp", bytes);
        File.Move(Manifest(directory) + ".tmp", Manifest(directory), true);
    }

    internal static bool VerifyInstalled(string directory, Func<string, (bool ok, string detail)> signature)
    {
        try
        {
            var exe = Path.Combine(directory, "firefox.exe");
            if (!File.Exists(exe) || !signature(exe).ok) return false;
            // Installs from before W26a have no hash record. A valid Mozilla signature is enough to
            // trust the current file once; record it so later checks compare against it.
            if (!File.Exists(Manifest(directory))) { RecordInstalled(directory); return true; }
            var installed = JsonSerializer.Deserialize<InstalledBrowser>(File.ReadAllBytes(Manifest(directory)));
            using var stream = File.OpenRead(exe);
            return string.Equals(installed?.Sha256, Convert.ToHexString(SHA256.HashData(stream)), StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    // All writable paths are under the program directory. No profile directory is passed to the installer.
    internal static BrowserManager.InstallResult Run(string installer, string directory, int port, bool? privateMode,
        Func<string, (bool ok, string detail)> signature, Action<ProcessStartInfo> install, bool skipTermsOfUse = false)
    {
        try
        {
            if (!File.Exists(installer)) return new(false, "随包离线安装器缺失（redist\\firefox-esr-setup.exe）");
            var signed = signature(installer);
            if (!signed.ok) return new(false, "签名校验失败：" + signed.detail);
            Accounts.AccountStore.RejectLinks(directory);
            var start = new ProcessStartInfo(installer) { UseShellExecute = false, CreateNoWindow = true };
            foreach (var arg in new[] { "-ms", $"/InstallDirectoryPath={directory}", "/DesktopShortcut=false",
                "/StartMenuShortcut=false", "/PrivateBrowsingShortcut=false", "/MaintenanceService=false" }) start.ArgumentList.Add(arg);
            install(start);
            var exe = Path.Combine(directory, "firefox.exe");
            if (!File.Exists(exe) || !signature(exe).ok) return new(false, "修复后的 firefox.exe 签名校验失败");
            var policies = Path.Combine(directory, "distribution", "policies.json");
            Directory.CreateDirectory(Path.GetDirectoryName(policies)!);
            File.WriteAllText(policies, BrowserManager.BuildPoliciesJson(port, privateMode, skipTermsOfUse), new System.Text.UTF8Encoding(false));
            RecordInstalled(directory);
            return new(true, "专用浏览器已修复", BrowserManager.GetVersion(exe));
        }
        catch (Exception ex) { return new(false, ex.Message); }
    }

    public static async Task AfterAsync(bool repaired, bool recoveryFailed, Func<Task> recover, Func<Task> check)
    {
        if (!repaired) return;
        if (recoveryFailed) await recover();
        else await check();
    }
}
