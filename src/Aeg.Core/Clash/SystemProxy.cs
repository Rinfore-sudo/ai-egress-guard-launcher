using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Aeg.Core.Clash;

public sealed record SystemProxyState(bool? VergeSetting, bool RegistryEnabled, string? RegistryServer);

/// <summary>
/// System proxy switch (PLAN-v2 4.4). Either state is safe in the v2 model: on, ordinary apps go
/// through Clash and its rules reject Claude domains; off, they go direct and NRPT refuses to
/// resolve Claude domains. <see cref="Set"/> goes through Clash Verge's own setting, and W0 showed
/// Verge only applies that after a restart, which drops Claude's connections for a while.
/// <see cref="SetQuick"/> avoids the restart when Verge's proxy guard is off: nothing then fights
/// a direct registry write. Verge's window keeps showing its old state until its next start, and
/// its memory could later overwrite verge.yaml, so the result is always read back from Windows.
/// </summary>
public static class SystemProxy
{
    private static readonly Regex Guard = new(@"^enable_proxy_guard:[ \t]*true[ \t]*(?=\r?$)", RegexOptions.Multiline);

    // Same list Verge uses on Windows, so a campus login page stays reachable.
    private const string Bypass = "localhost;127.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;" +
                                  "172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;<local>";
    private const string InternetSettings = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    [System.Runtime.InteropServices.DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int length);
    public static void NotifyChanged() { InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); }

    /// <summary>Pure, unit-tested: Verge re-applies its own state on a timer while this is on.</summary>
    public static bool GuardEnabled(string vergeYaml) => Guard.IsMatch(vergeYaml);

    /// <summary>Applies at once where it can; falls back to <see cref="Set"/> under the proxy guard.</summary>
    public static Checks.RemedyResult SetQuick(GuardConfig config, bool enable, int port, bool allowRestart = true)
    {
        if (config.Clash.Mode == "builtin") return new(false, "外部系统代理不受本启动器管理");
        var path = VergeYamlPath(config);
        if (path is null || !File.Exists(path))
            return new Checks.RemedyResult(false, "找不到 Clash Verge 的 verge.yaml（检查 clash.vergeDir）");
        var original = File.ReadAllText(path);
        if (GuardEnabled(original)) return allowRestart ? Set(config, enable) : new Checks.RemedyResult(false, "请先在 Clash Verge 关闭系统代理守护，再切换路由");

        var updated = WithSetting(original, enable);
        if (updated != original)
        {
            var tmp = path + ".aeg-tmp";
            File.WriteAllText(tmp, updated, new UTF8Encoding(false));
            File.Move(tmp, path, overwrite: true);
        }

        using (var k = Registry.CurrentUser.CreateSubKey(InternetSettings))
        {
            k.SetValue("ProxyEnable", enable ? 1 : 0, RegistryValueKind.DWord);
            if (enable)
            {
                k.SetValue("ProxyServer", $"127.0.0.1:{port}", RegistryValueKind.String);
                k.SetValue("ProxyOverride", Bypass, RegistryValueKind.String);
            }
        }
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); // INTERNET_OPTION_SETTINGS_CHANGED
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); // INTERNET_OPTION_REFRESH

        var after = Read(config);
        var ok = after.RegistryEnabled == enable && (!enable || after.RegistryServer == $"127.0.0.1:{port}");
        return ok
            ? new Checks.RemedyResult(true, enable ? "系统代理已打开" : "系统代理已关闭")
            : new Checks.RemedyResult(false, $"系统代理实际状态是{(after.RegistryEnabled ? "开" : "关")}，与要求不一致");
    }

    // [ \t] rather than \s: \s would swallow the line break and glue the next key onto this line.
    private static readonly Regex Key = new(@"^enable_system_proxy:[ \t]*(true|false|null)[ \t]*(?=\r?$)", RegexOptions.Multiline);

    public static string? VergeYamlPath(GuardConfig config)
        => string.IsNullOrWhiteSpace(config.Clash.VergeDir) ? null : Path.Combine(config.Clash.VergeDir, "verge.yaml");

    public static SystemProxyState Read(GuardConfig config)
    {
        bool? verge = null;
        var path = config.Clash.Mode == "builtin" ? null : VergeYamlPath(config);
        if (path is not null && File.Exists(path))
        {
            var m = Key.Match(File.ReadAllText(path));
            if (m.Success && m.Groups[1].Value != "null") verge = m.Groups[1].Value == "true";
        }

        var enabled = false;
        string? server = null;
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            enabled = k?.GetValue("ProxyEnable") is int i && i == 1;
            server = k?.GetValue("ProxyServer") as string;
        }
        catch { }
        return new SystemProxyState(verge, enabled, server);
    }

    /// <summary>Pure text edit, unit-tested: sets the key, appending it when absent.</summary>
    public static string WithSetting(string yaml, bool enable)
    {
        var value = enable ? "true" : "false";
        return Key.IsMatch(yaml)
            ? Key.Replace(yaml, "enable_system_proxy: " + value, 1)
            : yaml.TrimEnd('\r', '\n') + Environment.NewLine + "enable_system_proxy: " + value + Environment.NewLine;
    }

    /// <summary>Writes Verge's setting (after a backup) and restarts Clash so it takes effect.</summary>
    public static Checks.RemedyResult Set(GuardConfig config, bool enable)
    {
        if (config.Clash.Mode == "builtin") return new(false, "外部系统代理不受本启动器管理");
        var path = VergeYamlPath(config);
        if (path is null || !File.Exists(path))
            return new Checks.RemedyResult(false, "找不到 Clash Verge 的 verge.yaml（检查 clash.vergeDir）");

        var original = File.ReadAllText(path);
        var backupDir = Path.Combine(AuditLog.UserDataDir(), "clash-backup");
        Directory.CreateDirectory(backupDir);
        File.WriteAllText(Path.Combine(backupDir, $"verge-{DateTime.Now:yyyyMMdd-HHmmss}.yaml"), original, new UTF8Encoding(false));

        var tmp = path + ".aeg-tmp";
        File.WriteAllText(tmp, WithSetting(original, enable), new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);

        var restart = ClashManager.Restart(config);
        if (!restart.Ok) return new Checks.RemedyResult(false, "已改设置，但 Clash 重启未就绪: " + restart.Detail);

        var after = Read(config);
        return after.RegistryEnabled == enable
            ? new Checks.RemedyResult(true, enable ? "系统代理已打开" : "系统代理已关闭")
            : new Checks.RemedyResult(false, $"设置已写入，但系统代理实际状态仍是{(after.RegistryEnabled ? "开" : "关")}（Verge 可能还没应用，稍后重新检查）");
    }
}
