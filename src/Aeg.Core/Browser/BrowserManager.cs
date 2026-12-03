using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Aeg.Core.Browser;

/// <summary>
/// Manages the dedicated protected browser (Firefox ESR, standalone copy).
///
/// Why a standalone copy instead of reusing Edge/Firefox: the firewall rules are keyed by the
/// executable path, and a shared browser path would either lock the user out of their daily
/// browser or fail to protect it. A private copy under %LOCALAPPDATA%\AiEgressGuard\browser has
/// a path that belongs only to Claude, so AEG-B4/B6 can cover it the same way as Claude Desktop.
/// </summary>
public static class BrowserManager
{
    public const string EsrProductUrl = "https://download.mozilla.org/?product=firefox-esr-latest&os=win64&lang=zh-CN";

    public static string BundledInstaller => Path.Combine(AppContext.BaseDirectory, "redist", "firefox-esr-setup.exe");

    public static string BrowserRoot
        => Path.Combine(AuditLog.UserDataDir(), "browser");

    public static string FirefoxDir
        => Path.Combine(BrowserRoot, "firefox");

    public static string FirefoxExe
        => Path.Combine(FirefoxDir, "firefox.exe");

    public static string ProfileDir
        => Path.Combine(BrowserRoot, "profile");

    public static string PoliciesFile
        => Path.Combine(FirefoxDir, "distribution", "policies.json");

    public static bool IsInstalled => File.Exists(FirefoxExe);

    public static bool? ProfilePrivateMode()
    {
        try
        {
            using var json = JsonDocument.Parse(File.ReadAllBytes(PoliciesFile));
            return json.RootElement.GetProperty("policies").GetProperty("Preferences").TryGetProperty("browser.privatebrowsing.autostart", out _);
        }
        catch { return null; }
    }

    public sealed record InstallResult(bool Ok, string Detail, string? Version = null);

    /// <summary>
    /// Downloads the ESR installer, verifies the Authenticode signature, and installs it into the
    /// private directory with Firefox's silent-install flag.
    /// </summary>
    public static InstallResult Install(int listenerPort, bool force = false, bool? privateMode = null, bool skipTermsOfUse = false)
    {
        if (IsInstalled && !force)
            return new InstallResult(true, "已安装（" + FirefoxExe + "）");

        Directory.CreateDirectory(BrowserRoot);
        var installer = Path.Combine(BrowserRoot, $"firefox-esr-setup-{DateTime.Now:yyyyMMddHHmmss}.exe");

        try
        {
            var bundled = File.Exists(BundledInstaller);
            if (bundled)
            {
                File.Copy(BundledInstaller, installer, true);
            }
            else
            {
            // Download (direct: this is ordinary traffic, not Claude traffic).
            var psi = new ProcessStartInfo
            {
                // Full path: a bare name is looked up in the working directory and PATH first.
                FileName = Path.Combine(Environment.SystemDirectory, "curl.exe"),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            psi.ArgumentList.Add("-L");
            psi.ArgumentList.Add("-o");
            psi.ArgumentList.Add(installer);
            psi.ArgumentList.Add("--fail");
            psi.ArgumentList.Add("--silent");
            psi.ArgumentList.Add("--show-error");
            psi.ArgumentList.Add(EsrProductUrl);
            using (var proc = Process.Start(psi)!)
            {
                proc.WaitForExit(300000);
                if (proc.ExitCode != 0 || !File.Exists(installer))
                    return new InstallResult(false, "下载 Firefox ESR 失败（安装包里没有附带浏览器）");
            }
            }

            // Signature check: must be Mozilla Corporation.
            var sig = VerifySignature(installer);
            if (!sig.ok)
                return new InstallResult(false, "签名校验失败: " + sig.detail);

            // Silent install into the private directory. Firefox's NSIS installer accepts
            // `-ms` (silent) and `/InstallDirectoryPath=<dir>`.
            var installPsi = new ProcessStartInfo
            {
                FileName = installer,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            installPsi.ArgumentList.Add("-ms");
            installPsi.ArgumentList.Add($"/InstallDirectoryPath={FirefoxDir}");
            // No generic "Firefox" shortcuts: a bare launch opens the install's default profile
            // instead of the dedicated one, which is how users ended up in the wrong window.
            installPsi.ArgumentList.Add("/DesktopShortcut=false");
            installPsi.ArgumentList.Add("/StartMenuShortcut=false");
            installPsi.ArgumentList.Add("/PrivateBrowsingShortcut=false");
            installPsi.ArgumentList.Add("/MaintenanceService=false");
            using (var p = Process.Start(installPsi)!)
            {
                p.WaitForExit(300000);
            }
            RemoveInstallerShortcuts();

            if (!IsInstalled)
                return new InstallResult(false, "安装后未找到 firefox.exe");

            // No desktop shortcut for the browser any more: the desktop carries only "Aegis" (user decision 2026-11-13).

            // Generate the locked policies file.
            var policyErr = WritePolicies(listenerPort, privateMode, skipTermsOfUse);
            if (policyErr is not null)
                return new InstallResult(false, "写入策略失败: " + policyErr);

            if (!VerifyInstalledSignature().ok) return new(false, "安装后的 firefox.exe 签名校验失败");
            BrowserRepair.RecordInstalled(FirefoxDir);
            return new InstallResult(true, bundled ? "已安装（随包附带的固定版本）" : "已安装并锁定策略", GetVersion());
        }
        catch (Exception ex)
        {
            return new InstallResult(false, ex.GetType().Name + ": " + ex.Message);
        }
        finally
        {
            try { if (File.Exists(installer)) File.Delete(installer); } catch { }
        }
    }

    /// <summary>Writes distribution/policies.json with every protection policy locked.</summary>
    public static string? WritePolicies(int listenerPort, bool? privateMode = null, bool skipTermsOfUse = false)
    {
        var dir = Path.GetDirectoryName(PoliciesFile)!;
        Directory.CreateDirectory(dir);
        File.WriteAllText(PoliciesFile, BuildPoliciesJson(listenerPort, privateMode, skipTermsOfUse), new UTF8Encoding(false));
        return null;
    }

    public enum PolicyState { Missing, Matches, Differs, Outdated }

    /// <summary>
    /// PF-24 / RT-17: the file must be byte-for-byte what this build generates. Any edit — a
    /// changed proxy port, WebRTC re-enabled, an extension allowed — counts, because each one can
    /// open a path around the dedicated listener. One exception: a file written by an earlier
    /// build that only lacks settings this build added (every setting it has equals ours, and the
    /// proxy / DoH / WebRTC / extension locks are all there) is <see cref="PolicyState.Outdated"/>:
    /// still to be rewritten, but not a leak (0.21.1 upgrade isolated Claude and closed the browser
    /// because one hardening pref was added).
    /// </summary>
    public static PolicyState CheckPolicies(int listenerPort, bool? privateMode = null, bool skipTermsOfUse = false)
    {
        if (!File.Exists(PoliciesFile)) return PolicyState.Missing;
        try { return ComparePolicies(File.ReadAllText(PoliciesFile), BuildPoliciesJson(listenerPort, privateMode, skipTermsOfUse)); }
        catch { return PolicyState.Differs; }
    }

    /// <summary>
    /// Settings added after a release shipped. Only these may be absent from an older file for it
    /// to count as <see cref="PolicyState.Outdated"/>; "Preferences/x" is a pref, anything else a
    /// top-level policy. Add an entry whenever BuildPoliciesJson gains a setting.
    /// </summary>
    public static readonly IReadOnlySet<string> AddedPolicySettings = new HashSet<string>(StringComparer.Ordinal)
    {
        "Preferences/dom.push.enabled",   // 0.21.1
        "Preferences/privacy.fingerprintingProtection",   // 0.21.12
        "Preferences/privacy.globalprivacycontrol.enabled",   // 0.21.12
        "Preferences/network.proxy.no_proxies_on",   // W43 D3
        "Preferences/network.proxy.failover_direct",   // W43 D3
        "Preferences/network.proxy.allow_bypass",   // W43 D3
        "BlockAboutConfig",   // W43 D3
        "Preferences/geo.enabled",   // W52
        "Preferences/network.http.http3.enable",   // W52
        "Preferences/network.trr.mode",   // W52
    };

    public static PolicyState ComparePolicies(string existing, string expected)
    {
        if (existing.Trim() == expected.Trim()) return PolicyState.Matches;
        try
        {
            if (System.Text.Json.Nodes.JsonNode.Parse(existing) is not System.Text.Json.Nodes.JsonObject oldRoot
                || System.Text.Json.Nodes.JsonNode.Parse(expected) is not System.Text.Json.Nodes.JsonObject newRoot
                || oldRoot.Count != 1 || oldRoot["policies"] is not System.Text.Json.Nodes.JsonObject oldPolicies
                || newRoot["policies"] is not System.Text.Json.Nodes.JsonObject newPolicies)
                return PolicyState.Differs;
            // Every policy the old file has must equal ours exactly (no partial objects: a hollowed
            // "Proxy": {} is tampering); prefs are compared one by one. Missing entries are allowed
            // only when they are settings added later.
            foreach (var (key, value) in oldPolicies)
            {
                if (!newPolicies.TryGetPropertyValue(key, out var mine)) return PolicyState.Differs;
                if (key == "Preferences")
                {
                    if (value is not System.Text.Json.Nodes.JsonObject oldPrefs || mine is not System.Text.Json.Nodes.JsonObject newPrefs) return PolicyState.Differs;
                    foreach (var (pref, setting) in oldPrefs)
                        if (!newPrefs.TryGetPropertyValue(pref, out var minePref) || !System.Text.Json.Nodes.JsonNode.DeepEquals(setting, minePref)) return PolicyState.Differs;
                    foreach (var (pref, _) in newPrefs)
                        if (!oldPrefs.ContainsKey(pref) && !AddedPolicySettings.Contains("Preferences/" + pref)) return PolicyState.Differs;
                }
                else if (!System.Text.Json.Nodes.JsonNode.DeepEquals(value, mine)) return PolicyState.Differs;
            }
            foreach (var (key, _) in newPolicies)
                if (!oldPolicies.ContainsKey(key) && !AddedPolicySettings.Contains(key)) return PolicyState.Differs;
            return PolicyState.Outdated;
        }
        catch { return PolicyState.Differs; }
    }

    /// <summary>The exact policies.json content this build installs (pure, unit-testable).</summary>
    /// <param name="skipTermsOfUse">Firefox policy SkipTermsOfUse: hides the first-run "欢迎使用 Firefox" terms
    /// dialog, which means accepting Mozilla's terms of use on the user's behalf. Only when the user chose it
    /// (GuardConfig.BrowserSkipTermsOfUse).</param>
    public static string BuildPoliciesJson(int listenerPort, bool? privateMode = null, bool skipTermsOfUse = false)
    {
        var policies = new
        {
            policies = new Dictionary<string, object?>
            {
                // All traffic through the dedicated listener; hostnames go to the proxy (no local DNS).
                ["Proxy"] = new
                {
                    Mode = "manual",
                    HTTPProxy = $"127.0.0.1:{listenerPort}",
                    UseHTTPProxyForAllProtocols = true,
                    UseProxyForDNS = true,
                    Locked = true
                },
                ["DNSOverHTTPS"] = new { Enabled = false, Locked = true },
                // WebRTC off entirely: kills the IPv6 host-candidate leak at the source, and locks
                // down Firefox background services (normandy/aus5/safebrowsing/addons/openh264/telemetry)
                // so a fresh profile does not emit Mozilla background requests through the 7901 egress.
                ["Preferences"] = new Dictionary<string, object>
                {
                    ["media.peerconnection.enabled"] = new { Value = false, Status = "locked" },
                    ["network.dns.disablePrefetch"] = new { Value = true, Status = "locked" },
                    ["network.prefetch-next"] = new { Value = false, Status = "locked" },
                    ["network.http.speculative-parallel-limit"] = new { Value = 0, Status = "locked" },
                    ["network.captive-portal-service.enabled"] = new { Value = false, Status = "locked" },
                    ["network.connectivity-service.enabled"] = new { Value = false, Status = "locked" },
                    // The Proxy policy pins where requests go, but not the three ways around it: an exception
                    // list, falling back to a direct connection when the proxy refuses, and letting extensions
                    // or system requests skip the proxy. Locked here as prefs so the Proxy object stays exactly
                    // as 1.0.0 wrote it (a changed Proxy object would read as tampering on upgrade). W43 D3.
                    ["network.proxy.no_proxies_on"] = new { Value = "", Status = "locked" },
                    ["network.proxy.failover_direct"] = new { Value = false, Status = "locked" },
                    ["network.proxy.allow_bypass"] = new { Value = false, Status = "locked" },
                    // W52：显式禁用地理位置定位、HTTP/3 (QUIC) 与 DoH（TRR=5），防止物理定位与 UDP 旁路泄露。
                    ["geo.enabled"] = new { Value = false, Status = "locked" },
                    ["network.http.http3.enable"] = new { Value = false, Status = "locked" },
                    ["network.trr.mode"] = new { Value = 5, Status = "locked" },
                    // Web Push keeps a WebSocket to push.services.mozilla.com open through the Claude line
                    // (seen on the 0.21 usage page). claude.ai does not need it.
                    ["dom.push.enabled"] = new { Value = false, Status = "locked" },
                    // Private mode turned these on by itself; since the browser keeps the login (normal profile,
                    // 0.21.10) lock them on in every mode (user decision 2026-11-17). Fingerprinting protection, not
                    // resistFingerprinting: that one would force the UTC time zone and English, against the time
                    // zone / language alignment.
                    ["privacy.fingerprintingProtection"] = new { Value = true, Status = "locked" },
                    ["privacy.globalprivacycontrol.enabled"] = new { Value = true, Status = "locked" },
                    ["app.normandy.enabled"] = new { Value = false, Status = "locked" },
                    ["app.normandy.api_url"] = new { Value = "", Status = "locked" },
                    ["app.shield.optoutstudies.enabled"] = new { Value = false, Status = "locked" },
                    ["app.update.auto"] = new { Value = false, Status = "locked" },
                    ["app.update.enabled"] = new { Value = false, Status = "locked" },
                    ["app.update.service.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.downloads.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.downloads.remote.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.phishing.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.malware.enabled"] = new { Value = false, Status = "locked" },
                    ["browser.safebrowsing.provider.google4.updateURL"] = new { Value = "", Status = "locked" },
                    ["browser.safebrowsing.provider.google4.gethashURL"] = new { Value = "", Status = "locked" },
                    ["browser.safebrowsing.provider.mozilla.updateURL"] = new { Value = "", Status = "locked" },
                    ["browser.safebrowsing.provider.mozilla.gethashURL"] = new { Value = "", Status = "locked" },
                    ["extensions.update.enabled"] = new { Value = false, Status = "locked" },
                    ["extensions.systemAddon.update.enabled"] = new { Value = false, Status = "locked" },
                    ["extensions.getAddons.cache.enabled"] = new { Value = false, Status = "locked" },
                    // Keep the blocklist and Remote Settings: they carry certificate revocation (CRLite /
                    // intermediates) and security blocklists. Turning them off weakens TLS checks for no gain.
                    ["media.gmp-gmpopenh264.enabled"] = new { Value = false, Status = "locked" },
                    ["media.gmp-manager.url"] = new { Value = "", Status = "locked" },
                    ["media.gmp-provider.enabled"] = new { Value = false, Status = "locked" },
                    ["datareporting.policy.dataSubmissionEnabled"] = new { Value = false, Status = "locked" },
                    ["datareporting.healthreport.uploadEnabled"] = new { Value = false, Status = "locked" },
                    ["toolkit.telemetry.enabled"] = new { Value = false, Status = "locked" },
                    ["toolkit.telemetry.unified"] = new { Value = false, Status = "locked" },
                    ["toolkit.telemetry.server"] = new { Value = "", Status = "locked" }
                },
                ["DisableTelemetry"] = true,
                ["DisableFirefoxStudies"] = true,
                ["DisablePocket"] = true,
                ["DisableAppUpdate"] = true,
                ["DisableSystemAddonUpdate"] = true,
                ["DisableFirefoxAccounts"] = true,
                // Locked prefs cannot be changed in about:config anyway; closing the page also keeps the
                // unlocked rest (and the temptation to "just try a setting") out of reach. W43 D3.
                ["BlockAboutConfig"] = true,
                // Every start (even a bare firefox.exe launch) lands on claude.ai, never on the
                // welcome / what's-new pages.
                ["Homepage"] = new { URL = "https://claude.ai", Locked = true, StartPage = "homepage" },
                ["OverrideFirstRunPage"] = "",
                ["OverridePostUpdatePage"] = "",
                ["DontCheckDefaultBrowser"] = true,
                ["NewTabPage"] = false,
                ["ExtensionSettings"] = new Dictionary<string, object>
                {
                    ["*"] = new { installation_mode = "blocked" }
                }
            }
        };

        if (privateMode ?? true)
            ((Dictionary<string, object>)policies.policies["Preferences"]!)["browser.privatebrowsing.autostart"] = new { Value = true, Status = "locked" };
        if (skipTermsOfUse) policies.policies["SkipTermsOfUse"] = true;

        return JsonSerializer.Serialize(policies, new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>Authenticode check of the installed firefox.exe (must be signed by Mozilla).</summary>
    public static (bool ok, string detail) VerifyInstalledSignature()
        => IsInstalled ? VerifySignature(FirefoxExe) : (false, "未安装");

    public static bool VerifyInstalledIntegrity() => BrowserRepair.VerifyInstalled(FirefoxDir, VerifySignature);

    public static InstallResult Repair(int listenerPort, bool? privateMode = null, bool skipTermsOfUse = false)
    {
        if (IsRunning()) return new(false, "请先关闭专用浏览器，再修复");
        return BrowserRepair.Run(BundledInstaller, FirefoxDir, listenerPort, privateMode, VerifySignature, skipTermsOfUse: skipTermsOfUse, install: start =>
        {
            using var process = Process.Start(start) ?? throw new IOException("离线安装器未能启动");
            if (!process.WaitForExit(300000) || process.ExitCode != 0) throw new IOException("离线安装器未能完成修复");
        });
    }

    /// <summary>Returns the policy file's SHA-256 (for RT-17 tamper detection).</summary>
    public static string? PolicyHash()
    {
        if (!File.Exists(PoliciesFile)) return null;
        using var sha = SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(File.ReadAllBytes(PoliciesFile))).ToLowerInvariant();
    }

    public static string? GetVersion() => GetVersion(FirefoxExe);

    internal static string? GetVersion(string exe)
    {
        if (!File.Exists(exe)) return null;
        try { return FileVersionInfo.GetVersionInfo(exe).ProductVersion; }
        catch { return null; }
    }

    /// <summary>Launches the private browser with its own profile, always in a private window.</summary>
    public static void Launch(bool? privateMode = null) => Launch(DefaultUrl, privateMode);

    /// <summary>
    /// Same session, opening <paramref name="url"/>. Callers pass only URLs that passed
    /// <see cref="IsAllowedUrl"/>: the Claude Code login link is the use case (PLAN-v2 2.5).
    /// </summary>
    public static void Launch(string url, bool? privateMode = null, string? profileDir = null)
    {
        if (Accounts.AccountTransaction.BlocksRelease(out var accountReason)) throw new InvalidOperationException(accountReason);
        if (!IsInstalled) throw new InvalidOperationException("专用浏览器未安装");
        if (profileDir is null)
        {
            profileDir = Accounts.AccountStore.HasState() ? new Accounts.AccountStore().Current.BrowserProfile : ProfileDir;
        }
        if (new Accounts.AccountBrowser().AnyRunning(out var running) && !string.Equals(running, profileDir, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("请先关闭其他账号的专用浏览器");
        Directory.CreateDirectory(profileDir);

        var psi = new ProcessStartInfo
        {
            FileName = FirefoxExe,
            UseShellExecute = true
        };
        // -private forces the WHOLE session into private browsing (any new window opened from
        // this instance is also private). -private-window only opens one private window and a
        // subsequent Ctrl+N would drop back to normal browsing, which is exactly what we must
        // never allow for the protected browser.
        // With -no-remote a second start on an open profile fails ("already running"), so when
        // the dedicated session is up, hand the URL to it instead (remoting is per profile; the
        // session is already private and the policies force private browsing anyway).
        var args = IsRunning() ? new[] { "-profile", profileDir, url }
            : LaunchArguments(url, privateMode).Select(a => a == ProfileDir ? profileDir : a);
        foreach (var a in args) psi.ArgumentList.Add(a);
        Process.Start(psi);
    }

    /// <summary>True when a firefox.exe from the private install is running.</summary>
    public static bool IsRunning()
    {
        return new Accounts.AccountBrowser().AnyRunning(out _);
    }

    public const string DefaultUrl = "https://claude.ai";

    /// <summary>
    /// Only https links on a Claude domain or its subdomains (PLAN-v2 2.5). Everything else is
    /// refused: the dedicated browser is not a general browser, and a pasted link is untrusted.
    /// </summary>
    public static bool IsAllowedUrl(string? text, IReadOnlyList<string> claudeDomains, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(text)) return false;
        if (!Uri.TryCreate(text.Trim(), UriKind.Absolute, out var u)) return false;
        if (u.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(u.UserInfo) || !u.IsDefaultPort) return false;
        var host = u.IdnHost.TrimEnd('.').ToLowerInvariant();
        if (!claudeDomains.Any(d =>
            {
                var dom = d.Trim('.').ToLowerInvariant();
                return host == dom || host.EndsWith("." + dom, StringComparison.Ordinal);
            })) return false;
        uri = u;
        return true;
    }

    public const string ShortcutName = "Claude 专用浏览器.lnk";

    /// <summary>
    /// Deletes the generic Firefox shortcuts that point at this private install. They start
    /// firefox.exe without -profile/-private, so they open the install's default profile and the
    /// welcome page instead of the dedicated private session. Shortcuts of other Firefox installs
    /// are left alone (matched by target path).
    /// </summary>
    public static int RemoveInstallerShortcuts()
    {
        var root = Path.GetFullPath(FirefoxDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        const string script =
            "$ErrorActionPreference='SilentlyContinue'\n" +
            "$ws = New-Object -ComObject WScript.Shell\n" +
            "$dirs = @([Environment]::GetFolderPath('DesktopDirectory'), [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('CommonPrograms'))\n" +
            "$n = 0\n" +
            "foreach ($d in $dirs) { if ($d) { Get-ChildItem -LiteralPath $d -Filter *.lnk -File -Recurse | ForEach-Object {\n" +
            "  $target = $ws.CreateShortcut($_.FullName).TargetPath\n" +
            "  if ($root -and $target -and $target.EndsWith('.exe', [StringComparison]::OrdinalIgnoreCase) -and [IO.Path]::GetFullPath($target).StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; $n++ }\n" +
            "} } }\n" +
            "$n\n";
        var r = RunScript(script, 30000, ("root", root));
        return int.TryParse(r.StdOut.Trim(), out var n) ? n : 0;
    }

    /// <summary>Creates the desktop shortcut that starts the dedicated private session.</summary>
    public static string CreateShortcut()
    {
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var lnk = Path.Combine(desktop, ShortcutName);
        var launcher = Path.Combine(AppContext.BaseDirectory, "AegLauncher.exe");
        const string script =
            "$ErrorActionPreference='Stop'\n" +
            "$ws = New-Object -ComObject WScript.Shell\n" +
            "$s = $ws.CreateShortcut($lnk)\n" +
            "$s.TargetPath = $launcher\n" +
            "$s.Arguments = '--launch web'\n" +
            "$s.WorkingDirectory = $workdir\n" +
            "$s.IconLocation = $icon + ',0'\n" +
            "$s.Description = 'Claude dedicated private browser (proxy 7901, WebRTC off)'\n" +
            "$s.Save()\n";
        RunScript(script, 30000, ("lnk", lnk), ("launcher", launcher), ("workdir", AppContext.BaseDirectory), ("icon", FirefoxExe));
        return lnk;
    }

    /// <summary>
    /// Runs a fixed, ASCII-only script. Machine-specific values (paths) travel in a JSON spec file
    /// (the ShellRunner -SpecPath convention) and arrive as PowerShell variables of the given names;
    /// they are never part of the script text. PowerShell ends a '...' literal at U+2018 / U+2019 /
    /// U+201A / U+201B as well as at the ASCII quote, so doubling "'" does not contain a path such as
    /// C:\Users\O’Brien (W43 D3). The JSON writer escapes every non-ASCII character, so the spec file
    /// itself is ASCII as well.
    /// </summary>
    internal static Win.ShellResult RunScript(string script, int timeoutMs, params (string Name, string Value)[] values)
    {
        var text = ScriptWithValues(script, values.Select(v => v.Name));
        var spec = WriteSpec(values);
        try { return Win.ShellRunner.RunPowerShell(text, spec, timeoutMs); }
        finally { try { if (spec is not null) File.Delete(spec); } catch { } }
    }

    /// <summary>Header that loads the spec values into variables, then the fixed script (pure, unit-tested).</summary>
    internal static string ScriptWithValues(string script, IEnumerable<string> names)
    {
        var header = new StringBuilder("param([string]$SpecPath)\n")
            .Append("$aegSpec = $null\n")
            .Append("if ($SpecPath) { $aegSpec = [IO.File]::ReadAllText($SpecPath, [Text.Encoding]::UTF8) | ConvertFrom-Json }\n");
        foreach (var name in names)
        {
            if (name.Length == 0 || !name.All(char.IsAsciiLetter)) throw new ArgumentException("script value name must be ASCII letters");
            header.Append('$').Append(name).Append(" = if ($aegSpec) { [string]$aegSpec.").Append(name).Append(" } else { '' }\n");
        }
        return header + script;
    }

    private static string? WriteSpec((string Name, string Value)[] values)
    {
        if (values.Length == 0) return null;
        var path = Path.Combine(Path.GetTempPath(), $"aeg-spec-{Guid.NewGuid():N}.json");
        File.WriteAllText(path, JsonSerializer.Serialize(values.ToDictionary(v => v.Name, v => v.Value, StringComparer.Ordinal)), new UTF8Encoding(false));
        return path;
    }

    /// <summary>Arguments of the dedicated session (shared by Launch and the shortcut).</summary>
    public static IReadOnlyList<string> LaunchArguments(string url = DefaultUrl, bool? privateMode = null)
        => (privateMode ?? true) ? new[] { "-profile", ProfileDir, "-no-remote", "-private", url } : new[] { "-profile", ProfileDir, "-no-remote", url };

    public const string MozillaSignerName = "Mozilla Corporation";

    /// <summary>
    /// The signer's common name must be exactly Mozilla's. "Contains" also accepted any certificate whose
    /// subject merely mentions the words (an organisation unit, a longer company name). Works on the
    /// decoded name, not on its text form: exactly one single-valued CN, equal to the expected name.
    /// </summary>
    internal static bool IsMozillaSigner(System.Security.Cryptography.X509Certificates.X500DistinguishedName subject)
    {
        string? commonName = null;
        foreach (var part in subject.EnumerateRelativeDistinguishedNames())
        {
            if (part.HasMultipleElements) return false;
            if (part.GetSingleElementType().Value != "2.5.4.3") continue;
            if (commonName is not null) return false;
            commonName = part.GetSingleElementValue() ?? "";
        }
        return string.Equals(commonName, MozillaSignerName, StringComparison.Ordinal);
    }

    internal static (bool ok, string detail) VerifySignature(string path)
    {
        try
        {
            using (var native = Win.Authenticode.VerifyEmbedded(path))
            {
                if (native.Kind == Win.Authenticode.OutcomeKind.Valid && native.Certificate is not null)
                {
                    return IsMozillaSigner(native.Certificate.SubjectName)
                        ? (true, native.Certificate.Subject)
                        : (false, "签名者不是 Mozilla：" + native.Certificate.Subject);
                }
                if (native.Kind == Win.Authenticode.OutcomeKind.Invalid)
                    return (false, native.Detail);
            }

            // 回退路径：目录签名或离线吊销状态未知时交由 Get-AuthenticodeSignature 兜底判定。
            const string script = "$ErrorActionPreference='Stop'\n" +
                         "$s = Get-AuthenticodeSignature -LiteralPath $path\n" +
                         "if ($s.Status -eq 'Valid') { 'SIGNED:' + [Convert]::ToBase64String($s.SignerCertificate.RawData) } " +
                         "elseif ($s.Status -eq 'NotSigned') { 'UNSIGNED' } " +
                         "else { 'INVALID:' + $s.Status }\n";
            var result = RunScript(script, 60000, ("path", path));
            var line = result.StdOut.Trim();
            if (line.StartsWith("SIGNED:", StringComparison.Ordinal))
            {
                using var certificate = new System.Security.Cryptography.X509Certificates.X509Certificate2(Convert.FromBase64String(line["SIGNED:".Length..]));
                return IsMozillaSigner(certificate.SubjectName)
                    ? (true, certificate.Subject)
                    : (false, "签名者不是 Mozilla：" + certificate.Subject);
            }
            return (false, line.Length > 0 ? line : "签名状态未知");
        }
        catch (Exception ex)
        {
            return (false, "签名校验异常：" + ex.GetType().Name);
        }
    }
}
