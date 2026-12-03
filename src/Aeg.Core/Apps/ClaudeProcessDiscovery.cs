using System.Text.Json;
using System.Text.RegularExpressions;
using Aeg.Core.Win;

namespace Aeg.Core.Apps;

public static class ClaudeProcessDiscovery
{
    public static bool IsUnprotected(string path, string commandLine, int port)
    {
        var isDesktop = Regex.IsMatch(path, @"\\WindowsApps\\Claude_[^\\]+\\(?:app\\)?Claude\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            || Regex.IsMatch(path, @"\\AnthropicClaude\\[^\\]+\\Claude\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (!isDesktop) return false;
        if (commandLine.Contains("--type=", StringComparison.OrdinalIgnoreCase)) return false;
        const RegexOptions options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        // Chromium switches that take traffic off --proxy-server again. Aegis never passes them, so a
        // Desktop carrying one was not started by Aegis, whatever its --proxy-server says (W43 D2).
        // On Windows Chromium also accepts "-" and "/" as the switch prefix.
        if (Regex.IsMatch(commandLine, @"(?<=^|\s|\"")(?:--|-|/)(?:no-proxy-server|proxy-bypass-list|proxy-pac-url|proxy-auto-detect)(?=[=\s\""]|$)", options)) return true;
        // Chromium honours the last --proxy-server: every occurrence has to be ours, not just one of them.
        var all = Regex.Matches(commandLine, @"(?<=^|\s|\"")(?:--|-|/)proxy-server(?=[=\s\""]|$)", options).Count;
        var ours = Regex.Matches(commandLine, @"(?<=^|\s|\"")--proxy-server=http://127\.0\.0\.1:" + port + @"(?=\s|\""|$)", options).Count;
        return ours == 0 || ours != all;
    }
    public static bool HasUnprotectedDesktop(int port) => UnprotectedDesktopPids(port).Count > 0;

    /// <summary>Main processes of a Claude Desktop that was not started by Aegis (no --proxy-server to the
    /// protected listener): started at sign-in by its own startup setting, from the Start menu, or relaunched
    /// by its updater.</summary>
    public static IReadOnlyList<int> UnprotectedDesktopPids(int port)
    {
        try
        {
            const string script = "$ErrorActionPreference='Stop'; @(Get-CimInstance Win32_Process -Filter \"name = 'Claude.exe'\" | Select-Object ProcessId,ExecutablePath,CommandLine) | ConvertTo-Json -Compress";
            var output = ShellRunner.RunPowerShell(script, null, 10000);
            if (!output.Ok || string.IsNullOrWhiteSpace(output.StdOut)) return Array.Empty<int>();
            using var json = JsonDocument.Parse(output.StdOut);
            return ParseUnprotected(json.RootElement, port);
        }
        catch { return Array.Empty<int>(); }
    }

    public static IReadOnlyList<int> ParseUnprotected(JsonElement root, int port)
    {
        var items = root.ValueKind == JsonValueKind.Array ? root.EnumerateArray().ToArray() : new[] { root };
        return items.Where(p => p.ValueKind == JsonValueKind.Object
                && p.TryGetProperty("ProcessId", out var id) && id.ValueKind == JsonValueKind.Number
                && p.TryGetProperty("ExecutablePath", out var path) && path.ValueKind == JsonValueKind.String
                && p.TryGetProperty("CommandLine", out var cmd) && cmd.ValueKind == JsonValueKind.String
                && IsUnprotected(path.GetString()!, cmd.GetString()!, port))
            .Select(p => p.GetProperty("ProcessId").GetInt32()).ToList();
    }
}
