using System.Text.Json;
using Aeg.Core.Win;

namespace Aeg.Core.Apps;

public sealed class ResolvedApp
{
    public required string Id { get; init; }
    public required string Kind { get; init; }
    public List<string> Executables { get; init; } = new();
    /// <summary>Secret-free note about how the paths were found or why they are missing.</summary>
    public string Note { get; init; } = "";
    public bool Found => Executables.Count > 0;
}

/// <summary>
/// Discovers the executables that must be protected. Paths are never hard-coded: Claude Desktop is
/// an MSIX package whose versioned directory changes on every update, and Claude Code resolves
/// through PATH, which can silently point at the npm shim instead of the native binary.
/// </summary>
public static class ProtectedAppResolver
{
    public static List<ResolvedApp> Resolve(GuardConfig config, JsonElement facts, string? localAppData = null)
    {
        var result = new List<ResolvedApp>();

        foreach (var app in config.ProtectedApps)
        {
            var executables = new List<string>();
            var note = "";

            switch (app.Kind)
            {
                case "claude-desktop":
                {
                    if (facts.TryGetProperty("claudeDesktop", out var desktop)
                        && desktop.TryGetProperty("appx", out var appx)
                        && appx.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var pkg in appx.EnumerateArray())
                        {
                            var location = WindowsFacts.Str(pkg, "location");
                            if (string.IsNullOrEmpty(location)) continue;
                            var exe = Path.Combine(location, "app", "Claude.exe");
                            if (File.Exists(exe)) executables.Add(exe);
                            else note = "appx found but app\\Claude.exe missing";
                        }
                    }

                    if (facts.TryGetProperty("claudeDesktop", out var d2)
                        && d2.TryGetProperty("squirrel", out var squirrel)
                        && squirrel.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var dir in squirrel.EnumerateArray())
                        {
                            var baseDir = dir.GetString() ?? "";
                            var exe = Path.Combine(baseDir, "Claude.exe");
                            if (File.Exists(exe)) executables.Add(exe);
                            var parentUpdate = Path.GetDirectoryName(baseDir) is { } parent ? Path.Combine(parent, "Update.exe") : null;
                            if (!string.IsNullOrEmpty(parentUpdate) && File.Exists(parentUpdate) && !executables.Contains(parentUpdate, StringComparer.OrdinalIgnoreCase))
                                executables.Add(parentUpdate);
                        }
                    }

                    if (executables.Count == 0 && note.Length == 0)
                        note = "Claude Desktop not installed or not discoverable";
                    break;
                }

                case "claude-code":
                {
                    var native = facts.TryGetProperty("claudeCode", out var code)
                        ? WindowsFacts.Str(code, "nativeBin")
                        : "";
                    executables.AddRange(EmbeddedCodePaths(localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)));
                    if (!string.IsNullOrEmpty(native) && File.Exists(native))
                    {
                        executables.Add(native);
                    }
                    else if (executables.Count == 0)
                    {
                        note = "native claude.exe not found (npm install cannot be protected per-path)";
                    }
                    break;
                }

                case "dedicated-browser":
                {
                    // The private Firefox ESR copy under the browser root. Its path belongs only
                    // to Claude, so AEG-B4/B6 can cover it; a shared browser path cannot.
                    var exe = Browser.BrowserManager.FirefoxExe;
                    if (File.Exists(exe))
                    {
                        executables.Add(exe);
                        // Firefox spawns crashreporter/updater/pingsender from the same dir;
                        // block them too so a crash or update cannot phone home directly.
                        foreach (var aux in new[] { "crashreporter.exe", "updater.exe", "pingsender.exe", "default-browser-agent.exe" })
                        {
                            var auxPath = Path.Combine(Path.GetDirectoryName(exe)!, aux);
                            if (File.Exists(auxPath)) executables.Add(auxPath);
                        }
                    }
                    else
                    {
                        note = "专用浏览器未安装（先运行 aeg browser install）";
                    }
                    break;
                }

                default:
                {
                    foreach (var p in app.Paths.Where(File.Exists))
                        executables.Add(p);
                    if (executables.Count == 0) note = "configured paths do not exist";
                    break;
                }
            }

            result.Add(new ResolvedApp
            {
                Id = app.Id,
                Kind = app.Kind,
                Executables = executableDistinct(executables),
                Note = note
            });
        }

        return result;
    }

    public static IReadOnlyList<string> EmbeddedCodePaths(string localAppData)
    {
        var root = Path.Combine(localAppData, "Claude-Data");
        if (!Directory.Exists(root)) return Array.Empty<string>();
        return Directory.EnumerateDirectories(root).SelectMany(d =>
        {
            var code = Path.Combine(d, "claude-code");
            return Directory.Exists(code) ? Directory.EnumerateFiles(code, "claude.exe", SearchOption.AllDirectories)
                .Where(f => Path.GetRelativePath(code, f).Split(Path.DirectorySeparatorChar).Length == 3) : Enumerable.Empty<string>();
        }).ToList();
    }

    private static List<string> executableDistinct(List<string> paths)
        => paths.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public static bool? ClaudeCodeInstalled(JsonElement facts)
        => ClaudeCodeInstalled(facts, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));

    public static bool? ClaudeCodeInstalled(JsonElement facts, string localAppData)
    {
        var standalone = StandaloneClaudeCodeInstalled(facts);
        return standalone is null ? null : standalone.Value || EmbeddedCodePaths(localAppData).Count > 0;
    }

    public static bool? StandaloneClaudeCodeInstalled(JsonElement facts)
    {
        if (!facts.TryGetProperty("claudeCode", out var code) || code.ValueKind != JsonValueKind.Object)
            return null;
        return WindowsFacts.Bool(code, "nativeExists") || WindowsFacts.Bool(code, "npmClaudeCode")
            || WindowsFacts.StrArr(code, "npmShims").Count > 0
            || WindowsFacts.Arr(code, "resolution").Any();
    }

    /// <summary>
    /// Claude Code is unprotected if PATH resolves to anything other than the native binary:
    /// an npm shim launches a shared node.exe, and blocking that by path would break every Node tool.
    /// </summary>
    public static (bool ok, string detail) CheckClaudeCodeIsNative(JsonElement facts)
    {
        if (!facts.TryGetProperty("claudeCode", out var code))
            return (false, "claude code state unavailable");

        var native = WindowsFacts.Str(code, "nativeBin");
        var nativeExists = WindowsFacts.Bool(code, "nativeExists");
        var npmPackage = WindowsFacts.Bool(code, "npmClaudeCode");
        var shims = WindowsFacts.StrArr(code, "npmShims");

        if (!nativeExists) return (false, "native binary not installed");
        if (npmPackage) return (false, "npm package still installed");
        if (shims.Count > 0) return (false, "npm shims still on PATH");

        if (!WindowsFacts.Bool(code, "nativeBinOnPath"))
            return (false, "native bin directory is not on the persisted user PATH");

        var resolution = WindowsFacts.Arr(code, "resolution")
            .Select(r => WindowsFacts.Str(r, "path"))
            .Where(p => p.Length > 0)
            .ToList();

        if (resolution.Count == 0) return (false, "claude not resolvable on PATH");
        var first = resolution[0];
        if (!first.Equals(native, StringComparison.OrdinalIgnoreCase))
            return (false, "PATH resolves to a non-native launcher first");

        return (true, "resolves to native executable");
    }
}
