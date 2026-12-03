using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Win;

namespace Aeg.Cli;

/// <summary>
/// Shared helpers for the CLI: one OS fact collection per invocation, plus audit logging.
/// Nothing here changes system state.
/// </summary>
internal static class Discovery
{
    private static string? _pipeName;
    private static bool _pipeProbed;

    public static JsonDocument CollectFacts()
    {
        using var doc = WindowsFacts.Collect();
        // Clone so the returned document outlives the source reader.
        return JsonDocument.Parse(doc.RootElement.GetRawText());
    }

    /// <summary>
    /// Finds the Mihomo controller pipe without assuming Clash Verge's default name.
    /// Reported only as a name, never as a path.
    /// </summary>
    public static string? PipeName
    {
        get
        {
            if (_pipeProbed) return _pipeName;
            _pipeProbed = true;

            try
            {
                const string script = """
$ErrorActionPreference = 'SilentlyContinue'
$candidates = @('verge-mihomo', 'mihomo', 'clash-verge', 'clash')
$found = @()
foreach ($c in $candidates) {
    if (Test-Path "\\.\pipe\$c") { $found += $c }
}
$found -join ','
""";
                var result = ShellRunner.RunPowerShell(script, null, 15000);
                var first = result.StdOut.Trim().Split(',', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                _pipeName = string.IsNullOrWhiteSpace(first) ? null : first.Trim();
            }
            catch { _pipeName = null; }

            return _pipeName;
        }
    }

    public static void LogAudit(string @event, IEnumerable<CheckResult> results)
    {
        try
        {
            var log = new AuditLog(AuditLog.UserDataDir());
            log.WriteRaw(@event, results.Select(r => new KeyValuePair<string, object?>(
                r.Id, $"{r.Status}:{r.Detail}")));
        }
        catch
        {
            // Audit logging must never break a read-only audit run.
        }
    }

    public static void LogAudit(string @event, object payload)
    {
        try
        {
            var log = new AuditLog(AuditLog.UserDataDir());
            log.WriteRaw(@event, new[] { new KeyValuePair<string, object?>("payload", payload) });
        }
        catch { }
    }
}
