namespace Aeg.Core.Monitor;

/// <summary>
/// RT-17's memory of the dedicated browser's policies.json (W44). The file is pinned to a hash taken when
/// the monitor starts; a change while the browser runs is tampering. Aegis's own rewrites (keep login,
/// Firefox welcome dialog, outdated settings, one-click repair) must be accepted the moment they are
/// written: 1.0.0 on the author's machine rewrote the file at the first web launch, started the browser
/// four seconds later, and the next round isolated Claude for its own write.
/// </summary>
public sealed class BrowserPolicyBaseline
{
    private readonly object _gate = new();
    private string? _hash;

    public BrowserPolicyBaseline(string? initial) => _hash = initial;

    public string? Current { get { lock (_gate) return _hash; } }

    /// <summary>Only for a file Aegis itself has just written.</summary>
    public void Accept(string? hash) { lock (_gate) _hash = hash; }

    /// <param name="installed">Is the dedicated browser installed at all.</param>
    /// <param name="now">Hash of the file on disk now; null when it is gone.</param>
    /// <param name="running">Is the dedicated browser running.</param>
    /// <param name="matchesGenerated">Is the file exactly what this build would write for the current settings.</param>
    public InvariantResult Evaluate(bool installed, string? now, Func<bool> running, Func<bool> matchesGenerated)
    {
        if (!installed) return new("RT-17", true, "browser not installed", false);
        if (now is null) return new("RT-17", false, "browser policies.json removed", true);
        lock (_gate)
        {
            if (_hash is null)
            {
                _hash = now;
                return new("RT-17", true, "browser policies baseline recorded", false);
            }
            if (now == _hash) return new("RT-17", true, "browser policies unchanged", false);
        }

        // "一键修复" rewriting the file back to the generated content is not tampering. The fix
        // refuses to run while the browser is open, so a running browser here means something
        // else changed the file.
        if (!running() && matchesGenerated())
        {
            lock (_gate) _hash = now;
            return new("RT-17", true, "browser policies restored to the generated content", false);
        }
        // Our own write may have been accepted while this round was reading the file.
        lock (_gate) if (now == _hash) return new("RT-17", true, "browser policies unchanged", false);
        return new("RT-17", false, "browser policies.json changed during the session", true);
    }
}
