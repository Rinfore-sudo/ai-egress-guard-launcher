using Aeg.Core.Apps;
using Aeg.Core.Clash;
using Aeg.Core.Win;

namespace Aeg.Core.Accounts;

public sealed class OwnerRules : IOwnerRules
{
    public static IEnumerable<string> Paths(GuardConfig config, IEnumerable<ResolvedApp> apps) => apps
        .Where(a => a.Kind is "claude-desktop" or "claude-code")
        .SelectMany(a => a.Executables)
        .Where(p => config.Accounts is not { DesktopSwap: true, DesktopSwapExperimentsPassed: true } || Standalone(p));
    public static bool Standalone(string path) => !path.Contains("\\Claude-Data\\", StringComparison.OrdinalIgnoreCase) &&
        !path.Contains("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase) &&
        !path.Contains("\\AnthropicClaude\\", StringComparison.OrdinalIgnoreCase);
    private readonly GuardConfig config;
    private readonly BuiltinTransaction transaction;
    private readonly Func<IEnumerable<ResolvedApp>> resolve;
    public OwnerRules(GuardConfig config) : this(config, new BuiltinTransaction(), () =>
    {
        using var facts = WindowsFacts.Facts();
        return ProtectedAppResolver.Resolve(config, facts.RootElement);
    }) { }
    internal OwnerRules(GuardConfig config, BuiltinTransaction transaction, Func<IEnumerable<ResolvedApp>> resolve)
    { this.config = config; this.transaction = transaction; this.resolve = resolve; }
    public bool Apply(bool targetIsOwner)
    {
        try
        {
            var paths = targetIsOwner ? new List<string>() : Paths(config, resolve()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            return transaction.Apply(config, null, null, false, ownerPaths: paths).Ok;
        }
        catch { return false; }
    }
}
