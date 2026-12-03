using Aeg.Core.Apps;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW67Resume()
    {
        var config = Config(pipe: "pipe", port: 7901);
        var session = Guid.Parse("5b5dfcc1-608f-4553-8617-8f2e4a5f92ee");
        const string project = @"C:\Synthetic";
        var native = AppLauncher.NativeCodePath(@"C:\Users\Example");
        const string agentViewGuard = "set \"CLAUDE_CODE_DISABLE_AGENT_VIEW=1\"";
        var resume = AppLauncher.BuildCodeConsoleStartInfo(config, native, project, session);
        var fresh = AppLauncher.BuildCodeConsoleStartInfo(config, native, project, sessionId: null);

        // 只驱动启动判定，不枚举本机进程、不启动 CLI。
        Check("W67 resume blocks a possible live CLI or unavailable check; regular quick launch is unchanged",
            !AppLauncher.CanStartCodeSession(session, native, name => name.Equals("claude", StringComparison.OrdinalIgnoreCase))
            && !AppLauncher.CanStartCodeSession(session, native, _ => throw new InvalidOperationException())
            && !AppLauncher.CanStartCodeSession(session, @"C:\Synthetic\ApprovedName.exe", name => name == "claude")
            && AppLauncher.CanStartCodeSession(session, native, _ => false)
            && AppLauncher.CanStartCodeSession(null, native, _ => throw new InvalidOperationException())
            && resume.Arguments.Contains(agentViewGuard, StringComparison.Ordinal)
            && !fresh.Arguments.Contains(agentViewGuard, StringComparison.Ordinal));
    }
}
