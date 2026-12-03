using Aeg.Core.Apps;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW64Launch()
    {
        const string project = @"C:\Synthetic project %PLACEHOLDER% & notes";
        var session = Guid.Parse("871b6845-161f-48b6-843b-7e36de2548cb");
        var exe = AppLauncher.NativeCodePath(@"C:\Users\Example");
        var config = Config(pipe: "pipe", port: 7901);
        var launch = AppLauncher.BuildCodeConsoleStartInfo(config, exe, project, session);

        // 即便项目目录含 shell 特殊字符，也只作为结构化目录传递。
        Check("W64 resume passes a separate working directory and keeps the protected launcher",
            launch.FileName == AppLauncher.CmdExe && launch.WorkingDirectory == project
            && !launch.Arguments.Contains(project, StringComparison.Ordinal)
            && launch.Arguments.StartsWith("/d /v:off /k ", StringComparison.Ordinal)
            && launch.Arguments.Contains("set \"HTTPS_PROXY=http://127.0.0.1:7901\"", StringComparison.Ordinal)
            && launch.Arguments.EndsWith($"\"{exe}\" --resume {session:D}", StringComparison.Ordinal)
            && AppLauncher.LocalCodeProjectDirectory(@"C:relative") is null
            && AppLauncher.LocalCodeProjectDirectory(@"\\server\share\project") is null
            && AppLauncher.LocalCodeProjectDirectory(@"\\?\C:\project") is null);
    }
}
