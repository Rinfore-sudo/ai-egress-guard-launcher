using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using Aeg.Core.Clash;
using Aeg.Core.Win;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestCoreIdentity()
    {
        using var current = Process.GetCurrentProcess();
        var exe = current.MainModule!.FileName!;
        using var stream = File.OpenRead(exe);
        var identity = new CoreIdentity(current.Id, current.StartTime.ToUniversalTime().Ticks, exe,
            Convert.ToHexString(SHA256.HashData(stream)), "aeg-identity-" + Guid.NewGuid().ToString("N"));
        Check("B3 identity actual hash matches", PipeIdentity.ProcessMatches(identity));
        var bad = new[] { identity with { Pid = int.MaxValue }, identity with { StartTimeUtcTicks = identity.StartTimeUtcTicks - 1 },
            identity with { ExePath = exe + ".foreign" }, identity with { Sha256 = new string('0', 64) } };
        foreach (var (value, index) in bad.Select((v, i) => (v, i)))
        {
            Check("B3 identity mismatch " + index, !PipeIdentity.Matches(value, identity) && !PipeIdentity.ProcessMatches(value));
        }
        Check("B3 identity pipe name matters", !PipeIdentity.Matches(identity with { PipeName = "other" }, identity));
        using var server = new NamedPipeServerStream(identity.PipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        var wait = server.WaitForConnectionAsync();
        using var client = new NamedPipeClientStream(".", identity.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        client.Connect(2000); wait.GetAwaiter().GetResult();
        Check("B3 pipe verifies server identity before requests", PipeIdentity.Verify(client, identity));
        foreach (var (value, index) in bad.Select((v, i) => (v, i)))
            Check("B3 pipe denies identity mismatch " + index, !PipeIdentity.Verify(client, value));
        Check("B3 PID reuse rejected", !PipeIdentity.Verify(client, identity with { StartTimeUtcTicks = identity.StartTimeUtcTicks + 1 }));
        var assignments = 0;
        Check("B3 failed Job assignment refuses adoption", CoreHost.AdoptTrusted(identity, _ => { assignments++; return null; }) is null && assignments == 1);
        Check("B3 untrusted process never reaches Job assignment", CoreHost.AdoptTrusted(bad[1], _ => { assignments++; return null; }) is null && assignments == 1);
    }
}
