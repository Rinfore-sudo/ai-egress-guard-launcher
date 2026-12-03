using System.Text.Json;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestBuiltinUpgrade()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-upgrade-" + Guid.NewGuid().ToString("N"));
        var app = InstallRules.App(root);
        Directory.CreateDirectory(app);
        var data = Path.Combine(root, "user-data");
        Directory.CreateDirectory(data);
        var guardConfig = Path.Combine(data, "guard.config.json");
        File.WriteAllText(guardConfig, "{\"clash\":{\"mode\":\"verge\"}}");
        var guardBefore = File.ReadAllBytes(guardConfig);
        try
        {
            var core1 = StageCore(root, "1.0.0", "core-v1");
            InstallRules.Validate(core1.Dir, core1.Manifest);
            InstallRules.ValidateCorePayload(core1.Dir, core1.Expected);
            VersionSwitch.Commit(root, "1.0.0", core1.Dir, () => { });
            Check("upgrade initial install committed",
                File.ReadAllText(Path.Combine(app, "1.0.0", "core", "mihomo.exe")) == "core-v1"
                && File.ReadAllText(Path.Combine(app, "current.txt")) == "1.0.0");

            var core2 = StageCore(root, "2.0.0", "core-v2");
            InstallRules.Validate(core2.Dir, core2.Manifest);
            InstallRules.ValidateCorePayload(core2.Dir, core2.Expected);
            VersionSwitch.Commit(root, "2.0.0", core2.Dir, () => { });
            Check("upgrade keeps previous generation",
                File.ReadAllText(Path.Combine(app, "2.0.0", "core", "mihomo.exe")) == "core-v2"
                && File.ReadAllText(Path.Combine(app, "1.0.0", "core", "mihomo.exe")) == "core-v1"
                && File.ReadAllText(Path.Combine(app, "current.txt")) == "2.0.0");

            var installed1 = CoreRelease.InstallCopy(Path.Combine(app, "1.0.0", "core", "mihomo.exe"), data, core1.Hash);
            var installed2 = CoreRelease.InstallCopy(Path.Combine(app, "2.0.0", "core", "mihomo.exe"), data, core2.Hash);
            Check("upgrade core copies are content-addressed and both verify",
                installed1 != installed2 && CoreRelease.Verify(installed1, core1.Expected) && CoreRelease.Verify(installed2, core2.Expected));

            var core3 = StageCore(root, "3.0.0", "core-v3");
            var commitFailed = false;
            try { VersionSwitch.Commit(root, "3.0.0", core3.Dir, () => throw new IOException("boom")); }
            catch (IOException) { commitFailed = true; }
            Check("upgrade failed commit restores previous binary and config",
                commitFailed && File.ReadAllText(Path.Combine(app, "2.0.0", "core", "mihomo.exe")) == "core-v2"
                && File.ReadAllText(Path.Combine(app, "current.txt")) == "2.0.0"
                && !Directory.Exists(Path.Combine(app, "3.0.0"))
                && Directory.GetDirectories(app, "*.old-*").Length == 0);

            var badCore = StageCore(root, "4.0.0", "core-v4");
            File.WriteAllText(Path.Combine(badCore.Dir, "core", "mihomo.exe"), "tampered");
            var rejected = false;
            try { InstallRules.ValidateCorePayload(badCore.Dir, badCore.Expected); }
            catch (InvalidDataException) { rejected = true; }
            Check("upgrade tampered core payload rejected before commit", rejected && !Directory.Exists(Path.Combine(app, "4.0.0")));

            Check("upgrade leaves a verge guard config byte-for-byte unchanged",
                File.ReadAllBytes(guardConfig).SequenceEqual(guardBefore)
                && !File.Exists(Path.Combine(data, "core", "config.yaml"))
                && !File.Exists(Path.Combine(data, "core", "identity.json")));

            var traversalDir = Path.Combine(root, "traversal");
            Directory.CreateDirectory(traversalDir);
            var traversal = new PayloadManifest("9.9.9", new[] { new PayloadFile("../evil.exe", new string('0', 64)) });
            var traversalRejected = false;
            try { InstallRules.Validate(traversalDir, traversal); }
            catch (InvalidDataException) { traversalRejected = true; }
            Check("upgrade manifest path traversal rejected", traversalRejected);
        }
        finally { Directory.Delete(root, true); }
    }

    private static (string Dir, PayloadManifest Manifest, CoreReleaseInfo Expected, string Hash) StageCore(
        string root, string version, string coreContent)
    {
        var dir = Path.Combine(root, "stage-" + version + "-" + Guid.NewGuid().ToString("N"));
        var coreDir = Path.Combine(dir, "core");
        Directory.CreateDirectory(coreDir);
        var coreFile = Path.Combine(coreDir, "mihomo.exe");
        File.WriteAllText(coreFile, coreContent);
        var hash = CoreRelease.Hash(coreFile);
        var expected = new CoreReleaseInfo("fixture", "windows-x64", "mihomo.exe", hash,
            "https://example.invalid/source.tar.gz", "deadbeef");
        File.WriteAllText(Path.Combine(coreDir, InstallRules.LicenseFileName), InstallRules.LicenseText());
        File.WriteAllText(Path.Combine(coreDir, InstallRules.SourceDescriptionFileName), InstallRules.SourceDescription(expected));
        var manifest = InstallRules.CreateManifest(dir, version);
        File.WriteAllText(Path.Combine(dir, "manifest.json"), JsonSerializer.Serialize(manifest));
        return (dir, InstallRules.ReadManifest(dir), expected, hash);
    }
}
