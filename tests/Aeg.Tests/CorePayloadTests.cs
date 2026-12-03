using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestCorePayload()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-core-payload-" + Guid.NewGuid().ToString("N"));
        var coreDir = Path.Combine(root, "core");
        Directory.CreateDirectory(coreDir);
        try
        {
            var coreFile = Path.Combine(coreDir, "mihomo.exe");
            var licenseFile = Path.Combine(coreDir, InstallRules.LicenseFileName);
            var sourceFile = Path.Combine(coreDir, InstallRules.SourceDescriptionFileName);
            File.WriteAllText(coreFile, "fixture-core");
            var hash = CoreRelease.Hash(coreFile);
            var expected = new CoreReleaseInfo("fixture", "windows-x64", "mihomo.exe", hash,
                "https://example.invalid/source.tar.gz", "deadbeef");
            File.WriteAllText(licenseFile, InstallRules.LicenseText());
            File.WriteAllText(sourceFile, InstallRules.SourceDescription(expected));
            bool ValidWith(CoreReleaseInfo e)
            {
                try { InstallRules.ValidateCorePayload(root, e); return true; }
                catch (InvalidDataException) { return false; }
            }

            Check("core payload valid", ValidWith(expected));
            Check("core payload source description covers version, arch, sha and source",
                InstallRules.SourceDescription(expected).Contains("mihomo fixture (windows-x64)")
                && InstallRules.SourceDescription(expected).Contains(hash.ToLowerInvariant())
                && InstallRules.SourceDescription(expected).Contains("https://example.invalid/source.tar.gz")
                && InstallRules.SourceDescription(expected).Contains("deadbeef"));
            Check("core payload source description deterministic",
                InstallRules.SourceDescription(expected) == InstallRules.SourceDescription(expected));

            File.WriteAllText(coreFile, "tampered-core");
            Check("core payload tampered core rejected", !ValidWith(expected));
            File.WriteAllText(coreFile, "fixture-core");

            File.Delete(licenseFile);
            Check("core payload missing license rejected", !ValidWith(expected));
            File.WriteAllText(licenseFile, "not the GPL");
            Check("core payload tampered license rejected", !ValidWith(expected));
            File.WriteAllText(licenseFile, InstallRules.LicenseText());

            File.Delete(sourceFile);
            Check("core payload missing source description rejected", !ValidWith(expected));
            File.WriteAllText(sourceFile, "wrong source");
            Check("core payload tampered source description rejected", !ValidWith(expected));
            File.WriteAllText(sourceFile, InstallRules.SourceDescription(expected));

            Check("core payload invalid sha placeholder rejected", !ValidWith(expected with { Sha256 = "TODO" }));
            Check("core payload traversal file name rejected", !ValidWith(expected with { FileName = "..\\evil.exe" }));
        }
        finally { Directory.Delete(root, true); }
    }
}
