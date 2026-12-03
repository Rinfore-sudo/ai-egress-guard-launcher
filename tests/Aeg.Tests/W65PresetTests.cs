using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core.Apps;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW65Presets()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-w65-presets-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var config = Directory.CreateDirectory(Path.Combine(root, "claude")).FullName;
            var shelf = Path.Combine(root, "preset-data");
            var path = Path.Combine(config, "CLAUDE.md");
            var selected = config;
            var presets = new ClaudeInstructionPresets(() => selected, shelf);
            const string one = "fixture-only instruction 8641";
            const string two = "fixture-only instruction 3129";
            var oneBytes = Encoding.UTF8.GetBytes(one + "\r\n");
            File.WriteAllBytes(path, oneBytes);
            var first = presets.SaveCurrent("方案一");
            File.WriteAllText(path, two);
            var second = presets.SaveCurrent("方案二");
            var view = presets.Read();
            Check("W65 preset saves only private encrypted content and shows metadata", first.Ok && second.Ok && view.Items.Count == 2 &&
                !JsonSerializer.Serialize(view).Contains(one, StringComparison.Ordinal) &&
                ProtectedShelfContains(Path.Combine(shelf, "presets.dat"), oneBytes));
            if (view.Items.Count != 2) return;
            var oneId = view.Items.Single(p => p.Name == "方案一").Id;
            var twoId = view.Items.Single(p => p.Name == "方案二").Id;

            var apply = presets.Apply(oneId);
            ClaudeInstructionPresetResult locked;
            using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                locked = presets.Apply(twoId);
            var unchanged = File.ReadAllBytes(path).AsSpan().SequenceEqual(oneBytes);
            var restoresPrevious = presets.Read().CanRestore && presets.Restore().Ok && File.ReadAllText(path) == two;
            Check("W65 failed change cannot destroy the previous encrypted backup", apply.Ok && !locked.Ok && unchanged && restoresPrevious);

            File.Delete(path);
            var creates = presets.Apply(oneId).Ok && File.ReadAllBytes(path).AsSpan().SequenceEqual(oneBytes);
            selected = Directory.CreateDirectory(Path.Combine(root, "another-config")).FullName;
            var otherDirBlocked = !presets.Read().CanRestore && !presets.Restore().Ok && !File.Exists(Path.Combine(selected, "CLAUDE.md"));
            selected = config;
            File.WriteAllText(path, "external change");
            var editBlocked = !presets.Read().CanRestore && !presets.Restore().Ok && File.ReadAllText(path) == "external change";
            File.WriteAllBytes(path, oneBytes);
            var restoresAbsence = presets.Restore().Ok && !File.Exists(path);
            var reverses = presets.Read().CanRestore && presets.Restore().Ok && File.ReadAllBytes(path).AsSpan().SequenceEqual(oneBytes);
            Check("W65 restore rejects a changed target and can restore original absence reversibly",
                creates && otherDirBlocked && editBlocked && restoresAbsence && reverses && !presets.Apply("../CLAUDE.md").Ok);
        }
        finally { try { Directory.Delete(root, recursive: true); } catch { } }
    }

    private static bool ProtectedShelfContains(string path, byte[] expected)
    {
        var raw = File.ReadAllBytes(path);
        var encoded = Convert.ToBase64String(expected);
        return !Encoding.UTF8.GetString(raw).Contains(encoded, StringComparison.Ordinal)
            && Encoding.UTF8.GetString(ProtectedData.Unprotect(raw, null, DataProtectionScope.CurrentUser))
                .Contains(encoded, StringComparison.Ordinal);
    }
}
