using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Microsoft.Win32.SafeHandles;

namespace Aeg.Tests;

internal static partial class Program
{
    // Real disposable files and directory deletion; only runtime/OS actions are simulated.
    private sealed class W30bFiles : IFinalizeFiles
    {
        private readonly FinalizeFiles _disk = new();
        public bool Exists(string path) => _disk.Exists(path);
        public byte[] Read(string path) => _disk.Read(path);
        public void Write(string path, byte[] bytes) => _disk.Write(path, bytes);
        public void Delete(string path) => _disk.Delete(path);
    }
    private sealed class W30bScope(Action release) : IDisposable
    {
        public void Dispose() => release();
    }
    private sealed class W30bDirectories(W30bFixture fixture) : ICoreBackupDirectories
    {
        private readonly CoreBackupDirectories _disk = new(fixture.Data);
        internal string? FailDelete;
        private void Locked() { if (!fixture.Held) throw new InvalidOperationException("Cleanup without ChangeLock"); }
        public bool Exists(string path) { Locked(); return _disk.Exists(path); }
        public IReadOnlyList<(string Path, DateTime Written)> Children(string path) { Locked(); return _disk.Children(path); }
        public void Delete(string path)
        {
            Locked();
            if (path == FailDelete) throw new IOException("Busy fixture");
            _disk.Delete(path);
        }
    }
    private sealed class W30bFixture : IDisposable
    {
        private readonly TransactionFixture _seed = new();
        internal string Data => _seed.Data;
        internal GuardConfig Config => _seed.Config;
        internal BuiltinPaths Paths => _seed.Paths;
        internal string Transactions => Path.Combine(Data, "core", "transactions");
        internal string Generations => Path.Combine(Data, "core", "generations");
        internal string Good => Path.Combine(Data, "core", "good-generation.json");
        internal readonly W30bFiles Files = new();
        internal readonly W30bDirectories Directories;
        internal bool Held, LockOk = true, StopOk = true;
        internal W30bFixture()
        {
            foreach (var pair in _seed.Files.Data) Files.Write(pair.Key, pair.Value);
            Directories = new(this);
        }
        internal BuiltinTransaction Transaction(Action<string>? checkpoint = null, bool cleanup = true) => new(Files, _seed.Runtime, Data,
            _ => HostResult.Success(), _ => StopOk ? HostResult.Success() : HostResult.Failure("stop"),
            () => _seed.Source, () =>
            {
                if (!LockOk) return null;
                if (Held) throw new InvalidOperationException("Nested fixture lock");
                Held = true; return new W30bScope(() => Held = false);
            }, () => new FinalizeScope(), checkpoint, cleanup ? Directories : null);
        internal HostResult Apply(Action<string>? checkpoint = null) => Transaction(checkpoint).Apply(Config, null, null, false);
        internal string Current() => JsonDocument.Parse(Files.Read(Good)).RootElement.GetProperty("Id").GetString()!;
        internal string Old(string root, int age = 1)
        {
            var path = Path.Combine(root, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(path); File.WriteAllText(Path.Combine(path, "5.snapshot"), "old binary");
            Directory.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddDays(-age)); return path;
        }
        internal string[] Dirs(string root) => Directory.Exists(root) ? Directory.GetDirectories(root) : [];
        public void Dispose() { if (Directory.Exists(Data)) Directory.Delete(Data, true); }
    }

    private static void TestW30b()
    {
        using (var f = new W30bFixture())
        {
            var applied = true;
            for (var i = 0; i < 5; i++) applied &= f.Apply().Ok;
            var generations = f.Dirs(f.Generations);
            Check("w30b five applies remove transactions and retain current plus one generation", applied
                && f.Dirs(f.Transactions).Length == 0 && generations.Length == 2
                && generations.Contains(Path.Combine(f.Generations, f.Current())));
            var guard = f.Files.Read(f.Config.Path); var exe = f.Files.Read(f.Paths.Exe);
            f.Files.Write(f.Config.Path, JsonSerializer.SerializeToUtf8Bytes(new GuardConfig(), GuardConfig.JsonOptions));
            f.Files.Write(f.Paths.Exe, [99]);
            Check("w30b rollback after cleanup restores current generation", f.Transaction().Rollback(f.Config).Ok
                && f.Files.Read(f.Config.Path).SequenceEqual(guard) && f.Files.Read(f.Paths.Exe).SequenceEqual(exe)
                && f.Dirs(f.Transactions).Length == 0);
        }
        using (var f = new W30bFixture())
        {
            f.Apply(); var oldCurrent = f.Current();
            var result = f.Apply(point =>
            {
                if (point == "after-Applied") { f.StopOk = false; throw new IOException("Interrupted"); }
            });
            var active = JsonDocument.Parse(f.Files.Read(f.Paths.Transaction)).RootElement.GetProperty("Id").GetString()!;
            var orphan = f.Old(f.Transactions);
            Check("w30b Applied interruption leaves journal and snapshots", !result.Ok
                && File.Exists(Path.Combine(f.Transactions, active, "7.snapshot")));
            f.Transaction().Recover(f.Config);
            Check("w30b cleanup preserves active Applied journal directory", Directory.Exists(Path.Combine(f.Transactions, active))
                && !Directory.Exists(orphan) && f.Files.Exists(f.Paths.Transaction));
            f.StopOk = true;
            Check("w30b successful recovery removes snapshots and restores generation", f.Transaction().Recover(f.Config).Ok
                && !f.Files.Exists(f.Paths.Transaction) && f.Dirs(f.Transactions).Length == 0 && f.Current() == oldCurrent);
        }
        foreach (var marker in new[] { "{bad", "{}", "bad-phase" })
        using (var f = new W30bFixture())
        {
            f.Apply(); f.Old(f.Transactions); f.Old(f.Transactions);
            var bytes = marker == "bad-phase" ? JsonSerializer.SerializeToUtf8Bytes(new { Id = Guid.NewGuid().ToString("N"), Phase = "Unknown", Present = new bool[8] }) : Encoding.UTF8.GetBytes(marker);
            f.Files.Write(f.Paths.Transaction, bytes);
            Check("w30b corrupt journal preserves every transaction " + marker, !f.Transaction().Recover(f.Config).Ok
                && f.Dirs(f.Transactions).Length == 2);
        }
        foreach (var marker in new[] { "{bad", "{}", "missing-directory", "absent" })
        using (var f = new W30bFixture())
        {
            f.Apply(); f.Old(f.Generations); f.Old(f.Generations);
            if (marker == "absent") f.Files.Delete(f.Good);
            else f.Files.Write(f.Good, marker == "missing-directory"
                ? JsonSerializer.SerializeToUtf8Bytes(new { Id = Guid.NewGuid().ToString("N"), Phase = "Committed", Present = new bool[7] })
                : Encoding.UTF8.GetBytes(marker));
            Check("w30b invalid generation marker preserves all generations " + marker, f.Transaction().Recover(f.Config).Ok
                && f.Dirs(f.Generations).Length == 3);
        }
        using (var f = new W30bFixture())
        {
            f.Apply();
            for (var i = 0; i < 20; i++) f.Old(f.Transactions);
            for (var i = 0; i < 10; i++) f.Old(f.Generations, i + 1);
            var newestBackup = f.Dirs(f.Generations).Where(p => Path.GetFileName(p) != f.Current()).OrderByDescending(Directory.GetLastWriteTimeUtc).First();
            f.LockOk = false;
            Check("w30b no ChangeLock means no cleanup", !f.Transaction().Recover(f.Config).Ok
                && f.Dirs(f.Transactions).Length == 20 && f.Dirs(f.Generations).Length == 11);
            f.LockOk = true;
            Check("w30b startup Recover clears 20 transactions and 10 stale generations", f.Transaction().Recover(f.Config).Ok
                && f.Dirs(f.Transactions).Length == 0 && f.Dirs(f.Generations).Length == 2
                && Directory.Exists(newestBackup) && Directory.Exists(Path.Combine(f.Generations, f.Current())));
        }
        using (var f = new W30bFixture())
        {
            // VM 0.19.21: core/staging/<guid>/config.yaml accumulated once per Prepare.
            f.Apply();
            var staging = Path.Combine(f.Data, "core", "staging");
            var stale = Enumerable.Range(0, 5).Select(i => f.Old(staging, 2 + i)).ToArray();
            var fresh = f.Old(staging, 0);
            Directory.SetLastWriteTimeUtc(fresh, DateTime.UtcNow);
            var foreign = Path.Combine(staging, "keep-me"); Directory.CreateDirectory(foreign);
            Directory.SetLastWriteTimeUtc(foreign, DateTime.UtcNow.AddDays(-5));
            Check("w30b startup cleanup removes stale staging but keeps fresh and non-GUID", f.Transaction().Recover(f.Config).Ok
                && stale.All(p => !Directory.Exists(p)) && Directory.Exists(fresh) && Directory.Exists(foreign));
        }
        using (var f = new W30bFixture())
        {
            f.Apply(); var orphan = f.Old(f.Transactions);
            Check("w30b injected files never trigger real directory deletion by default", f.Transaction(cleanup: false).Recover(f.Config).Ok && Directory.Exists(orphan));
            f.Directories.FailDelete = orphan;
            Check("w30b busy backup only logs and does not fail transaction", f.Apply().Ok && Directory.Exists(orphan)
                && File.Exists(Path.Combine(f.Data, "core-cleanup.log")));
            f.Directories.FailDelete = null;
            Check("w30b later startup retries failed deletion", f.Transaction().Recover(f.Config).Ok && !Directory.Exists(orphan));
        }
        TestW30bLinks();
        TestW30bCommitRecovery();
        TestW30bUninstall();
    }

    private static void TestW30bCommitRecovery()
    {
        using var f = new W30bFixture();
        f.Apply(); var previous = f.Current();
        f.Old(f.Generations); var newest = f.Old(f.Generations);
        Directory.SetLastWriteTimeUtc(newest, DateTime.UtcNow.AddDays(1));
        // Saving a generation must retain the previous journal-referenced generation
        // until a durable commit, even if another directory has a newer timestamp.
        var retained = false;
        var result = f.Apply(point =>
        {
            if (point == "before-Committed")
            {
                retained = Directory.Exists(Path.Combine(f.Generations, previous));
                throw new IOException("Before commit");
            }
        });
        Check("w30b precommit cleanup retains generation needed by recovery", !result.Ok && retained && f.Current() == previous
            && f.Transaction().Rollback(f.Config).Ok);
        result = f.Apply(point => { if (point == "after-Committed") throw new IOException("Committed crash"); });
        Check("w30b Committed recovery cleans journal directory without undoing commit", result.Ok
            && !f.Files.Exists(f.Paths.Transaction) && f.Dirs(f.Transactions).Length == 0 && f.Dirs(f.Generations).Length == 2);
        using var startup = new W30bFixture(); startup.Apply();
        startup.Old(startup.Transactions);
        Check("w30b RecoverAndStart startup path cleans old directories", startup.Transaction().RecoverAndStart(startup.Config).Ok
            && startup.Dirs(startup.Transactions).Length == 0);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
    private static extern SafeFileHandle W30bOpen(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "DeviceIoControl")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool W30bIo(SafeFileHandle handle, uint code, byte[] input, int size, IntPtr output, int outputSize, out int returned, IntPtr overlapped);
    private static void W30bJunction(string link, string target)
    {
        Directory.CreateDirectory(link);
        var substitute = Encoding.Unicode.GetBytes(@"\??\" + Path.GetFullPath(target));
        var print = Encoding.Unicode.GetBytes(Path.GetFullPath(target));
        using var buffer = new MemoryStream(); using var writer = new BinaryWriter(buffer);
        writer.Write(0xa0000003u); writer.Write((ushort)(12 + substitute.Length + print.Length)); writer.Write((ushort)0);
        writer.Write((ushort)0); writer.Write((ushort)substitute.Length); writer.Write((ushort)(substitute.Length + 2)); writer.Write((ushort)print.Length);
        writer.Write(substitute); writer.Write((ushort)0); writer.Write(print); writer.Write((ushort)0);
        using var handle = W30bOpen(link, 0x40000000, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        var bytes = buffer.ToArray();
        if (handle.IsInvalid || !W30bIo(handle, 0x000900a4, bytes, bytes.Length, IntPtr.Zero, 0, out _, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    private static void TestW30bLinks()
    {
        using var f = new W30bFixture(); f.Apply();
        var foreign = Path.Combine(f.Transactions, "keep-non-guid"); Directory.CreateDirectory(foreign);
        var outside = Path.Combine(f.Data, "outside"); Directory.CreateDirectory(outside);
        var sentinel = Path.Combine(outside, "sentinel"); File.WriteAllText(sentinel, "keep");
        var link = Path.Combine(f.Transactions, Guid.NewGuid().ToString("N"));
        var parent = f.Old(f.Transactions); var childLink = Path.Combine(parent, "nested-link");
        W30bJunction(link, outside); W30bJunction(childLink, outside);
        try
        {
            Check("w30b non-GUID reparse directory and linked descendant are retained", f.Transaction().Recover(f.Config).Ok
                && Directory.Exists(foreign) && Directory.Exists(link) && Directory.Exists(parent) && File.Exists(sentinel));
            var storage = new CoreBackupDirectories(f.Data);
            var rejected = false;
            try { storage.Delete(Path.Combine(link, "missing")); } catch (IOException) { rejected = true; }
            Check("w30b linked ancestor refuses deletion", rejected && File.Exists(sentinel));
        }
        finally { Directory.Delete(link); Directory.Delete(childLink); }
        var realTransactions = Path.Combine(f.Data, "real-transactions");
        Directory.Move(f.Transactions, realTransactions); W30bJunction(f.Transactions, realTransactions);
        try
        {
            var old = f.Old(realTransactions);
            Check("w30b linked transactions root is never traversed for cleanup", f.Transaction().Recover(f.Config).Ok && Directory.Exists(old));
        }
        finally { Directory.Delete(f.Transactions); }
    }

    private static void TestW30bUninstall()
    {
        foreach (var legacy in new[] { false, true })
        using (var f = new W30bFixture())
        {
            f.Apply(); f.Old(f.Transactions); f.Old(f.Generations);
            BuiltinInstallManifest.Write(f.Data, "fixture", new string('a', 64));
            var manifest = BuiltinInstallManifest.Read(f.Data);
            Check("w30b manifest excludes transaction and generation snapshots " + legacy,
                !manifest.OwnedFiles.Any(p => p.StartsWith(f.Transactions + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
                    || p.StartsWith(f.Generations + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)));
            if (legacy)
            {
                // Exactly 2,000 entries, including old snapshot entries, remain readable.
                var old = manifest.OwnedFiles.Concat(Directory.GetFiles(f.Transactions, "*", SearchOption.AllDirectories))
                    .Concat(Directory.GetFiles(f.Generations, "*", SearchOption.AllDirectories)).ToList();
                while (old.Count < 2000) old.Add(Path.Combine(f.Transactions, Guid.NewGuid().ToString("N"), "5.snapshot"));
                manifest = manifest with { OwnedFiles = old };
                f.Files.Write(BuiltinInstallManifest.FilePath(f.Data), JsonSerializer.SerializeToUtf8Bytes(manifest));
                Check("w30b old 2000 entry manifest is accepted", BuiltinInstallManifest.Read(f.Data).OwnedFiles.Count == 2000);
            }
            var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, [], BuiltinManifest: manifest), "builtin");
            var executor = new UninstallExecutor(f.Config, plan, f.Data, f.Data, "unused", _ => { }) { ConfirmCoreStoppedOverride = () => true };
            var result = executor.Execute(plan.Steps.Single(s => s.Id == "core-files"));
            Check("w30b core-files deletes both backup trees " + legacy, result.Status == UninstallStatus.Success
                && !Directory.Exists(f.Transactions) && !Directory.Exists(f.Generations) && !File.Exists(BuiltinInstallManifest.FilePath(f.Data)));
        }
        foreach (var kind in new[] { "root", "descendant", "ancestor" })
        using (var f = new W30bFixture())
        {
            f.Apply(); BuiltinInstallManifest.Write(f.Data, "fixture", new string('a', 64));
            var manifest = BuiltinInstallManifest.Read(f.Data);
            var target = Path.Combine(f.Data, "outside"); Directory.CreateDirectory(target);
            var sentinel = Path.Combine(target, "sentinel"); File.WriteAllText(sentinel, "keep");
            var link = kind == "root" ? f.Transactions : kind == "ancestor" ? Path.Combine(f.Data, "core")
                : Path.Combine(f.Transactions, Guid.NewGuid().ToString("N"), "nested");
            if (Directory.Exists(link)) Directory.Move(link, Path.Combine(f.Data, "saved-" + kind));
            W30bJunction(link, target);
            try
            {
                var plan = Uninstaller.Plan(new(null, ScriptState.Missing, null, [], BuiltinManifest: manifest), "builtin");
                var executor = new UninstallExecutor(f.Config, plan, f.Data, f.Data, "unused", _ => { }) { ConfirmCoreStoppedOverride = () => true };
                Check("w30b uninstall refuses reparse " + kind, executor.Execute(plan.Steps.Single(s => s.Id == "core-files")).Status == UninstallStatus.Failed
                    && File.Exists(sentinel));
            }
            finally { Directory.Delete(link); }
        }
    }
}
