namespace Aeg.Core.Install;

internal interface ICoreBackupDirectories
{
    bool Exists(string path);
    IReadOnlyList<(string Path, DateTime Written)> Children(string path);
    void Delete(string path);
}

// All recursive deletes are bounded to core and reject links in both the
// ancestry and the entire subtree before touching any member.
internal sealed class CoreBackupDirectories(string dataDir) : ICoreBackupDirectories
{
    public bool Exists(string path)
    {
        RejectAncestors(dataDir, path);
        return Directory.Exists(path);
    }

    public IReadOnlyList<(string Path, DateTime Written)> Children(string path)
    {
        RejectAncestors(dataDir, path);
        if (!Directory.Exists(path)) return [];
        return Directory.EnumerateDirectories(path)
            .Where(p => Guid.TryParseExact(System.IO.Path.GetFileName(p), "N", out _))
            .Select(p => (p, Directory.GetLastWriteTimeUtc(p))).ToArray();
    }

    public void Delete(string path)
    {
        ValidateTree(dataDir, path);
        if (Directory.Exists(path)) Directory.Delete(path, true);
    }

    private static void RejectAncestors(string dataDir, string path)
    {
        var core = System.IO.Path.Combine(System.IO.Path.GetFullPath(dataDir), "core");
        var full = System.IO.Path.GetFullPath(path);
        if (!full.StartsWith(core + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            || full.IndexOf(':', 3) >= 0) throw new IOException("Backup path outside core");
        for (var part = full; part is not null; part = System.IO.Path.GetDirectoryName(part))
            RejectLink(part);
    }

    private static void RejectLink(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Backup path contains a reparse point");
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
    }

    internal static void ValidateTree(string dataDir, string path)
    {
        RejectAncestors(dataDir, path);
        if (!Directory.Exists(path)) return;
        var pending = new Stack<string>(); pending.Push(path);
        while (pending.TryPop(out var directory))
            foreach (var child in Directory.EnumerateFileSystemEntries(directory))
            {
                RejectLink(child);
                if (Directory.Exists(child)) pending.Push(child);
            }
    }
}
