using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Serialization;
using Aeg.Core.Clash;

namespace Aeg.Core.Install;

public sealed class SubscriptionDownload
{
    [JsonIgnore] public string StagedPath { get; }
    [JsonIgnore] public string Sha256 { get; }
    [JsonIgnore] public SubscriptionNodes Nodes { get; }
    [JsonIgnore] public string? ExpectedVersion { get; internal set; }
    internal SubscriptionDownload(string path, string hash, SubscriptionNodes nodes) { StagedPath = path; Sha256 = hash; Nodes = nodes; }
    public override string ToString() => "SubscriptionDownload";
}

internal interface ISubscriptionFiles
{
    void SecureDirectory(string path);
    byte[] Read(string path);
    void WriteNew(string path, byte[] bytes);
    void Replace(string source, string target);
    void Delete(string path);
}

internal sealed class SubscriptionFiles : ISubscriptionFiles
{
    public void SecureDirectory(string path) => SecureDirectoryCore(path, allowAdministrators: false);

    /// <summary>
    /// W54 P0-12: 对数据根目录（含 guard.config.json 与 elevated-log）保留 Administrators 与 SYSTEM 权限，
    /// 避免标准用户通过另一管理员账户 UAC 提权执行 aeg protect/disarm 时触发 Access Denied；
    /// 存放订阅凭据的 core 子目录仍由 SecureDirectory 严格限定仅当前用户。
    /// </summary>
    internal void SecureDataRoot(string path) => SecureDirectoryCore(path, allowAdministrators: true);

    private static void SecureDirectoryCore(string path, bool allowAdministrators)
    {
        var full = Path.GetFullPath(path);
        for (var parent = new DirectoryInfo(full); parent != null; parent = parent.Parent)
            if (parent.Exists && (parent.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        var flags = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl,
            flags, PropagationFlags.None, AccessControlType.Allow));
        if (allowAdministrators)
        {
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, flags, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, flags, PropagationFlags.None, AccessControlType.Allow));
        }
        FileSystemAclExtensions.CreateDirectory(security, full);
        new DirectoryInfo(full).SetAccessControl(security);
    }
    public byte[] Read(string path) => File.ReadAllBytes(path);
    public void WriteNew(string path, byte[] bytes)
    {
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        file.Write(bytes); file.Flush(true);
    }
    public void Replace(string source, string target) => File.Move(source, target, true);
    public void Delete(string path) => File.Delete(path);
}

internal sealed class SubscriptionStore
{
    private readonly ISubscriptionFiles _files;
    private readonly Func<byte[], byte[]> _protect;
    private readonly Func<byte[], byte[]> _unprotect;
    internal SubscriptionStore(ISubscriptionFiles? files = null, Func<byte[], byte[]>? protect = null, Func<byte[], byte[]>? unprotect = null)
    {
        _files = files ?? new SubscriptionFiles();
        _protect = protect ?? (bytes => ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser));
        _unprotect = unprotect ?? (bytes => ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser));
    }
    private static string Core(string dataDir) => Path.Combine(Path.GetFullPath(dataDir), "core");
    internal Uri ReadUri(string dataDir)
    {
        try
        {
            var uri = new Uri(new UTF8Encoding(false, true).GetString(_unprotect(_files.Read(Path.Combine(Core(dataDir), "subscription.dat")))));
            SubscriptionDownloader.ValidateUri(uri); return uri;
        }
        catch (Exception ex) when (SafeFailure(ex)) { throw new InvalidDataException("无法读取已保存的订阅地址，请重新输入"); }
    }
    internal void SaveUri(string dataDir, Uri source)
    {
        SubscriptionDownloader.ValidateUri(source);
        string? temporary = null;
        try
        {
            // Encrypt before any write; a protection failure leaves the old file intact.
            var encrypted = _protect(Encoding.UTF8.GetBytes(source.AbsoluteUri));
            var directory = Core(dataDir); _files.SecureDirectory(directory);
            temporary = Path.Combine(directory, "subscription-" + Guid.NewGuid().ToString("N") + ".tmp");
            _files.WriteNew(temporary, encrypted);
            _files.Replace(temporary, Path.Combine(directory, "subscription.dat"));
        }
        catch (Exception ex) when (SafeFailure(ex)) { throw new InvalidDataException("订阅地址保存失败，原文件已保留"); }
        finally { if (temporary != null) TryDelete(temporary); }
    }
    internal SubscriptionDownload Stage(string dataDir, SubscriptionNodes nodes, CancellationToken token)
    {
        string? path = null;
        try
        {
            token.ThrowIfCancellationRequested();
            var core = Core(dataDir); _files.SecureDirectory(core);
            var staging = Path.Combine(core, "staging"); _files.SecureDirectory(staging);
            var directory = Path.Combine(staging, Guid.NewGuid().ToString("N")); _files.SecureDirectory(directory);
            path = Path.Combine(directory, "subscription.yaml");
            var bytes = Encoding.UTF8.GetBytes(nodes.ToYaml());
            token.ThrowIfCancellationRequested(); _files.WriteNew(path, bytes); token.ThrowIfCancellationRequested();
            return new SubscriptionDownload(path, Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), nodes);
        }
        catch (OperationCanceledException) { if (path != null) TryDelete(path); throw; }
        catch (Exception ex) when (SafeFailure(ex))
        { if (path != null) TryDelete(path); throw new InvalidDataException("订阅暂存失败，原订阅已保留"); }
    }
    private void TryDelete(string path) { try { _files.Delete(path); } catch (Exception ex) when (SafeFailure(ex)) { } }
    private static bool SafeFailure(Exception ex) => ex is IOException or UnauthorizedAccessException or CryptographicException
        or ArgumentException or System.Security.SecurityException or SubscriptionDownloadException or InvalidOperationException;
}

public static class BuiltinSubscription
{
    public static SubscriptionDownload StageSnapshot(GuardConfig config, VergeSnapshot snapshot, CancellationToken token)
    {
        var version = BuiltinTransaction.CurrentVersion(config);
        var download = new SubscriptionStore().Stage(AuditLog.UserDataDir(), snapshot.Nodes, token);
        try
        {
            if (snapshot.SubscriptionUrl is { } uri)
                new SubscriptionFiles().WriteNew(Path.Combine(Path.GetDirectoryName(download.StagedPath)!, "subscription.dat"),
                    ProtectedData.Protect(Encoding.UTF8.GetBytes(uri.AbsoluteUri), null, DataProtectionScope.CurrentUser));
            download.ExpectedVersion = version;
            return download;
        }
        catch { File.Delete(download.StagedPath); throw; }
    }
    // B3 supplies verified owned-process identity through this internal seam. Until
    // that host exists, never grant trust based only on a listening port or config.
    internal static Task<SubscriptionDownload> StageWithAsync(Uri source, string dataDir, SubscriptionDownloader downloader,
        SubscriptionStore store, CancellationToken token) => DownloadAndStageAsync(source, dataDir, downloader, store, token);

    public static Task<SubscriptionDownload> DownloadAsync(Uri source, GuardConfig config, CancellationToken token)
        => StageAsync(source, config, token);
    public static async Task<SubscriptionDownload> StageAsync(Uri source, GuardConfig config, CancellationToken token)
    {
        var version = BuiltinTransaction.CurrentVersion(config);
        var download = await DownloadAndStageAsync(source, AuditLog.UserDataDir(),
            new SubscriptionDownloader(() => config.Clash.Mode == "builtin" && CoreHost.ReadIdentity(config) is not null
                && CoreHost.Healthy(config, new CoreRuntime())), new SubscriptionStore(), token).ConfigureAwait(false);
        try
        {
            var encrypted = ProtectedData.Protect(Encoding.UTF8.GetBytes(source.AbsoluteUri), null, DataProtectionScope.CurrentUser);
            new SubscriptionFiles().WriteNew(Path.Combine(Path.GetDirectoryName(download.StagedPath)!, "subscription.dat"), encrypted);
            download.ExpectedVersion = version;
            return download;
        }
        catch { File.Delete(download.StagedPath); throw new InvalidDataException("订阅地址暂存失败，原文件已保留"); }
    }
    public static Uri ReadSavedUri(string dataDir) => new SubscriptionStore().ReadUri(dataDir);
    public static void SaveUri(string dataDir, Uri source) => new SubscriptionStore().SaveUri(dataDir, source);

    private static async Task<SubscriptionDownload> DownloadAndStageAsync(Uri source, string dataDir,
        SubscriptionDownloader downloader, SubscriptionStore store, CancellationToken token)
    {
        // W45: some providers answer per client name. A web page, a non-Clash format, an invalid profile
        // or an empty one is retried with the next name; only when all were tried is the most telling
        // problem reported (wrong format > web page > empty > invalid).
        Exception? worst = null;
        var rank = -1;
        void Note(Exception problem, int weight) { if (weight > rank) { worst = problem; rank = weight; } }
        for (var i = 0; i < SubscriptionDownloader.UserAgents.Length; i++)
        {
            var bytes = await downloader.DownloadBodyAsync(source, token, SubscriptionDownloader.UserAgents[i]).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            string yaml;
            try { yaml = new UTF8Encoding(false, true).GetString(bytes); }
            catch (DecoderFallbackException) { Note(new InvalidDataException("订阅文本编码无效"), 0); continue; }
            switch (SubscriptionContent.Classify(yaml))
            {
                case SubscriptionContent.Kind.NotClash: Note(new InvalidDataException(SubscriptionContent.NotClashText), 3); continue;
                case SubscriptionContent.Kind.WebPage: Note(new InvalidDataException(SubscriptionContent.WebPageText), 2); continue;
            }
            SubscriptionNodes nodes;
            try { nodes = ClashSubscription.Parse(yaml); }
            catch (SubscriptionEmptyException ex) { Note(ex, 1); continue; }
            catch (InvalidDataException ex) { Note(ex, 0); continue; }
            return store.Stage(dataDir, nodes, token);
        }
        throw worst ?? new InvalidOperationException();
    }
}
