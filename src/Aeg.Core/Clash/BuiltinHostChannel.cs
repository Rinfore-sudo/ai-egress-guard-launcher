using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aeg.Core.Install;
using Aeg.Core.Mihomo;
using Aeg.Core.Win;

namespace Aeg.Core.Clash;

public enum HostCommand { EnsureStarted, Apply, Restart, Rollback, Finalize, Stop, Inspect, ReleaseForRecovery }
public sealed record HostReply(HostResult Result, HostSnapshot? Snapshot);

public static class BuiltinHostChannel
{
    private sealed record OwnerRecord(string ConfigPath, CoreIdentity Identity);
    private sealed record Request(HostCommand Command, string ConfigPath, bool Overwrite);
    private static string PipeName(string configPath) => "aeg-host-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(configPath).ToUpperInvariant())))[..24];
    private static string OwnerPath(string configPath) => Path.Combine(AuditLog.UserDataDir(), "core", PipeName(configPath) + ".json");
    public static HostReply Send(HostCommand command, string configPath) => Send(command, configPath, false);
    internal static HostReply Send(HostCommand command, string configPath, bool overwrite)
    {
        NamedPipeClientStream? pipe = null;
        try
        {
            var owner = JsonSerializer.Deserialize<OwnerRecord>(File.ReadAllBytes(OwnerPath(configPath)))!;
            var expectedExe = Path.Combine(AppContext.BaseDirectory, "AegLauncher.exe");
            if (!owner.ConfigPath.Equals(Path.GetFullPath(configPath), StringComparison.OrdinalIgnoreCase)
                || !Path.GetFullPath(owner.Identity.ExePath).Equals(Path.GetFullPath(expectedExe), StringComparison.OrdinalIgnoreCase)) throw new IOException();
            pipe = new NamedPipeClientStream(".", PipeName(configPath), PipeDirection.InOut, PipeOptions.Asynchronous);
            pipe.Connect(2000);
            if (!PipeIdentity.Verify(pipe, owner.Identity)) throw new IOException();
        }
        catch
        {
            pipe?.Dispose();
            return new(new(false, "owner-required", "先打开启动器"), null);
        }

        // W54 P1-6：已连上并验真启动器后，区分超时与通信中断，不再一概谎报“先打开启动器”。
        using (pipe)
        {
            try
            {
                using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(180));
                Write(pipe, new Request(command, Path.GetFullPath(configPath), overwrite), budget.Token);
                return Read<HostReply>(pipe, budget.Token);
            }
            catch (OperationCanceledException)
            {
                return new(new(false, "host-timeout", "等待启动器响应超时，请稍后重试"), null);
            }
            catch
            {
                return new(new(false, "host-io", "与启动器的本机通信中断，请重试"), null);
            }
        }
    }
    internal static HostReply Execute(HostCommand command, GuardConfig config, bool overwrite = false)
    {
        if (command is HostCommand.Apply or HostCommand.Restart or HostCommand.Rollback or HostCommand.Finalize or HostCommand.ReleaseForRecovery
            && Accounts.AccountTransaction.BlocksRelease(out var accountReason))
            return new(new(false, "account-transaction", accountReason!), null);
        if (!CoreHost.HasLocalOwner(config)) return new(new(false, "owner-required", "先打开启动器"), null);
        if (command == HostCommand.Inspect) return new(HostResult.Success(), new BuiltinClashHost(config).Inspect());
        try
        {
            var result = command switch
            {
                HostCommand.EnsureStarted => CoreHost.EnsureStarted(config),
                HostCommand.Apply => new BuiltinTransaction().Stage(config, overwrite),
                HostCommand.Restart => RestartOrClosed(config),
                HostCommand.Rollback => new BuiltinTransaction().Rollback(config),
                HostCommand.Stop => StopLocked(config),
                HostCommand.Finalize => FinalizeLocked(config),
                HostCommand.ReleaseForRecovery => ReleaseForRecoveryLocked(config),
                _ => HostResult.Failure("command")
            };
            return new(result, null);
        }
        catch { return new(HostResult.Failure("host"), null); }
    }
    private static HostResult RestartOrClosed(GuardConfig config)
    {
        var applied = new BuiltinTransaction().Apply(config, null, null, false);
        return applied.Ok ? applied : CoreHost.TryStartClosedFallback(config, applied);
    }

    private static HostResult StopLocked(GuardConfig config)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        return held is null ? HostResult.Failure("lock") : CoreHost.Stop(config);
    }
    private static HostResult FinalizeLocked(GuardConfig config)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) return HostResult.Failure("lock");
        using var client = MihomoClient.FromConfig(config);
        return CoreHost.FinalizeRuntime(config, client);
    }
    private static HostResult ReleaseForRecoveryLocked(GuardConfig config)
    {
        using var held = ChangeLock.TryEnter(config, ChangeLock.GuiWaitMs);
        if (held is null) return HostResult.Failure("lock");
        using var client = MihomoClient.FromConfig(config);
        return CoreHost.ReleaseForRecovery(config, client);
    }
    private static void Write<T>(Stream stream, T value, CancellationToken token)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value);
        if (bytes.Length > 16384) throw new IOException();
        stream.WriteAsync(BitConverter.GetBytes(bytes.Length), token).AsTask().GetAwaiter().GetResult();
        stream.WriteAsync(bytes, token).AsTask().GetAwaiter().GetResult();
        stream.FlushAsync(token).GetAwaiter().GetResult();
    }
    private static T Read<T>(Stream stream, CancellationToken token)
    {
        var prefix = new byte[4]; stream.ReadExactlyAsync(prefix, token).AsTask().GetAwaiter().GetResult();
        var length = BitConverter.ToInt32(prefix);
        if (length is < 1 or > 16384) throw new IOException();
        var bytes = new byte[length]; stream.ReadExactlyAsync(bytes, token).AsTask().GetAwaiter().GetResult();
        return JsonSerializer.Deserialize<T>(bytes) ?? throw new IOException();
    }
    public static IDisposable Serve(GuardConfig config) => new Server(config);
    private sealed class Server : IDisposable
    {
        private readonly GuardConfig _config;
        private readonly IDisposable _owner;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _worker;
        private volatile bool _stopping;
        private bool _disposed;
        internal Server(GuardConfig config)
        {
            if (config.Clash.Mode != "builtin" || !string.Equals(Path.GetFileName(Environment.ProcessPath), "AegLauncher.exe", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("只有启动器可以拥有主内核");
            _config = config;
            new SubscriptionFiles().SecureDirectory(Path.Combine(AuditLog.UserDataDir(), "core"));
            _owner = CoreHost.RegisterOwner(config);
            try
            {
                using var process = Process.GetCurrentProcess();
                var exe = Environment.ProcessPath!;
                using var stream = File.OpenRead(exe);
                new FinalizeFiles().Write(OwnerPath(config.Path), JsonSerializer.SerializeToUtf8Bytes(new OwnerRecord(Path.GetFullPath(config.Path),
                    new(process.Id, process.StartTime.ToUniversalTime().Ticks, exe, Convert.ToHexString(SHA256.HashData(stream)), PipeName(config.Path)))));
                _worker = Task.Run(Loop);
            }
            catch
            {
                try { _owner.Dispose(); } catch { }
                throw;
            }
        }
        private void Loop()
        {
            while (!_stop.IsCancellationRequested && !_stopping)
            {
                try
                {
                    using var pipe = new NamedPipeServerStream(PipeName(_config.Path), PipeDirection.InOut, 1,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                    pipe.WaitForConnectionAsync(_stop.Token).GetAwaiter().GetResult();
                    using var budget = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token); budget.CancelAfter(TimeSpan.FromSeconds(180));
                    var request = Read<Request>(pipe, budget.Token);
                    HostReply reply;
                    if (_stopping || _stop.IsCancellationRequested || SystemShutdown.IsShuttingDown)
                        reply = new(new(false, "stopping", "启动器正在关闭"), null);
                    else if (!Enum.IsDefined(request.Command) || !Path.GetFullPath(request.ConfigPath).Equals(Path.GetFullPath(_config.Path), StringComparison.OrdinalIgnoreCase))
                        reply = new(HostResult.Failure("scope"), null);
                    else
                    {
                        var current = GuardConfig.Load(_config.Path);
                        reply = current.Clash.Mode == "builtin" ? Execute(request.Command, current, request.Overwrite) : new(HostResult.Failure("mode"), null);
                    }
                    Write(pipe, reply, budget.Token);
                }
                catch (OperationCanceledException) when (_stop.IsCancellationRequested) { break; }
                catch { }
            }
        }
        public void Dispose()
        {
            if (_disposed) return;
            // W54 P1-6：先停接新请求并有界等待后台工作线程退出，再停内核，避免并发请求复活内核或关机阻塞 180 秒。
            _stopping = true;
            try { _stop.Cancel(); } catch { }
            try
            {
                var wait = SystemShutdown.IsShuttingDown ? TimeSpan.FromMilliseconds(1500) : TimeSpan.FromSeconds(5);
                _worker.Wait(wait);
            }
            catch { }

            var stopped = CoreHost.Stop(_config);
            if (!stopped.Ok && !SystemShutdown.IsShuttingDown)
                throw new IOException("自有内核尚未确认退出");

            _disposed = true;
            try { _owner.Dispose(); } catch { }
            try { File.Delete(OwnerPath(_config.Path)); } catch { }
            try { _stop.Dispose(); } catch { }
        }
    }
}
