using System.Collections;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Aeg.Core;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    // W46 A2: the dialog's list lives here; the page only names an entry by (list id, index).
    private ToolCandidateList? _toolCandidates;
    private string _toolPickerState = "closed";
    private System.Threading.Timer? _toolLaunchTimer;

    public async Task AddToolProgramAsync()
    {
        var path = _ui.PickProgram();
        if (path is null) return;
        await AddToolPathAsync(path, ToolPrograms.DisplayName(path), null);
    }

    private async Task AddToolPathAsync(string path, string name, string? kind)
    {
        GuardConfigStore.Refresh(_config);
        if (!ToolPrograms.Validate(path, _config, out var reason)) throw new InvalidOperationException(reason);
        await UpdateToolProgramsAsync(_config.Mihomo.ToolsPrograms.Append(new ToolProgram(path, name, kind)).ToList(), _config.Mihomo.ToolsRestrict);
        Log("已把 " + name + " 加入开发工具列表。");
    }

    /// <summary>W46 A2: build the list off the UI thread; the page shows "正在查找…" meanwhile.</summary>
    public async Task ListToolCandidatesAsync()
    {
        lock (_sync) { _toolPickerState = "loading"; }
        Publish();
        try
        {
            var id = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(6)).ToLowerInvariant();
            var list = await Task.Run(() => ToolCandidates.Build(_config, new RealToolFileSystem(), ShortcutTarget.Read, id));
            lock (_sync) { _toolCandidates = list; _toolPickerState = "ready"; }
        }
        catch { lock (_sync) { _toolPickerState = "failed"; } }
        Publish();
    }

    public async Task AddToolCandidateAsync(string listId, string index)
    {
        ToolCandidate? item;
        lock (_sync) item = _toolCandidates?.Find(listId, int.Parse(index, System.Globalization.CultureInfo.InvariantCulture));
        if (item is null) throw new InvalidOperationException("列表已经更新，请重新打开「添加程序」");
        await AddToolPathAsync(item.Path, item.Name, item.Kind);
    }

    internal MainTools WithToolsExtras(MainTools tools)
    {
        var now = DateTimeOffset.Now;
        var watch = _controller.ToolLaunches;
        watch.Track(_config.Mihomo.ToolsPrograms.Select(p => p.Path));
        MainToolPicker? picker;
        lock (_sync)
        {
            var added = _config.Mihomo.ToolsPrograms.Select(p => p.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
            picker = _toolPickerState == "closed" ? null : new MainToolPicker(_toolPickerState, _toolCandidates?.Id,
                _toolPickerState != "ready" || _toolCandidates is null ? [] : _toolCandidates.Items.Select(i => new MainToolPickerItem(i.Index, i.Name, i.Path, i.Group, added.Contains(i.Path))).ToArray());
        }
        return tools with { Programs = tools.Programs.Select(p => p with { Traffic = watch.Status(p.Path, now) }).ToArray(), Picker = picker };
    }

    public async Task RemoveToolProgramAsync(string path)
    {
        GuardConfigStore.Refresh(_config);
        var programs = _config.Mihomo.ToolsPrograms.Where(p => !p.Path.Equals(path, StringComparison.OrdinalIgnoreCase)).ToList();
        if (programs.Count == _config.Mihomo.ToolsPrograms.Count) throw new InvalidOperationException("程序不在列表中");
        await UpdateToolProgramsAsync(programs, _config.Mihomo.ToolsRestrict);
    }
    public Task SetToolsRestrictAsync(bool on)
    {
        GuardConfigStore.Refresh(_config);
        if (_config.Clash.Mode != "builtin") throw new InvalidOperationException("这个开关需要自带内核：可以在「更多 → 改用自带内核…」里换过去");
        return UpdateToolProgramsAsync(_config.Mihomo.ToolsPrograms.ToList(), on);
    }
    private async Task UpdateToolProgramsAsync(List<ToolProgram> programs, bool restrict)
    {
        if (!BeginBusy("正在更新开发工具出口…")) return;
        try
        {
            // W46 A1: Verge mode only stores the list; the core rules are a builtin feature.
            var builtin = _config.Clash.Mode == "builtin";
            var before = ToolPrograms.EffectiveRestrict(_config);
            var after = builtin && restrict && programs.Count > 0;
            var changed = !_config.Mihomo.ToolsPrograms.SequenceEqual(programs);
            await Task.Run(() =>
            {
                if (builtin && (before != after || (after && changed)))
                {
                    var result = new BuiltinTransaction().Apply(_config, null, null, false, tools: (programs, restrict));
                    if (!result.Ok) throw new InvalidOperationException(result.Detail);
                }
                else GuardConfigStore.SetToolsPrograms(_config, programs, builtin && restrict);
            });
            Publish();
        }
        finally { EndBusy(); }
    }

    private void EnsureToolsListener()
    {
        using var client = new TcpClient();
        try { client.Connect(IPAddress.Loopback, _config.Mihomo.ToolsListener.Port); }
        catch { throw new InvalidOperationException("开发工具出口还没有启动：点「重新检查」或「一键修复」后再试"); }
    }

    private Dictionary<string, string?> ToolsEnvironment()
    {
        var current = Environment.GetEnvironmentVariables().Cast<DictionaryEntry>().ToDictionary(e => (string)e.Key, e => (string?)e.Value, StringComparer.OrdinalIgnoreCase);
        return ToolPrograms.BuildLaunchEnvironment(current, _config.Mihomo.ToolsListener.Port);
    }

    private static void Start(string fileName, IEnumerable<string> arguments, string workingDirectory, Dictionary<string, string?> environment)
    {
        var info = new ProcessStartInfo(fileName) { UseShellExecute = false, WorkingDirectory = workingDirectory };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        info.Environment.Clear();
        foreach (var (key, value) in environment) info.Environment[key] = value;
        using var _ = Process.Start(info);
    }

    public void LaunchToolProgram(string path)
    {
        var program = _config.Mihomo.ToolsPrograms.FirstOrDefault(p => p.Path.Equals(path, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException("程序不在列表中");
        EnsureToolsListener();
        // W46 A4: a running single-instance program would take the request and ignore our settings.
        if (!ToolPrograms.IsScript(program.Path) && ToolPrograms.IsRunning(program.Path, Aeg.Core.Quarantine.QuarantineRunner.FindProcessesByPath(program.Path).Count > 0 ? [program.Path] : [])
            && !_ui.Confirm(ToolPrograms.AlreadyRunningText, new GuardPrompt(program.Name + " 已经开着", OkText: "仍然打开", CancelText: "取消"))) return;
        var (file, arguments) = ToolPrograms.StartCommand(program, _config.Mihomo.ToolsListener.Port, Environment.SystemDirectory);
        Start(file, arguments, Path.GetDirectoryName(program.Path)!, ToolsEnvironment());
        _controller.ToolLaunches.Started(program.Path, program.Name, DateTimeOffset.Now);
        Log("已带代理打开 " + program.Name + "，一分钟内会告诉你它有没有走开发工具线路。");
        _toolLaunchTimer ??= new System.Threading.Timer(_ => PollToolLaunches(), null, Timeout.Infinite, Timeout.Infinite);
        _toolLaunchTimer.Change(5000, 5000);
    }

    private void PollToolLaunches()
    {
        try
        {
            foreach (var message in _controller.ToolLaunches.Poll(DateTimeOffset.Now, _config.Mihomo.ToolsListener.Port)) Log(message);
            if (!_controller.ToolLaunches.HasPending) _toolLaunchTimer?.Change(Timeout.Infinite, Timeout.Infinite);
            Publish();
        }
        catch { }
    }

    /// <summary>W46 A3: a PowerShell window whose commands use the development-tools line.</summary>
    public void OpenToolsTerminal()
    {
        EnsureToolsListener();
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var (file, arguments) = ToolPrograms.TerminalCommand(_config.Mihomo.ToolsListener.Port, File.Exists, programFiles, Environment.SystemDirectory);
        var info = new ProcessStartInfo(file) { UseShellExecute = false, CreateNoWindow = false, WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        info.Environment.Clear();
        foreach (var (key, value) in ToolsEnvironment()) info.Environment[key] = value;
        using var _ = Process.Start(info);
        Log("已打开带代理的终端：里面运行的命令都走开发工具线路。");
    }

    public void CopyToolsProxy()
    {
        _ui.CopyText($"http://127.0.0.1:{_config.Mihomo.ToolsListener.Port}");
        Log("已复制代理地址，可以填到程序自己的代理设置里。");
    }
}
