using Aeg.Core.Install;

namespace Aeg.Core.WebUi;

public sealed class DemoWizardBackend : IWizardBackend
{
    private readonly object sync = new();
    private string step;
    private string selectedSource = "verge";
    private bool pushed;
    private Timer? timer;
    private static readonly AssessedNode[] Nodes = [new("东京 2", 2, 86, "JP", "AS2516", "KDDI"), new("东京 5", 2, 120, "JP", "AS2516", "KDDI"), new("大阪 1", 2, 150, "JP", "AS2", ""), new("美国 1", 2, 100, "US", "AS3", ""), new("美国 2", 2, 110, "US", "AS3", ""), new("美国 3", 2, 130, "US", "AS4", "")];
    private LineChoice choice = LineChooser.Default(Nodes, "JP");
    public long Generation { get; private set; } = 1;

    // W49 preview: "line-preparing" / "line-failed" show the status bar's "preparing" and failure states.
    private bool demoPreparing;
    private string? demoError;

    public DemoWizardBackend(string initialStep = "check")
    {
        demoPreparing = initialStep == "line-preparing";
        if (initialStep == "line-failed") demoError = "读不到 Clash Verge 的线路：连接线路服务器超时。如果电脑上开着别的代理软件的 TUN 模式，先关掉再试。";
        if (initialStep is "line-preparing" or "line-failed") initialStep = "line";
        step = initialStep is "check" or "line" or "protect" or "working" or "failed" or "login" ? initialStep : "check";
    }

    public void Start(Action<string> post) { lock (sync) Push(post); }

    public void Handle(UiCommand command, Action<string> post)
    {
        lock (sync)
        {
            switch (command.Kind)
            {
                case UiCommandKind.StartSetupCheck: Go("line", post); break;
                case UiCommandKind.SelectLine: Go("protect", post); break;
                case UiCommandKind.SelectRegion: if (NodeAssessment.Countries(Nodes).Contains(command.Args["region"])) choice = LineChooser.Default(Nodes, command.Args["region"]); Push(post); break;
                case UiCommandKind.ToggleLine: choice = LineChooser.Toggle(choice, Nodes, command.Args["line"]); Push(post); break;
                case UiCommandKind.MoveLine: choice = LineChooser.Move(choice, command.Args["line"], command.Args["dir"] == "up"); Push(post); break;
                case UiCommandKind.RetestLines: choice = LineChooser.Default(Nodes, choice.Region); Push(post); break;
                case UiCommandKind.ChooseLineSource:
                    selectedSource = command.Args["source"];
                    demoPreparing = false; demoError = null;
                    Go("line", post);
                    break;
                case UiCommandKind.StartProtection:
                    Go("working", post);
                    timer = new Timer(_ =>
                    {
                        lock (sync)
                        {
                            if (step == "working") Go("login", post);
                        }
                    }, null, 2000, Timeout.Infinite);
                    break;
                case UiCommandKind.GetSnapshot: Push(post); break;
                case UiCommandKind.WizardBack:
                    if (step == "protect") Go("line", post);
                    else if (step == "line") Go("check", post);
                    else Push(post);
                    break;
                default: post(WizardMessages.Reply(new UiReply(command.RequestId, true, null, null))); break;
            }
        }
    }

    private void Go(string next, Action<string> post)
    {
        timer?.Dispose();
        timer = null;
        step = next;
        Push(post);
    }

    private void Push(Action<string> post)
    {
        if (pushed) Generation++;
        pushed = true;
        post(WizardMessages.Wizard(Generation, View()));
    }

    private object View() => step switch
    {
        "check" => new { step, note = "到目前为止没有改动你的电脑", check = new { running = false,
            issues = new[] {
                new { code = "NEED_CLOSE_DESKTOP", title = "Claude 桌面版正在运行", detail = "开启保护前需要先关掉它，设置完会帮你重新打开。", fixLabel = "帮我关闭" },
                new { code = "TIME_SKEW", title = "电脑时间慢了 12 分钟", detail = "时间不准会导致网站打不开。在 Windows 设置里打开\"自动设置时间\"就好。", fixLabel = "打开时间设置" }
            }, okCount = 12 } },
        "line" => new { step, note = "到目前为止没有改动你的电脑", line = new {
            sources = new[] {
                new { id = "app-0123456789ab-0", title = "从 Mesl 读取", detail = "登录后自动得到的线路", available = true, badge = (string?)"正在运行" },
                new { id = "verge", title = "从 Clash Verge 读取", detail = "当前订阅：示例订阅", available = true, badge = (string?)null },
                new { id = "app-0123456789ab-2", title = "从 Clash for Windows 读取", detail = "当前订阅：示例订阅 B", available = true, badge = (string?)null },
                new { id = "app-0123456789ab-3", title = "从 Clash for Windows 读取", detail = "另一份订阅：示例订阅 A", available = true, badge = (string?)null },
                new { id = "subscription", title = "粘贴订阅链接", detail = "机场后台里的\"订阅地址\"", available = true, badge = (string?)null },
                new { id = "file", title = "选择配置文件", detail = ".yaml 格式的配置文件", available = true, badge = (string?)null }
            }, selectedSource = demoError is null ? selectedSource : null, testing = (object?)null, preparing = demoPreparing, error = demoError,
            recommended = demoError is null ? Recommendation() : null, chooser = demoError is null ? LineChooser.View(choice, Nodes) : null } },
        "protect" => new { step, note = "点\"开启保护\"后才会请求授权" },
        "working" => new { step, note = "正在开启保护，请不要关闭窗口", progress = new { items = new[] {
            new { label = "准备组件", state = "done", seconds = 3 },
            new { label = "写入保护规则", state = "running", seconds = 5 },
            new { label = "检查系统设置", state = "pending", seconds = 0 },
            new { label = "打开专用浏览器", state = "pending", seconds = 0 }
        } } },
        "failed" => new { step, note = "刚才的操作已经停止，你的电脑没有被改动", failure = new {
            what = "写入保护规则时被安全软件拦截", safe = "你的电脑没有被改动，Claude 暂时不能用",
            action = "点\"重试\"，或复制求助信息发给帮你安装的人", actionLabel = "重试" } },
        _ => new { step, note = "保护已开启 · 随时可在主界面解除" }
    };
    private object? Recommendation() => choice.Chosen.Count == 0 ? null : new { name = choice.Chosen[0].Name, region = ClaudeRegions.Name(choice.Region), detail = choice.Chosen.Count == 1 ? "没有备用线路" : $"主线路 + {choice.Chosen.Count - 1} 条备用" };
}
