using Aeg.Core.Monitor;
using Aeg.Core.WebUi;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW63Traffic()
    {
        var now = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var recent = new Queue<DateTimeOffset>([now.AddMinutes(-2), now.AddMinutes(-1), now.AddMinutes(-1).AddTicks(1)]);

        var inWindow = TrafficWatch.ReadHealth(false, recent, now);
        var expired = TrafficWatch.ReadHealth(true, recent, now.AddTicks(1));
        Check("W63 流量健康状态精确裁掉满 60 秒的违规，控制器失联独立保留",
            inWindow is { ControllerLost: false, ViolationsLastMinute: 1 }
            && expired is { ControllerLost: true, ViolationsLastMinute: 0 }
            && recent.Count == 0);
        Check("W63 没有流量观察器时不自动启动监控", MonitorAutoStart.TrafficWatchUnhealthy(null));
    }
}
