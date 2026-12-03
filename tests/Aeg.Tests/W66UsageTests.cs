using System.Globalization;
using System.Text.Json;
using Aeg.Core.Usage;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW66Usage()
    {
        var root = Path.Combine(Path.GetTempPath(), "aeg-w66-private-fixture-" + Guid.NewGuid().ToString("N"));
        try
        {
            var projects = Directory.CreateDirectory(Path.Combine(root, "projects")).FullName;
            var log = Path.Combine(projects, "sessions.jsonl");
            var first = Path.Combine(root, "one", "workspace");
            var second = Path.Combine(root, "two", "workspace");
            var now = new DateTimeOffset(DateTime.Now.Date.AddHours(1)).ToOffset(TimeSpan.FromHours(9));
            var cutoff = now.AddHours(-5);
            var earlier = now.AddDays(-4);
            string Line(string id, DateTimeOffset at, long input, string? cwd, string model = "claude-opus-5-5")
                => JsonSerializer.Serialize(new
                {
                    type = "assistant", timestamp = at.ToString("o", CultureInfo.InvariantCulture), cwd,
                    requestId = "r-" + id,
                    message = new { id, model, content = "privacy-test-body", usage = new { input_tokens = input } }
                });

            var inWindow = Line("last-tick", cutoff.AddTicks(1), 2000, second, "unpriced-test-model");
            var onRight = Line("right", now, 1000, first);
            File.WriteAllLines(log,
            [
                Line("future", now.AddTicks(1), 4000, first), onRight,
                Line("left", cutoff, 8000, second), inWindow, inWindow,
                Line("history", earlier, 16000, null)
            ]);
            var usage = new ClaudeCodeUsage(() => [projects]);
            usage.Refresh(now, true);
            var today = usage.View("today", now);
            var week = usage.View("7d", now);
            var nextInstant = usage.View("today", now.AddTicks(1));
            Check("W66 滚动 5 小时使用 UTC 开左闭右边界，乱序不漏计，同一份用量只计一次",
                today.RollingFiveHours is { Totals.Input: 3000, Totals.Messages: 2, Totals.Cost: 0.004m, Totals.CostComplete: false, Incomplete: false } nowRoll
                && nowRoll.From == cutoff && nowRoll.To == now && nowRoll.From.Offset == TimeSpan.Zero
                && nextInstant.RollingFiveHours is { Totals.Input: 5000, Totals.Messages: 2, Totals.CostComplete: true }
                && today.Totals.Input == 5000 && week.Totals.Input == 31000);
            var wire = JsonSerializer.Serialize(week, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            Check("W66 按选定范围聚合项目且不暴露路径或正文；热力图固定最近 30 个本地自然日",
                today.Projects.Count == 1 && today.Projects[0].Totals.Input == 5000
                && week.Projects.Count == 3 && week.Projects.Select(p => p.Name).Distinct().Count() == 3
                && week.Projects.Any(p => p is { Name: "未识别", Totals.Input: 16000 })
                && week.Projects.Any(p => p is { Totals.Input: 10000, Totals.CostComplete: false })
                && today.ActivityDays.SequenceEqual(week.ActivityDays) && week.ActivityDays.Count == 30
                && week.ActivityDays.Any(d => d.Date == earlier.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) && d.Input == 16000)
                && week.ActivityDays.Count(d => d.Input == 0) == 27
                && !wire.Contains("aeg-w66-private-fixture-") && !wire.Contains("privacy-test-body"));

            File.WriteAllLines(log, [onRight, inWindow, Line("late", now.AddMinutes(-15), 700, second)]);
            usage.Refresh(now, true);
            var after = usage.View("7d", now);
            Check("W66 文件截短重扫后只追加未见过的用量且不会重计已有费用",
                after.Totals.Input == 31700 && after.RollingFiveHours is { Totals.Input: 3700, Totals.Messages: 3 }
                && after.Projects.Any(p => p.Totals.Input == 10700));
        }
        finally { try { Directory.Delete(root, true); } catch { } }
    }
}
