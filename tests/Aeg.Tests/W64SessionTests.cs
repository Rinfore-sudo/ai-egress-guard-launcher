using System.Text.Json;
using Aeg.Core.Usage;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestW64Sessions()
    {
        var fixture = Path.Combine(Path.GetTempPath(), "aeg-w64-sessions-" + Guid.NewGuid().ToString("N"));
        try
        {
            var active = Directory.CreateDirectory(Path.Combine(fixture, "active", "projects")).FullName;
            var secondary = Directory.CreateDirectory(Path.Combine(fixture, "compatible", "projects")).FullName;
            var bucket = Directory.CreateDirectory(Path.Combine(active, "bucket")).FullName;
            var nested = Directory.CreateDirectory(Path.Combine(bucket, "subagents")).FullName;
            var otherBucket = Directory.CreateDirectory(Path.Combine(secondary, "other-bucket")).FullName;
            var own = Directory.CreateDirectory(Path.Combine(fixture, "project-one")).FullName;
            var other = Directory.CreateDirectory(Path.Combine(fixture, "project-two")).FullName;
            var currentId = Guid.NewGuid();
            var otherId = Guid.NewGuid();
            var anchor = DateTimeOffset.UtcNow.AddMinutes(-1);
            string Line(Guid id, string dir, string role, string row, object content, bool meta = false) =>
                JsonSerializer.Serialize(new
                {
                    sessionId = id.ToString("D"), cwd = dir, timestamp = anchor, type = role, isMeta = meta, uuid = row,
                    requestId = "req-" + row,
                    message = new { role, id = "message-" + row, model = "claude-opus-5-5", content,
                        usage = new { input_tokens = 1000, output_tokens = 1000 } }
                });

            var user = Line(currentId, own, "user", "1", "修复单元测试");
            var assistant = Line(currentId, own, "assistant", "2", new[]
            {
                new { type = "text", text = "已定位问题。" },
                new { type = "thinking", text = "hidden-thinking" },
                new { type = "tool_use", text = "hidden-tool" }
            });
            var metadata = Line(currentId, own, "user", "3", "hidden-meta", true);
            var copied = Line(otherId, other, "user", "4", "hidden-foreign-row");
            var configured = Path.Combine(bucket, currentId.ToString("D") + ".jsonl");
            File.WriteAllLines(configured, [user, assistant, assistant, metadata, copied, "{ malformed"]);
            File.WriteAllLines(Path.Combine(nested, otherId.ToString("D") + ".jsonl"), [copied]);
            File.WriteAllLines(Path.Combine(otherBucket, otherId.ToString("D") + ".jsonl"),
                [Line(otherId, other, "user", "5", "兼容根的会话")]);

            var catalog = new ClaudeCodeSessions(() => [active, secondary]);
            var view = catalog.ReadRecent();
            var session = view.Projects.Single(p => p.Name == "project-one").Sessions.Single();
            var preview = view.Projects.Single(p => p.Name == "project-two").Sessions.Single();
            var project = view.Projects.Single(p => p.Name == "project-one");
            var json = JsonSerializer.Serialize(view);
            var transcript = catalog.ReadTranscript(session.Key);
            Check("W64 会话目录按项目分组、顶层读取、去重并只在单独请求时返回对话文本",
                session.Title == "修复单元测试" && session.Messages == 2 && session.EstimatedCost == 0.024m
                && project.Key.StartsWith("p-") && session.Key.StartsWith("s-")
                && !json.Contains(currentId.ToString("D")) && !json.Contains("hidden-") && !json.Contains("已定位问题")
                && transcript.Messages.SequenceEqual([new("user", "修复单元测试"), new("assistant", "已定位问题。")]));
            Check("W64 受保护启动只从当前配置根恢复，兼容根只允许预览",
                catalog.ResolveLaunch(project.Key) == new CodeSessionLaunch(own, null)
                && catalog.ResolveLaunch(session.Key) == new CodeSessionLaunch(own, currentId)
                && catalog.ReadTranscript(preview.Key).Messages.Count == 1 && catalog.ResolveLaunch(preview.Key) is null);

            var otherActiveBucket = Directory.CreateDirectory(Path.Combine(active, "collision")).FullName;
            var duplicate = Path.Combine(otherActiveBucket, currentId.ToString("D") + ".jsonl");
            File.WriteAllLines(duplicate, [user]);
            Check("W64 同一有效配置目录新增重名会话后，旧句柄不能续聊", catalog.ResolveLaunch(session.Key) is null);
            File.Delete(duplicate);
            File.WriteAllLines(configured, [Line(currentId, other, "user", "1", "改绑另一个项目")]);
            Check("W64 文件改绑后拒绝旧的项目/会话句柄，重新列举也不会再接受旧键",
                catalog.ResolveLaunch(session.Key) is null && catalog.ResolveLaunch(project.Key) is null
                && catalog.ReadTranscript(session.Key).Messages.Count == 0
                && catalog.ReadRecent().Projects.Count == 1 && catalog.ResolveLaunch(session.Key) is null);
        }
        finally { try { Directory.Delete(fixture, true); } catch { } }
    }
}
