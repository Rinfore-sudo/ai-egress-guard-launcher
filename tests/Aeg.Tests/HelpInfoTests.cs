using System.Text.RegularExpressions;
using Aeg.Core.Install;

namespace Aeg.Tests;

internal static partial class Program
{
    private static void TestHelpInfo()
    {
        var output = HelpInfo.Build(null, null, null);
        var collected = false;
        var cached = HelpInfo.Build(null, null, null, snapshot: new("12", "3", new DateTime(2026, 1, 2, 3, 4, 5)), collectFacts: () => { collected = true; throw new Exception(); });
        Check("help info uses cached facts", !collected && cached.Contains("检查时间: 2026-01-02 03:04:05") && cached.Contains("防火墙规则条数: 12") && cached.Contains("AEG NRPT 规则条数: 3"));
        Check("help info version and setup stage", Regex.IsMatch(output, @"(?m)^程序版本: \d+\.\d+\.\d+\r?$") && output.Contains("setupStage: 已完成"));
        Check("help info build and privacy", !output.Contains(Environment.UserName, StringComparison.OrdinalIgnoreCase)
            && !output.Contains(Environment.MachineName, StringComparison.OrdinalIgnoreCase)
            && !output.Contains("https://", StringComparison.OrdinalIgnoreCase)
            && !Regex.IsMatch(output, @"(?<![\d.])(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"));
        var input = $"{Environment.GetEnvironmentVariable("USERPROFILE")} https://example.com/a 192.168.1.2 127.0.0.1 2001:db8::1 {new string('a', 32)} {new string('Z', 48)}";
        var clean = HelpInfo.Scrub(input);
        Check("help info scrub", clean.Contains("<profile>") && clean.Contains("<url>") && clean.Contains("<ip>")
            && clean.Contains("127.0.0.1") && clean.Contains("<hex>") && clean.Contains("<base64>")
            && !clean.Contains("192.168.1.2") && !clean.Contains("2001:db8::1"));
    }
}
