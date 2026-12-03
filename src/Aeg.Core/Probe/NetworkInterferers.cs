using System.Diagnostics;

namespace Aeg.Core.Probe;

public static class NetworkInterferers
{
    public static IReadOnlyList<string> Detect()
    {
        var found = new HashSet<string>();
        try
        {
            foreach (var process in Process.GetProcesses())
            using (process)
            {
                try
                {
                    var path = process.MainModule?.FileName;
                    if (string.IsNullOrEmpty(path)) continue;
                    var name = process.ProcessName;
                    bool Has(string token) => path.Contains(token, StringComparison.OrdinalIgnoreCase) || name.Contains(token, StringComparison.OrdinalIgnoreCase);
                    if (path.Contains(@"\Netease\UU\", StringComparison.OrdinalIgnoreCase)) found.Add("UU 加速器");
                    if (Has("xunyou")) found.Add("迅游");
                    if (Has("leigod")) found.Add("雷神加速器");
                    if (Has("qiyou")) found.Add("奇游");
                    if (Has("TenAcc") || Has("QQGameAcc")) found.Add("腾讯网游加速器");
                    if (Has("biubiu")) found.Add("biubiu 加速器");
                    if (Has("Steam++") || Has("Watt Toolkit")) found.Add("Watt Toolkit / Steam++");
                    if (Has("NLClientApp")) found.Add("NetLimiter");
                    if (Has("Proxifier")) found.Add("Proxifier");
                    if (Has("v2rayN")) found.Add("v2rayN");
                    if (Has("Netch")) found.Add("Netch");
                }
                catch { }
            }
            return found.ToArray();
        }
        catch { return Array.Empty<string>(); }
    }
}
