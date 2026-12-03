using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Aeg.Core.Monitor;
using Aeg.Launcher;

namespace Aeg.Tests;

internal static partial class Program
{
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool GetIconInfo(IntPtr hIcon, out IconInfoWin info);
    [DllImport("gdi32.dll")] private static extern int GetObject(IntPtr h, int size, out BitmapWin bm);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] private struct IconInfoWin { public bool fIcon; public int xHotspot, yHotspot; public IntPtr hbmMask, hbmColor; }
    [StructLayout(LayoutKind.Sequential)] private struct BitmapWin { public int bmType, bmWidth, bmHeight, bmWidthBytes; public short bmPlanes, bmBitsPixel; public IntPtr bmBits; }

    private static int IconPixelWidth(IntPtr hIcon)
    {
        if (hIcon == IntPtr.Zero || !GetIconInfo(hIcon, out var info)) return 0;
        var w = 0;
        if (info.hbmColor != IntPtr.Zero && GetObject(info.hbmColor, Marshal.SizeOf<BitmapWin>(), out var bm) > 0) w = bm.bmWidth;
        if (info.hbmColor != IntPtr.Zero) DeleteObject(info.hbmColor);
        if (info.hbmMask != IntPtr.Zero) DeleteObject(info.hbmMask);
        return w;
    }

    private static void TestAppIcon()
    {
        foreach (var (dpi, small, big) in new[] { (96, 16, 32), (120, 20, 40), (144, 24, 48), (168, 28, 56), (192, 32, 64) })
            Check($"app icon metrics {dpi}", AppIcon.MetricSize(true, dpi) == small && AppIcon.MetricSize(false, dpi) == big);
        foreach (var exact in new[] { 16, 20, 24, 28, 32, 40, 48, 56, 64, 96, 128 })
        {
            using var loaded = AppIcon.Load(exact);
            Check($"app icon exact frame {exact}", loaded.Width == exact && loaded.Height == exact);
        }
        var iconBigOk = false;
        var sta = new Thread(() =>
        {
            using var form = new Form { ShowInTaskbar = false, Opacity = 0 };
            AppIcon.ApplyTo(form);
            _ = form.Handle;
            var bigHandle = SendMessage(form.Handle, 0x007F, new IntPtr(1), IntPtr.Zero);
            iconBigOk = form.Icon is not null && form.Icon.Width >= 48 && IconPixelWidth(bigHandle) >= 48;
        });
        sta.SetApartmentState(ApartmentState.STA);
        sta.Start();
        sta.Join(TimeSpan.FromSeconds(10));
        Check("app icon ApplyTo keeps ICON_BIG high-res (>=48px) and never clobbers it to 16px", iconBigOk);
        foreach (var state in Enum.GetValues<GuardState>())
        foreach (var size in new[] { 16, 24, 32 })
        {
            var icon = TrayIcons.For(TrayIcons.StateColor(state), size);
            Check($"app icon tray {state} {size}", icon.Width == size && icon.Height == size);
        }
        // The badge ring is white and the badge core carries the state colour; away from the
        // badge the master is the untouched artwork (opaque, not white).
        int ringX = (int)(TrayIcons.BadgeCx + TrayIcons.BadgeRing - 3), cy = (int)TrayIcons.BadgeCy;
        int coreX = (int)(TrayIcons.BadgeCx + TrayIcons.BadgeInner - 4);
        foreach (var state in new[] { GuardState.Running, GuardState.Preflighting, GuardState.Degraded, GuardState.Quarantined })
        {
            using var master = TrayIcons.Master(TrayIcons.StateColor(state));
            var core = master.GetPixel(coreX, cy); var expected = TrayIcons.StateColor(state);
            Check($"app icon badge {state}", master.Width == TrayIcons.MasterSize
                && master.GetPixel(ringX, cy).ToArgb() == Color.White.ToArgb()
                && Math.Abs(core.R - expected.R) + Math.Abs(core.G - expected.G) + Math.Abs(core.B - expected.B) < 30
                && master.GetPixel(TrayIcons.MasterSize / 2, TrayIcons.MasterSize / 4).A > 200);
        }
    }
}
