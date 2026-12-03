using System.Runtime.InteropServices;

namespace Aeg.Launcher;

internal static class AppIcon
{
    private const int SmCxIcon = 11, SmCxSmIcon = 49, WmSetIcon = 0x80;
    [DllImport("user32.dll")] private static extern int GetSystemMetricsForDpi(int index, uint dpi);
    [DllImport("user32.dll")] private static extern uint GetDpiForSystem();
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);

    internal static int MetricSize(bool small, int dpi) => GetSystemMetricsForDpi(small ? SmCxSmIcon : SmCxIcon, (uint)dpi);
    internal static int SystemSmallSize() => MetricSize(true, (int)GetDpiForSystem());
    internal static Icon Load(int size)
    {
        using var stream = typeof(AppIcon).Assembly.GetManifestResourceStream("app.ico") ?? throw new InvalidOperationException("Missing app.ico");
        return new Icon(stream, new Size(size, size));
    }

    public static void ApplyTo(Form form)
    {
        Icon? small = null, big = null;
        void SetWin32Icons(Icon sm, Icon bg)
        {
            if (form.IsDisposed || !form.IsHandleCreated) return;
            SendMessage(form.Handle, WmSetIcon, IntPtr.Zero, sm.Handle);
            SendMessage(form.Handle, WmSetIcon, new IntPtr(1), bg.Handle);
        }
        void Update()
        {
            if (form.IsDisposed) return;
            var dpi = form.DeviceDpi > 0 ? form.DeviceDpi : 96;
            var nextSmall = Load(MetricSize(true, dpi));
            // 必须将高分辨率的 nextBig（>=48px）赋给 form.Icon，绝不能把 nextSmall（16x16）赋给 form.Icon：
            // WinForms 会在 OnHandleCreated 尾部及窗口状态变更时调 UpdateWindowIcon() 用 form.Icon 覆写 ICON_BIG，
            // 此前赋值 nextSmall 导致 Windows 11 任务栏把 16x16 强行放大而极度模糊。
            var nextBig = Load(Math.Max(MetricSize(false, dpi), 48));
            var prevSmall = small;
            var prevBig = big;
            small = nextSmall;
            big = nextBig;
            form.Icon = nextBig;
            SetWin32Icons(nextSmall, nextBig);
            if (form.IsHandleCreated)
            {
                try { form.BeginInvoke((Action)(() => { if (small is not null && big is not null) SetWin32Icons(small, big); })); }
                catch { }
            }
            prevSmall?.Dispose();
            prevBig?.Dispose();
        }
        form.HandleCreated += (_, _) => Update();
        form.Shown += (_, _) => { if (small is not null && big is not null) SetWin32Icons(small, big); };
        form.DpiChanged += (_, _) => Update();
        form.Disposed += (_, _) => { small?.Dispose(); big?.Dispose(); small = big = null; };
        if (form.IsHandleCreated) Update();
    }
}
