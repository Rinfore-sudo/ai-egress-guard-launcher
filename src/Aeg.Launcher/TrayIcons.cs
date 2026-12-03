using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using Aeg.Core.Monitor;

namespace Aeg.Launcher;

internal static class TrayIcons
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    private static readonly Dictionary<(Color, int), Icon> Cache = new();

    /// <summary>Master size: the 128 px DIB entry (PNG entries are avoided below 256 and for decoding).</summary>
    internal const int MasterSize = 128;
    /// <summary>Status badge in master coordinates: bottom-right, white ring then the state colour.</summary>
    internal const float BadgeCx = 100f, BadgeCy = 100f, BadgeRing = 27f, BadgeInner = 21f;

    internal static Bitmap Master(Color color)
    {
        using var source = AppIcon.Load(MasterSize);
        var bitmap = new Bitmap(MasterSize, MasterSize, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(bitmap);
        g.Clear(Color.Transparent);
        g.DrawIcon(source, new Rectangle(0, 0, MasterSize, MasterSize));
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.FillEllipse(Brushes.White, BadgeCx - BadgeRing, BadgeCy - BadgeRing, BadgeRing * 2, BadgeRing * 2);
        using var brush = new SolidBrush(color);
        g.FillEllipse(brush, BadgeCx - BadgeInner, BadgeCy - BadgeInner, BadgeInner * 2, BadgeInner * 2);
        using var pen = new Pen(Color.White, 6) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        if (color == StateColor(GuardState.Running))
        {
            g.DrawLines(pen, new[] { new PointF(BadgeCx - 10, BadgeCy + 1), new PointF(BadgeCx - 3, BadgeCy + 8), new PointF(BadgeCx + 11, BadgeCy - 8) });
        }
        else if (color == StateColor(GuardState.Preflighting))
        {
            foreach (var dx in new[] { -10f, 0f, 10f }) g.FillEllipse(Brushes.White, BadgeCx + dx - 3.5f, BadgeCy - 3.5f, 7, 7);
        }
        else if (color == StateColor(GuardState.Degraded))
        {
            g.DrawLine(pen, BadgeCx, BadgeCy - 11, BadgeCx, BadgeCy + 2);
            g.FillEllipse(Brushes.White, BadgeCx - 4, BadgeCy + 6, 8, 8);
        }
        else
        {
            g.DrawLine(pen, BadgeCx - 8, BadgeCy - 8, BadgeCx + 8, BadgeCy + 8);
            g.DrawLine(pen, BadgeCx + 8, BadgeCy - 8, BadgeCx - 8, BadgeCy + 8);
        }
        return bitmap;
    }

    public static Icon For(Color color) => For(color, AppIcon.SystemSmallSize());

    internal static Icon For(Color color, int size)
    {
        if (Cache.TryGetValue((color, size), out var cached)) return cached;
        using var master = Master(color);
        using var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.DrawImage(master, new Rectangle  (0, 0, size, size));
        }
        var handle = bmp.GetHicon();
        try
        {
            using var tmp = Icon.FromHandle(handle);
            return Cache[(color, size)] = (Icon)tmp.Clone();
        }
        finally { DestroyIcon(handle); }
    }

    public static Color StateColor(GuardState state) => state switch
    {
        GuardState.Running => Color.FromArgb(22, 163, 74),
        GuardState.Ready => Color.FromArgb(22, 163, 74),
        GuardState.Armed => Color.FromArgb(37, 99, 235),
        GuardState.Preflighting => Color.FromArgb(37, 99, 235),
        GuardState.Launching => Color.FromArgb(37, 99, 235),
        GuardState.Degraded => Color.FromArgb(217, 119, 6),
        GuardState.Blocked => Color.FromArgb(220, 38, 38),
        GuardState.Quarantined => Color.FromArgb(220, 38, 38),
        GuardState.Quarantining => Color.FromArgb(220, 38, 38),
        GuardState.Unarmed => Color.FromArgb(115, 115, 115),
        _ => Color.FromArgb(115, 115, 115)
    };

    public static string StateText(GuardState state) => GuardStateText.For(state);
}
