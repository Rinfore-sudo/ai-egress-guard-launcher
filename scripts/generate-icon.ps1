# Generate the application icon (multi-size ICO) from the artwork the user supplied.
# Source: assets\icon-source.png, a presentation sheet whose left part is the large icon
# (terracotta rounded square, white shield with a burst, green "protected" badge) on a
# light grey background. This script cuts that icon out, makes everything outside the
# rounded square and the badge transparent, and scales it to every icon size.
# The tray icon is drawn at runtime (TrayIcons.cs); this file is for Explorer and shortcuts.
# ASCII-only on purpose: PowerShell 5.1 misreads UTF-8 without BOM.
param(
    [string]$Source = (Join-Path $PSScriptRoot '..\assets\icon-source-v2.png'),
    [string]$Dest = (Join-Path $PSScriptRoot '..\src\Aeg.Launcher\app.ico'),
    [string]$PreviewPng = ''
)

Add-Type -AssemblyName System.Drawing

# Geometry measured on the 1743x902 source sheet (pixels):
#   rounded square  x 56..802, y 77..824, corner radius about 176
#   badge           centre (665.5, 689.5), white ring ends at radius about 136
# The cut-out is a 760 px square starting at (50, 71); shapes are inset by about 1.5 px so
# no grey background fringe survives at the edges.
$OriginX = 50; $OriginY = 71; $Master = 760

function New-RoundedRect([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return $p
}

function New-MasterBitmap([string]$path) {
    $src = New-Object System.Drawing.Bitmap($path)
    if ($src.Width -ne 1743 -or $src.Height -ne 902) {
        throw "unexpected source size $($src.Width)x$($src.Height); the cut-out geometry is for 1743x902"
    }
    $src.SetResolution(96, 96)
    $bmp = New-Object System.Drawing.Bitmap($Master, $Master, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $bmp.SetResolution(96, 96)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)
    # Paint with the source as a texture: FillPath antialiases the outline, a clip region would not.
    $brush = New-Object System.Drawing.TextureBrush($src)
    $brush.TranslateTransform(-$OriginX, -$OriginY)
    $square = New-RoundedRect 7.5 7.5 744 745 175
    $g.FillPath($brush, $square)
    $g.FillEllipse($brush, [float](615.5 - 135.5), [float](618.5 - 135.5), 271.0, 271.0)
    $brush.Dispose(); $square.Dispose(); $g.Dispose(); $src.Dispose()
    return $bmp
}

function Render([System.Drawing.Bitmap]$master, [int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $bmp.SetResolution(96, 96)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)
    $attr = New-Object System.Drawing.Imaging.ImageAttributes
    $attr.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::TileFlipXY)
    $rect = New-Object System.Drawing.Rectangle(0, 0, $size, $size)
    $g.DrawImage($master, $rect, 0, 0, $master.Width, $master.Height, [System.Drawing.GraphicsUnit]::Pixel, $attr)
    $attr.Dispose(); $g.Dispose()

    $ms = New-Object System.IO.MemoryStream
    if ($size -ge 256) {
        # 256 px as PNG keeps the file small; every reader since Vista handles it.
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    } else {
        # Smaller sizes as classic 32-bit DIBs: WinForms' Icon and some shell paths
        # cannot decode PNG entries below 256 px (they showed up as noise).
        $w = New-Object System.IO.BinaryWriter($ms)
        $w.Write([uint32]40); $w.Write([int32]$size); $w.Write([int32]($size * 2))
        $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]0)
        $w.Write([uint32]($size * $size * 4)); $w.Write([int32]0); $w.Write([int32]0)
        $w.Write([uint32]0); $w.Write([uint32]0)
        for ($y = $size - 1; $y -ge 0; $y--) {
            for ($x = 0; $x -lt $size; $x++) {
                $c = $bmp.GetPixel($x, $y)
                $w.Write([byte]$c.B); $w.Write([byte]$c.G); $w.Write([byte]$c.R); $w.Write([byte]$c.A)
            }
        }
        # AND mask: all zero (alpha channel decides), rows padded to 32 bits
        $maskRow = [int]([math]::Ceiling($size / 32.0) * 4)
        $w.Write((New-Object byte[] ($maskRow * $size)))
        $w.Flush()
    }
    $bmp.Dispose()
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return ,$bytes
}

function New-MasterFromTransparent([string]$path) {
    # v2 artwork (2026-11-13): a square PNG that already has a transparent background around the
    # rounded square. Crop to the opaque box (made square) and use it as the master.
    $src = New-Object System.Drawing.Bitmap($path)
    $w = $src.Width; $h = $src.Height
    $mid = [int]($h / 2); $mx = [int]($w / 2)
    $l = 0; while ($src.GetPixel($l, $mid).A -le 128) { $l++ }
    $r = $w - 1; while ($src.GetPixel($r, $mid).A -le 128) { $r-- }
    $t = 0; while ($src.GetPixel($mx, $t).A -le 128) { $t++ }
    $b = $h - 1; while ($src.GetPixel($mx, $b).A -le 128) { $b-- }
    $side = [math]::Max($r - $l, $b - $t) + 3
    $cx = ($l + $r) / 2.0; $cy = ($t + $b) / 2.0
    $bmp = New-Object System.Drawing.Bitmap($side, $side, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $bmp.SetResolution(96, 96); $src.SetResolution(96, 96)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.DrawImage($src, [float]($side / 2.0 - $cx), [float]($side / 2.0 - $cy), [float]$w, [float]$h)
    $g.Dispose(); $src.Dispose()
    return $bmp
}

$first = New-Object System.Drawing.Bitmap((Resolve-Path $Source).Path)
$transparent = $first.GetPixel(2, 2).A -lt 16
$first.Dispose()
$masterBmp = if ($transparent) { New-MasterFromTransparent (Resolve-Path $Source).Path } else { New-MasterBitmap (Resolve-Path $Source).Path }
$sizes = @(16, 20, 24, 28, 32, 40, 48, 56, 64, 96, 128, 256)
$images = @()
foreach ($sz in $sizes) { $images += ,(Render $masterBmp $sz) }
$masterBmp.Dispose()

if ($PreviewPng) { [System.IO.File]::WriteAllBytes($PreviewPng, $images[$images.Count - 1]) }

# ICO container: one entry per size
$ico = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($ico)
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]
    $dim = if ($sz -ge 256) { 0 } else { $sz }
    $bw.Write([byte]$dim)
    $bw.Write([byte]$dim)
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]32)
    $bw.Write([uint32]$images[$i].Length)
    $bw.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($img in $images) { $bw.Write($img) }
$bw.Flush()
$destFull = [System.IO.Path]::GetFullPath($Dest)
[System.IO.File]::WriteAllBytes($destFull, $ico.ToArray())
$bw.Dispose()
$ico.Dispose()

Write-Output "icon written: $destFull ($((Get-Item $destFull).Length) bytes)"
