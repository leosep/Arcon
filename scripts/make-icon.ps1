#Requires -Version 5.1
<#
.SYNOPSIS
    Regenerates the Arcón app icon (assets are committed; this script makes them reproducible).

.DESCRIPTION
    Draws the mark with GDI+ at 512x512 and downsamples it with high-quality interpolation, then writes:
      src\Arcon.App\Assets\arcon.ico        multi-size Windows icon (16,24,32,48,64,128,256) used by the window,
                                            Arcon.exe (ApplicationIcon) and the installer
      src\Arcon.App\Assets\arcon-512.png    full-size PNG for future store listings / mobile heads

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\make-icon.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $PSScriptRoot
$assets = Join-Path $root 'src/Arcon.App/Assets'
New-Item -ItemType Directory -Path $assets -Force | Out-Null

$master = 512
$bitmap = New-Object System.Drawing.Bitmap($master, $master, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bitmap)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.Clear([System.Drawing.Color]::Transparent)

function New-RoundedPath([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

# Background: deep slate rounded square with a diagonal gradient (the app's dark surface colours).
$bgPath = New-RoundedPath 8 8 496 496 108
$bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    (New-Object System.Drawing.Point(0, 0)),
    (New-Object System.Drawing.Point(512, 512)),
    [System.Drawing.Color]::FromArgb(255, 43, 59, 87),
    [System.Drawing.Color]::FromArgb(255, 19, 27, 41))
$g.FillPath($bgBrush, $bgPath)

# Inner highlight: thin ring that separates the mark from the background at large sizes.
$ringPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(40, 231, 178, 74), 6)
$g.DrawPath($ringPen, $bgPath)

# Padlock shackle (open-looking arch), amber.
$shacklePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 231, 178, 74), 46)
$shacklePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$shacklePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
$g.DrawArc($shacklePen, 154, 108, 204, 204, 180, 180)

# Lock body.
$bodyPath = New-RoundedPath 118 250 276 176 34
$bodyBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    (New-Object System.Drawing.Point(118, 250)),
    (New-Object System.Drawing.Point(118, 426)),
    [System.Drawing.Color]::FromArgb(255, 244, 201, 106),
    [System.Drawing.Color]::FromArgb(255, 214, 145, 33))
$g.FillPath($bodyBrush, $bodyPath)

# Keyhole: circle + stem, in the background colour so it reads at 16 px.
$keyholeBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 24, 33, 48))
$g.FillEllipse($keyholeBrush, 224, 288, 64, 64)
$stem = New-RoundedPath 240 318 32 68 14
$g.FillPath($keyholeBrush, $stem)

$g.Dispose()

$pngPath = Join-Path $assets 'arcon-512.png'
$bitmap.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)

# --- ICO writer: one PNG payload per size (Windows Vista+), 0 encodes 256 in the directory entry. ---
$sizes = @(16, 24, 32, 48, 64, 128, 256)
$frames = @()
foreach ($size in $sizes) {
    $scaled = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $sg = [System.Drawing.Graphics]::FromImage($scaled)
    $sg.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $sg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $sg.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $sg.DrawImage($bitmap, 0, 0, $size, $size)
    $sg.Dispose()

    $stream = New-Object System.IO.MemoryStream
    $scaled.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
    $frames += , @{ Size = $size; Bytes = $stream.ToArray() }
    $stream.Dispose()
    $scaled.Dispose()
}

$icoPath = Join-Path $assets 'arcon.ico'
$file = [System.IO.File]::Create($icoPath)
$writer = New-Object System.IO.BinaryWriter($file)
try {
    $writer.Write([uint16]0)                 # reserved
    $writer.Write([uint16]1)                 # type: icon
    $writer.Write([uint16]$frames.Count)

    $offset = 6 + (16 * $frames.Count)
    foreach ($frame in $frames) {
        $dimension = if ($frame.Size -ge 256) { 0 } else { $frame.Size }
        $writer.Write([byte]$dimension)      # width
        $writer.Write([byte]$dimension)      # height
        $writer.Write([byte]0)               # palette colours
        $writer.Write([byte]0)               # reserved
        $writer.Write([uint16]1)             # colour planes
        $writer.Write([uint16]32)            # bits per pixel
        $writer.Write([uint32]$frame.Bytes.Length)
        $writer.Write([uint32]$offset)
        $offset += $frame.Bytes.Length
    }

    foreach ($frame in $frames) { $writer.Write($frame.Bytes) }
}
finally {
    $writer.Dispose()
    $file.Dispose()
    $bitmap.Dispose()
}

Write-Host "wrote $icoPath ($([math]::Round((Get-Item $icoPath).Length / 1KB, 1)) KB, sizes $($sizes -join '/'))" -ForegroundColor Green
Write-Host "wrote $pngPath" -ForegroundColor Green
