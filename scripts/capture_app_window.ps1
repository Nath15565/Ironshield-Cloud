param([long]$WindowHandle, [string]$OutputPath)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System;
using System.Runtime.InteropServices;
public class IronShieldWindowCapture {
    [StructLayout(LayoutKind.Sequential)] public struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr h, uint flags);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
    [StructLayout(LayoutKind.Sequential)] public struct Point { public int X, Y; }
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out Rect r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref Point p);
}
'@
$captureHandle = [IronShieldWindowCapture]::GetAncestor([IntPtr]$WindowHandle, 2)
$captureRect = New-Object IronShieldWindowCapture+Rect
if (-not [IronShieldWindowCapture]::GetClientRect($captureHandle, [ref]$captureRect)) { throw 'Cannot read application bounds.' }
$capturePoint = New-Object IronShieldWindowCapture+Point
if (-not [IronShieldWindowCapture]::ClientToScreen($captureHandle, [ref]$capturePoint)) { throw 'Cannot locate application client.' }
$captureBitmap = New-Object System.Drawing.Bitmap(($captureRect.Right-$captureRect.Left), ($captureRect.Bottom-$captureRect.Top))
$captureGraphics = [System.Drawing.Graphics]::FromImage($captureBitmap)
$captureGraphics.CopyFromScreen($capturePoint.X, $capturePoint.Y, 0, 0, $captureBitmap.Size)
$captureBitmap.Save($OutputPath, [System.Drawing.Imaging.ImageFormat]::Png)
$captureGraphics.Dispose()
$captureBitmap.Dispose()
