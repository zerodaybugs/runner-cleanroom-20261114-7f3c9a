Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-volume-boundary-fix-only-v2.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace('internal static partial class Program', 'internal static class Program')
$content = $content.Replace('[LibraryImport("kernel32.dll", EntryPoint = "GetVolumePathNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]', '[DllImport("kernel32.dll", EntryPoint = "GetVolumePathNameW", SetLastError = true, CharSet = CharSet.Unicode)]')
$content = $content.Replace('private static partial bool GetVolumePathName(string fileName, StringBuilder volumePathName, uint bufferLength);', 'private static extern bool GetVolumePathName(string fileName, StringBuilder volumePathName, uint bufferLength);')
$content = $content.Replace('[LibraryImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]', '[DllImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW", SetLastError = true, CharSet = CharSet.Unicode)]')
$content = $content.Replace('private static partial bool GetVolumeNameForVolumeMountPoint(string volumeMountPoint, StringBuilder volumeName, uint bufferLength);', 'private static extern bool GetVolumeNameForVolumeMountPoint(string volumeMountPoint, StringBuilder volumeName, uint bufferLength);')
Set-Content -Path $path -Value $content -Encoding UTF8
