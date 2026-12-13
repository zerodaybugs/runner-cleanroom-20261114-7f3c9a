Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = 'C:\ef-volume-fix-probe'
$artifact = Join-Path $env:GITHUB_WORKSPACE 'ef-volume-fix-evidence'
$vhd = Join-Path $root 'probe.vhdx'
$mount = 'C:\TrustedVolumeProbe'
New-Item -ItemType Directory -Force $root,$artifact,$mount | Out-Null

try {
    $diskpart = Join-Path $root 'create.txt'
    @"
create vdisk file="$vhd" maximum=512 type=expandable
select vdisk file="$vhd"
attach vdisk
create partition primary
format fs=ntfs quick label=EFPROBE
assign letter=V
exit
"@ | Set-Content -Encoding ASCII $diskpart
    & diskpart.exe /s $diskpart | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'diskpart create failed' }
    $volumeGuid = (& mountvol.exe 'V:\' '/L' | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($volumeGuid)) { throw 'volume GUID missing' }
    & mountvol.exe ($mount + '\') $volumeGuid | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'folder mount failed' }

    New-Item -ItemType Directory -Force 'V:\Repo' | Out-Null
    'probe' | Set-Content -Encoding UTF8 'V:\Repo\same-file.txt'
    New-Item -ItemType Directory -Force 'C:\.config' | Out-Null
    '{}' | Set-Content -Encoding UTF8 'C:\.config\dotnet-ef.json'

    $src = Join-Path $root 'src'
    New-Item -ItemType Directory -Force $src | Out-Null
    @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
  </PropertyGroup>
</Project>
'@ | Set-Content -Encoding UTF8 (Join-Path $src 'Probe.csproj')

    @'
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

internal static partial class Program
{
    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumePathNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetVolumePathName(string fileName, StringBuilder volumePathName, uint bufferLength);

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetVolumeNameForVolumeMountPoint(string volumeMountPoint, StringBuilder volumeName, uint bufferLength);

    private static string? Baseline(string current)
    {
        var directory = new DirectoryInfo(Path.GetFullPath(current));
        while (directory != null)
        {
            var candidate = Path.Combine(directory.FullName, ".config", "dotnet-ef.json");
            if (File.Exists(candidate)) return candidate;
            directory = directory.Parent;
        }
        return null;
    }

    private static string GetVolumeRoot(string path)
    {
        var buffer = new StringBuilder(1024);
        if (!GetVolumePathName(Path.GetFullPath(path), buffer, (uint)buffer.Capacity))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return Path.GetFullPath(buffer.ToString());
    }

    private static string GetVolumeGuid(string path)
    {
        var root = GetVolumeRoot(path);
        var buffer = new StringBuilder(1024);
        if (!GetVolumeNameForVolumeMountPoint(root, buffer, (uint)buffer.Capacity))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return buffer.ToString();
    }

    private static string? Fixed(string current)
    {
        var full = Path.GetFullPath(current);
        var volumeRoot = Path.TrimEndingDirectorySeparator(GetVolumeRoot(full));
        var directory = new DirectoryInfo(full);
        while (directory != null)
        {
            var candidate = Path.Combine(directory.FullName, ".config", "dotnet-ef.json");
            if (File.Exists(candidate)) return candidate;
            if (string.Equals(Path.TrimEndingDirectorySeparator(directory.FullName), volumeRoot, StringComparison.OrdinalIgnoreCase)) break;
            directory = directory.Parent;
        }
        return null;
    }

    public static void Main(string[] args)
    {
        var rows = args.Select(path => new
        {
            input = path,
            fullPath = Path.GetFullPath(path),
            volumeRoot = GetVolumeRoot(path),
            volumeGuid = GetVolumeGuid(path),
            baseline = Baseline(path),
            fixedDiscovery = Fixed(path)
        }).ToArray();
        Console.WriteLine(JsonSerializer.Serialize(rows, new JsonSerializerOptions { WriteIndented = true }));
    }
}
'@ | Set-Content -Encoding UTF8 (Join-Path $src 'Program.cs')

    dotnet build (Join-Path $src 'Probe.csproj') -c Release --nologo | Set-Content -Encoding UTF8 (Join-Path $artifact 'build.txt')
    if ($LASTEXITCODE -ne 0) { throw 'probe build failed' }
    $dll = Join-Path $src 'bin\Release\net11.0\Probe.dll'
    $beforeRaw = & dotnet $dll 'C:\TrustedVolumeProbe\Repo' 'V:\Repo' 'C:\' | Out-String
    $before = $beforeRaw | ConvertFrom-Json
    $beforeRaw | Set-Content -Encoding UTF8 (Join-Path $artifact 'before.json')

    New-Item -ItemType Directory -Force 'C:\TrustedVolumeProbe\.config' | Out-Null
    '{}' | Set-Content -Encoding UTF8 'C:\TrustedVolumeProbe\.config\dotnet-ef.json'
    $afterRaw = & dotnet $dll 'C:\TrustedVolumeProbe\Repo' 'V:\Repo' 'C:\' | Out-String
    $after = $afterRaw | ConvertFrom-Json
    $afterRaw | Set-Content -Encoding UTF8 (Join-Path $artifact 'after.json')

    $mountedBefore = @($before | Where-Object input -eq 'C:\TrustedVolumeProbe\Repo')[0]
    $driveBefore = @($before | Where-Object input -eq 'V:\Repo')[0]
    $hostBefore = @($before | Where-Object input -eq 'C:\')[0]
    $mountedAfter = @($after | Where-Object input -eq 'C:\TrustedVolumeProbe\Repo')[0]
    $driveAfter = @($after | Where-Object input -eq 'V:\Repo')[0]
    $mountFileId = (& fsutil.exe file queryfileid 'C:\TrustedVolumeProbe\Repo\same-file.txt' | Out-String).Trim()
    $driveFileId = (& fsutil.exe file queryfileid 'V:\Repo\same-file.txt' | Out-String).Trim()

    $checks = [ordered]@{
        mountedAndDriveSameVolume = $mountedBefore.volumeGuid -eq $driveBefore.volumeGuid
        hostVolumeDifferent = $mountedBefore.volumeGuid -ne $hostBefore.volumeGuid
        mountedVolumeRootDetected = $mountedBefore.volumeRoot.TrimEnd('\') -eq 'C:\TrustedVolumeProbe'
        sameFileThroughBothAliases = $mountFileId -eq $driveFileId
        baselineCrossesIntoHostVolume = $mountedBefore.baseline -eq 'C:\.config\dotnet-ef.json'
        fixedStopsAtMountedVolumeRoot = $null -eq $mountedBefore.fixedDiscovery
        driveAliasDoesNotReachHostConfig = $null -eq $driveBefore.baseline -and $null -eq $driveBefore.fixedDiscovery
        fixedPreservesMountedRootConfig = $mountedAfter.fixedDiscovery -eq 'C:\TrustedVolumeProbe\.config\dotnet-ef.json'
        baselineAlsoUsesNearestMountedRootConfig = $mountedAfter.baseline -eq 'C:\TrustedVolumeProbe\.config\dotnet-ef.json'
        driveAliasPreservesSameVolumeRootConfig = $driveAfter.fixedDiscovery -eq 'V:\.config\dotnet-ef.json'
    }
    $result = if (@($checks.GetEnumerator() | Where-Object { -not $_.Value }).Count -eq 0) { 'PASS' } else { 'FAIL' }
    [ordered]@{
        schema = 'msrc.dotnet-ef.volume-boundary-fix-probe.v2'
        capturedUtc = [DateTimeOffset]::UtcNow.ToString('O')
        sdk = (dotnet --version)
        os = [Environment]::OSVersion.VersionString
        volumeGuid = $mountedBefore.volumeGuid
        hostVolumeGuid = $hostBefore.volumeGuid
        mountFileId = $mountFileId
        driveFileId = $driveFileId
        checks = $checks
        result = $result
    } | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 (Join-Path $artifact 'result.json')
    Copy-Item (Join-Path $src 'Program.cs') (Join-Path $artifact 'VolumeBoundaryProbe.cs')
    Copy-Item (Join-Path $src 'Probe.csproj') (Join-Path $artifact 'VolumeBoundaryProbe.csproj')
    if ($result -ne 'PASS') { throw 'fix probe checks failed' }
}
finally {
    Remove-Item -Recurse -Force 'C:\.config' -ErrorAction SilentlyContinue
    try { & mountvol.exe ($mount + '\') /D | Out-Null } catch { }
    try {
        $detach = Join-Path $root 'detach.txt'
        @"
select vdisk file="$vhd"
detach vdisk
exit
"@ | Set-Content -Encoding ASCII $detach
        & diskpart.exe /s $detach | Out-Null
    } catch { }
    [ordered]@{
        configAbsent = -not (Test-Path 'C:\.config')
        mountAbsent = -not (Test-Path 'C:\TrustedVolumeProbe\Repo')
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $artifact 'cleanup.json')
}
