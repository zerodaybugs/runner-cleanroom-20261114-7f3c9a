Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = 'C:\ef-volume-probe'
$artifact = Join-Path $env:GITHUB_WORKSPACE 'ef-volume-probe-evidence'
$vhd = Join-Path $root 'probe.vhdx'
$mount = 'C:\TrustedVolumeProbe'
$drive = 'V:\'
New-Item -ItemType Directory -Force $root,$artifact,$mount | Out-Null

$evidence = [ordered]@{
    schema = 'msrc.dotnet-ef.volume-boundary-probe.v1'
    capturedUtc = [DateTimeOffset]::UtcNow.ToString('O')
    runtime = [ordered]@{ sdk = (dotnet --version); runtimes = (dotnet --list-runtimes); os = [Environment]::OSVersion.VersionString }
    checks = [ordered]@{}
}

try {
    $diskpart = Join-Path $root 'create.txt'
    @"
create vdisk file="$vhd" maximum=512 type=expandable
select vdisk file="$vhd"
attach vdisk
create partition primary
format fs=ntfs quick label=EFBOUNDARY
assign letter=V
exit
"@ | Set-Content -Encoding ASCII $diskpart
    & diskpart.exe /s $diskpart | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'diskpart create failed' }
    $volumeGuid = (& mountvol.exe 'V:\' '/L' | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($volumeGuid)) { throw 'volume GUID missing' }
    & mountvol.exe ($mount + '\') $volumeGuid | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'mountvol mount failed' }

    New-Item -ItemType Directory -Force 'V:\Repo' | Out-Null
    'same-file' | Set-Content -Encoding UTF8 'V:\Repo\marker.txt'
    New-Item -ItemType Directory -Force 'C:\.config' | Out-Null
    '{}' | Set-Content -Encoding UTF8 'C:\.config\dotnet-ef.json'

    $project = Join-Path $root 'Probe'
    New-Item -ItemType Directory -Force $project | Out-Null
    @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <AllowUnsafeBlocks>false</AllowUnsafeBlocks>
  </PropertyGroup>
</Project>
'@ | Set-Content -Encoding UTF8 (Join-Path $project 'Probe.csproj')

    @'
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

static string? Baseline(string current)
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

static string GetVolumeRoot(string path)
{
    var buffer = new StringBuilder(1024);
    if (!Native.GetVolumePathName(Path.GetFullPath(path), buffer, (uint)buffer.Capacity))
        throw new Win32Exception(Marshal.GetLastWin32Error());
    return Path.GetFullPath(buffer.ToString());
}

static string GetVolumeGuid(string path)
{
    var root = GetVolumeRoot(path);
    var buffer = new StringBuilder(1024);
    if (!Native.GetVolumeNameForVolumeMountPoint(root, buffer, (uint)buffer.Capacity))
        throw new Win32Exception(Marshal.GetLastWin32Error());
    return buffer.ToString();
}

static string? Fixed(string current)
{
    var full = Path.GetFullPath(current);
    var volumeRoot = Path.TrimEndingDirectorySeparator(GetVolumeRoot(full));
    var directory = new DirectoryInfo(full);
    while (directory != null)
    {
        var candidate = Path.Combine(directory.FullName, ".config", "dotnet-ef.json");
        if (File.Exists(candidate)) return candidate;
        if (string.Equals(Path.TrimEndingDirectorySeparator(directory.FullName), volumeRoot, StringComparison.OrdinalIgnoreCase))
            break;
        directory = directory.Parent;
    }
    return null;
}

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

internal static partial class Native
{
    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumePathNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumePathName(string fileName, StringBuilder volumePathName, uint bufferLength);

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumeNameForVolumeMountPoint(string volumeMountPoint, StringBuilder volumeName, uint bufferLength);
}
'@ | Set-Content -Encoding UTF8 (Join-Path $project 'Program.cs')

    dotnet build (Join-Path $project 'Probe.csproj') -c Release --nologo | Set-Content -Encoding UTF8 (Join-Path $artifact 'build.txt')
    if ($LASTEXITCODE -ne 0) { throw 'probe build failed' }
    $dll = Join-Path $project 'bin\Release\net11.0\Probe.dll'
    $beforeJson = & dotnet $dll 'C:\TrustedVolumeProbe\Repo' 'V:\Repo' | Out-String
    $before = $beforeJson | ConvertFrom-Json
    $beforeJson | Set-Content -Encoding UTF8 (Join-Path $artifact 'before.json')

    New-Item -ItemType Directory -Force 'V:\.config' | Out-Null
    '{}' | Set-Content -Encoding UTF8 'V:\.config\dotnet-ef.json'
    $afterJson = & dotnet $dll 'C:\TrustedVolumeProbe\Repo' 'V:\Repo' | Out-String
    $after = $afterJson | ConvertFrom-Json
    $afterJson | Set-Content -Encoding UTF8 (Join-Path $artifact 'after.json')

    $mountBefore = @($before | Where-Object input -eq 'C:\TrustedVolumeProbe\Repo')[0]
    $driveBefore = @($before | Where-Object input -eq 'V:\Repo')[0]
    $mountAfter = @($after | Where-Object input -eq 'C:\TrustedVolumeProbe\Repo')[0]
    $driveAfter = @($after | Where-Object input -eq 'V:\Repo')[0]
    $mountFileId = (& fsutil.exe file queryfileid 'C:\TrustedVolumeProbe\Repo\marker.txt' | Out-String).Trim()
    $driveFileId = (& fsutil.exe file queryfileid 'V:\Repo\marker.txt' | Out-String).Trim()

    $evidence.before = $before
    $evidence.after = $after
    $evidence.mountFileId = $mountFileId
    $evidence.driveFileId = $driveFileId
    $evidence.checks = [ordered]@{
        sameVolumeGuid = $mountBefore.volumeGuid -eq $driveBefore.volumeGuid
        sameFileId = $mountFileId -eq $driveFileId
        mountRootResolved = $mountBefore.volumeRoot.TrimEnd('\') -eq 'C:\TrustedVolumeProbe'
        driveRootResolved = $driveBefore.volumeRoot.TrimEnd('\') -eq 'V:'
        baselineMountedPathCrossesHost = $mountBefore.baseline -eq 'C:\.config\dotnet-ef.json'
        baselineDriveAliasDoesNotCross = $null -eq $driveBefore.baseline
        fixedMountedPathStopsAtVolumeRoot = $null -eq $mountBefore.fixedDiscovery
        fixedDriveAliasStopsAtVolumeRoot = $null -eq $driveBefore.fixedDiscovery
        fixedMountedPathPreservesRootConfig = $mountAfter.fixedDiscovery -eq 'C:\TrustedVolumeProbe\.config\dotnet-ef.json'
        fixedDriveAliasPreservesRootConfig = $driveAfter.fixedDiscovery -eq 'V:\.config\dotnet-ef.json'
    }
    $evidence.result = if (@($evidence.checks.GetEnumerator() | Where-Object { -not $_.Value }).Count -eq 0) { 'PASS' } else { 'FAIL' }
    Copy-Item (Join-Path $project 'Program.cs') (Join-Path $artifact 'VolumeBoundaryProbe.cs')
    Copy-Item (Join-Path $project 'Probe.csproj') (Join-Path $artifact 'VolumeBoundaryProbe.csproj')
    $evidence | ConvertTo-Json -Depth 20 | Set-Content -Encoding UTF8 (Join-Path $artifact 'probe-evidence.json')
    if ($evidence.result -ne 'PASS') { throw 'probe checks failed' }
}
finally {
    Remove-Item -Recurse -Force 'C:\.config' -ErrorAction SilentlyContinue
    & mountvol.exe ($mount + '\') /D 2>$null | Out-Null
    if (Test-Path $vhd) {
        $detach = Join-Path $root 'detach.txt'
        @"
select vdisk file="$vhd"
detach vdisk
exit
"@ | Set-Content -Encoding ASCII $detach
        & diskpart.exe /s $detach | Out-Null
    }
    $cleanup = [ordered]@{
        configAbsent = -not (Test-Path 'C:\.config')
        mountPointDetached = -not (Test-Path 'C:\TrustedVolumeProbe\Repo')
        capturedUtc = [DateTimeOffset]::UtcNow.ToString('O')
    }
    $cleanup.result = if ($cleanup.configAbsent -and $cleanup.mountPointDetached) { 'PASS' } else { 'FAIL' }
    $cleanup | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $artifact 'cleanup.json')
}
