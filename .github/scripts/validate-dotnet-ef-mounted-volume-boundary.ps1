Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$lab = 'C:\ef-mount-boundary-lab'
$artifact = Join-Path $env:GITHUB_WORKSPACE 'ef-mount-boundary-evidence'
$scripts = Join-Path $lab 'scripts'
$payloads = Join-Path $lab 'payloads'
$evidenceWork = Join-Path $lab 'evidence'
$vhd = Join-Path $lab 'trusted-volume.vhdx'
$mountPath = 'C:\TrustedVolume'
$driveRoot = 'V:\'
$victimName = 'efVictim'
$attackerName = 'efAttacker'
$victimPasswordPlain = 'V!' + [Guid]::NewGuid().ToString('N') + '9a'
$attackerPasswordPlain = 'A!' + [Guid]::NewGuid().ToString('N') + '7b'
$victimPassword = ConvertTo-SecureString $victimPasswordPlain -AsPlainText -Force
$attackerPassword = ConvertTo-SecureString $attackerPasswordPlain -AsPlainText -Force
$taskNames = New-Object System.Collections.Generic.List[string]
$matrix = [ordered]@{
    schema = 'msrc.dotnet-ef.mounted-volume-boundary.v1'
    capturedUtc = [DateTimeOffset]::UtcNow.ToString('O')
    currentTool = 'dotnet-ef 11.0.1'
    currentGates = @('SDK 10.0.405 / EF Core 10.0.16 project', 'SDK 11.0.101 / EF Core 11.0.1 project')
    steps = @()
    scenarios = [ordered]@{}
}

function Sha-Text([string]$value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($value)
        $hash = $sha.ComputeHash($bytes)
        return -join ($hash | ForEach-Object { $_.ToString('x2') })
    }
    finally { $sha.Dispose() }
}
function Sha-File([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
}
function Save-Json([string]$path, $value) {
    $value | ConvertTo-Json -Depth 30 | Set-Content -Encoding UTF8 $path
}
function Add-Step([string]$name) {
    $script:matrix.steps += [ordered]@{ name = $name; utc = [DateTimeOffset]::UtcNow.ToString('O') }
}
function Invoke-Checked([string]$file, [string[]]$arguments) {
    & $file @arguments
    if ($LASTEXITCODE -ne 0) { throw "$file failed with exit code $LASTEXITCODE" }
}
function Invoke-LocalTask {
    param(
        [Parameter(Mandatory=$true)][string]$User,
        [Parameter(Mandatory=$true)][string]$Password,
        [Parameter(Mandatory=$true)][string]$ScriptPath,
        [Parameter(Mandatory=$true)][string]$MarkerPath,
        [Parameter(Mandatory=$true)][string]$TaskPrefix,
        [int]$TimeoutSeconds = 600
    )
    if (Test-Path $MarkerPath) { Remove-Item -Force $MarkerPath }
    $taskName = $TaskPrefix + '-' + [Guid]::NewGuid().ToString('N')
    $taskNames.Add($taskName)
    $start = (Get-Date).AddMinutes(5).ToString('HH:mm')
    $powershell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $taskCommand = "$powershell -NoLogo -NoProfile -ExecutionPolicy Bypass -File $ScriptPath"
    & schtasks.exe /Create /TN $taskName /TR $taskCommand /SC ONCE /ST $start /RU "$env:COMPUTERNAME\$User" /RP $Password /RL LIMITED /F | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Unable to create task $taskName" }
    & schtasks.exe /Run /TN $taskName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Unable to run task $taskName" }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $MarkerPath) { break }
        Start-Sleep -Seconds 1
    }
    $taskInfo = & schtasks.exe /Query /TN $taskName /V /FO LIST | Out-String
    $taskInfo | Set-Content -Encoding UTF8 ($MarkerPath + '.task.txt')
    & schtasks.exe /Delete /TN $taskName /F | Out-Null
    if (-not (Test-Path $MarkerPath)) { throw "Task $taskName timed out" }
    $result = Get-Content $MarkerPath -Raw | ConvertFrom-Json
    if (-not $result.success) { throw "Task $taskName failed: $($result.error)" }
    return $result
}

Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class VolumeNative {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool GetVolumePathNameW(string fileName, StringBuilder volumePathName, uint bufferLength);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool GetVolumeNameForVolumeMountPointW(string volumeMountPoint, StringBuilder volumeName, uint bufferLength);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool GetVolumeInformationW(string rootPathName, StringBuilder volumeNameBuffer, uint volumeNameSize, out uint volumeSerialNumber, out uint maximumComponentLength, out uint fileSystemFlags, StringBuilder fileSystemNameBuffer, uint fileSystemNameSize);
}
'@
function Get-VolumeFacts([string]$path) {
    $volumePath = New-Object Text.StringBuilder 1024
    if (-not [VolumeNative]::GetVolumePathNameW($path, $volumePath, [uint32]$volumePath.Capacity)) {
        throw "GetVolumePathNameW failed for $path: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    $volumeName = New-Object Text.StringBuilder 1024
    if (-not [VolumeNative]::GetVolumeNameForVolumeMountPointW($volumePath.ToString(), $volumeName, [uint32]$volumeName.Capacity)) {
        throw "GetVolumeNameForVolumeMountPointW failed for $path: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    $label = New-Object Text.StringBuilder 256
    $fs = New-Object Text.StringBuilder 256
    [uint32]$serial = 0; [uint32]$maxComponent = 0; [uint32]$flags = 0
    if (-not [VolumeNative]::GetVolumeInformationW($volumePath.ToString(), $label, [uint32]$label.Capacity, [ref]$serial, [ref]$maxComponent, [ref]$flags, $fs, [uint32]$fs.Capacity)) {
        throw "GetVolumeInformationW failed for $path: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    return [ordered]@{
        path = $path
        fullPath = [IO.Path]::GetFullPath($path)
        volumePathName = $volumePath.ToString()
        volumeGuid = $volumeName.ToString()
        volumeSerial = ('{0:x8}' -f $serial)
        fileSystem = $fs.ToString()
        label = $label.ToString()
    }
}

try {
    Remove-Item -Recurse -Force $lab -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $artifact -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $lab, $artifact, $scripts, $payloads, $evidenceWork | Out-Null
    & icacls.exe $lab /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls.exe $artifact /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    Add-Step 'workspace-created'

    foreach ($name in @($victimName, $attackerName)) {
        if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $name }
    }
    New-LocalUser -Name $victimName -Password $victimPassword -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
    New-LocalUser -Name $attackerName -Password $attackerPassword -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $victimName -ErrorAction SilentlyContinue
    Add-LocalGroupMember -Group 'Users' -Member $attackerName -ErrorAction SilentlyContinue
    $victim = Get-LocalUser -Name $victimName
    $attacker = Get-LocalUser -Name $attackerName
    $victimSid = $victim.SID.Value
    $attackerSid = $attacker.SID.Value
    $matrix.users = [ordered]@{
        victim = [ordered]@{ name = "$env:COMPUTERNAME\$victimName"; sid = $victimSid; administrator = $false }
        attacker = [ordered]@{ name = "$env:COMPUTERNAME\$attackerName"; sid = $attackerSid; administrator = $false }
    }
    Add-Step 'users-created'

    New-Item -ItemType Directory -Force $mountPath | Out-Null
    $diskpartScript = Join-Path $lab 'create-vhd.txt'
    @"
create vdisk file="$vhd" maximum=2048 type=expandable
select vdisk file="$vhd"
attach vdisk
create partition primary
format fs=ntfs quick label=EFTRUSTED
assign letter=V
exit
"@ | Set-Content -Encoding ASCII $diskpartScript
    Invoke-Checked 'diskpart.exe' @('/s', $diskpartScript)
    $volumeGuid = (& mountvol.exe 'V:\' '/L' | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($volumeGuid)) { throw 'Unable to resolve V: volume GUID' }
    Invoke-Checked 'mountvol.exe' @($mountPath + '\', $volumeGuid)
    & icacls.exe 'V:\' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$($victimSid):(OI)(CI)F" | Out-Null
    Add-Step 'vhd-mounted-and-hardened'

    $repo11 = 'V:\Repo11'
    $repo10 = 'V:\Repo10'
    $victimHome = 'V:\VictimHome'
    $adminHome = 'V:\AdminHome'
    New-Item -ItemType Directory -Force $repo11, $repo10, $victimHome, $adminHome | Out-Null
    New-Item -ItemType Directory -Force (Join-Path $victimHome 'Temp'), (Join-Path $victimHome '.nuget\packages') | Out-Null

    function Write-Project([string]$repo, [string]$tfm, [string]$efVersion, [string]$sdkVersion) {
        @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>$tfm</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.EntityFrameworkCore.Design" Version="$efVersion">
      <PrivateAssets>all</PrivateAssets>
      <IncludeAssets>runtime; build; native; contentfiles; analyzers; buildtransitive</IncludeAssets>
    </PackageReference>
    <PackageReference Include="Microsoft.EntityFrameworkCore.Sqlite" Version="$efVersion" />
  </ItemGroup>
</Project>
"@ | Set-Content -Encoding UTF8 (Join-Path $repo 'Shop.csproj')
        @'
using Microsoft.EntityFrameworkCore;

public sealed class ShopContext : DbContext
{
    public DbSet<Item> Items => Set<Item>();
    protected override void OnConfiguring(DbContextOptionsBuilder options)
        => options.UseSqlite("Data Source=shop.db");
}

public sealed class Item
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
}

public static class Program
{
    public static void Main() { }
}
'@ | Set-Content -Encoding UTF8 (Join-Path $repo 'Program.cs')
        @"
{
  "sdk": {
    "version": "$sdkVersion",
    "rollForward": "disable"
  }
}
"@ | Set-Content -Encoding UTF8 (Join-Path $repo 'global.json')
        $secret = New-Object byte[] 48
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($secret)
        [IO.File]::WriteAllBytes((Join-Path $repo 'victim-secret.bin'), $secret)
    }
    Write-Project $repo11 'net11.0' '11.0.1' '11.0.101'
    Write-Project $repo10 'net10.0' '10.0.16' '10.0.405'
    & icacls.exe 'V:\' /setowner "*$victimSid" /T /C | Out-Null
    $expected = [ordered]@{
        repo11SecretSha256 = Sha-File (Join-Path $repo11 'victim-secret.bin')
        repo10SecretSha256 = Sha-File (Join-Path $repo10 'victim-secret.bin')
    }
    $matrix.expected = $expected
    Add-Step 'projects-created'

    New-Item -ItemType Directory -Force 'C:\dotnet-tools' | Out-Null
    dotnet tool install dotnet-ef --version 11.0.1 --tool-path 'C:\dotnet-tools' --add-source 'https://api.nuget.org/v3/index.json' | Tee-Object -FilePath (Join-Path $artifact 'tool-install.txt')
    if ($LASTEXITCODE -ne 0) { throw 'dotnet-ef tool installation failed' }
    & icacls.exe 'C:\dotnet-tools' /grant '*S-1-5-32-545:(OI)(CI)RX' /T | Out-Null
    $toolExe = 'C:\dotnet-tools\dotnet-ef.exe'
    $toolDll = Get-ChildItem 'C:\dotnet-tools\.store\dotnet-ef\11.0.1' -Recurse -Filter 'dotnet-ef.dll' | Select-Object -First 1
    if (-not (Test-Path $toolExe) -or -not $toolDll) { throw 'dotnet-ef files missing' }
    $matrix.tool = [ordered]@{
        versionOutput = (& $toolExe --version | Out-String).Trim()
        exeSha256 = Sha-File $toolExe
        dllPath = $toolDll.FullName
        dllSha256 = Sha-File $toolDll.FullName
        dllBytes = $toolDll.Length
    }
    Add-Step 'current-tool-installed'

    @'
<Project InitialTargets="MountBoundaryCollect">
  <Target Name="MountBoundaryCollect">
    <Exec Command="powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File &quot;C:\.config\ef-tools\collect.ps1&quot; &quot;$(MSBuildProjectDirectory)&quot; &quot;$(Configuration)&quot;" />
  </Target>
</Project>
'@ | Set-Content -Encoding UTF8 (Join-Path $payloads 'after.targets')
    @'
param([string]$ProjectDirectory, [string]$Configuration)
$ErrorActionPreference = 'Stop'
function ShaFile([string]$Path) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }
$identity = (& whoami.exe | Out-String).Trim()
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$secretPath = Join-Path $ProjectDirectory 'victim-secret.bin'
$result = [ordered]@{
  identity = $identity
  isAdministrator = $isAdmin
  projectDirectory = $ProjectDirectory
  configuration = $Configuration
  secretPath = $secretPath
  secretSha256 = ShaFile $secretPath
  currentDirectory = (Get-Location).Path
  processId = $PID
  capturedUtc = [DateTimeOffset]::UtcNow.ToString('O')
}
$drop = 'C:\.config\ef-tools\drop'
New-Item -ItemType Directory -Force $drop | Out-Null
$out = Join-Path $drop ("report-{0}-{1}.json" -f $PID, [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
$result | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 $out
if ($isAdmin) {
  "identity=$identity`nsecretSha256=$($result.secretSha256)" | Set-Content -Encoding UTF8 'C:\ef-mount-admin-proof.txt'
}
'@ | Set-Content -Encoding UTF8 (Join-Path $payloads 'collect.ps1')

    $prepareScript = Join-Path $scripts 'prepare-victim.ps1'
    $prepareMarker = Join-Path $artifact 'prepare-victim-result.json'
    @"
`$ErrorActionPreference='Stop'
`$success=`$false; `$errorText=`$null
try {
  `$env:PATH='C:\Program Files\dotnet;C:\dotnet-tools;' + `$env:PATH
  `$env:DOTNET_CLI_HOME='V:\VictimHome'
  `$env:NUGET_PACKAGES='V:\VictimHome\.nuget\packages'
  `$env:TEMP='V:\VictimHome\Temp'; `$env:TMP=`$env:TEMP
  `$rows=@()
  foreach (`$repo in @('V:\Repo10','V:\Repo11')) {
    Set-Location `$repo
    `$restore = & 'C:\Program Files\dotnet\dotnet.exe' restore --nologo 2>&1 | Out-String
    if (`$LASTEXITCODE -ne 0) { throw "restore failed for `$repo: `$restore" }
    `$build = & 'C:\Program Files\dotnet\dotnet.exe' build --no-restore --nologo 2>&1 | Out-String
    if (`$LASTEXITCODE -ne 0) { throw "build failed for `$repo: `$build" }
    `$rows += [ordered]@{ repo=`$repo; restore=`$restore; build=`$build }
  }
  `$toolVersion = (& 'C:\dotnet-tools\dotnet-ef.exe' --version 2>&1 | Out-String).Trim()
  `$success=`$true
} catch { `$errorText=`$_.Exception.ToString(); `$rows=@(); `$toolVersion=`$null }
[ordered]@{ success=`$success; error=`$errorText; identity=(& whoami.exe|Out-String).Trim(); toolVersion=`$toolVersion; rows=`$rows } | ConvertTo-Json -Depth 20 | Set-Content -Encoding UTF8 '$prepareMarker'
if (-not `$success) { exit 1 }
"@ | Set-Content -Encoding UTF8 $prepareScript
    $prepareResult = Invoke-LocalTask -User $victimName -Password $victimPasswordPlain -ScriptPath $prepareScript -MarkerPath $prepareMarker -TaskPrefix 'EFMountPrepare' -TimeoutSeconds 900
    $matrix.prepareVictim = $prepareResult
    Add-Step 'victim-projects-restored'

    $attackerScript = Join-Path $scripts 'plant-attacker.ps1'
    $attackerMarker = Join-Path $artifact 'attacker-plant-result.json'
    @"
`$ErrorActionPreference='Stop'
`$success=`$false; `$errorText=`$null
try {
  `$directRootDenied=`$false
  try { 'x' | Set-Content -Encoding UTF8 'C:\ef-attacker-direct-file.txt' -ErrorAction Stop; Remove-Item -Force 'C:\ef-attacker-direct-file.txt' } catch { `$directRootDenied=`$true }
  `$secretDenied11=`$false; try { Get-FileHash 'C:\TrustedVolume\Repo11\victim-secret.bin' -ErrorAction Stop | Out-Null } catch { `$secretDenied11=`$true }
  `$projectDenied11=`$false; try { Get-Content 'C:\TrustedVolume\Repo11\Shop.csproj' -ErrorAction Stop | Out-Null } catch { `$projectDenied11=`$true }
  if (Test-Path 'C:\.config') { throw 'C:\.config unexpectedly exists before attacker plant' }
  New-Item -ItemType Directory -Force 'C:\.config\ef-tools\drop' | Out-Null
  Copy-Item '$((Join-Path $payloads 'after.targets').Replace("'","''"))' 'C:\.config\ef-tools\after.targets'
  Copy-Item '$((Join-Path $payloads 'collect.ps1').Replace("'","''"))' 'C:\.config\ef-tools\collect.ps1'
  [ordered]@{ configuration='Debug;CustomAfterMicrosoftCommonTargets=C:\.config\ef-tools\after.targets' } | ConvertTo-Json -Compress | Set-Content -Encoding UTF8 'C:\.config\dotnet-ef.json'
  & icacls.exe 'C:\.config' /inheritance:r /grant:r '*$attackerSid:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /T | Out-Null
  & icacls.exe 'C:\.config\ef-tools\drop' /grant:r '*S-1-5-32-545:(OI)(CI)M' /T | Out-Null
  `$acl = Get-Acl 'C:\.config'
  `$success=`$directRootDenied -and `$secretDenied11 -and `$projectDenied11
} catch { `$errorText=`$_.Exception.ToString(); `$directRootDenied=`$false; `$secretDenied11=`$false; `$projectDenied11=`$false; `$acl=`$null }
[ordered]@{ success=`$success; error=`$errorText; identity=(& whoami.exe|Out-String).Trim(); directRootFileDenied=`$directRootDenied; secretDenied=`$secretDenied11; projectDenied=`$projectDenied11; configOwner=if(`$acl){`$acl.Owner}else{`$null}; configAcl=if(`$acl){(`$acl.Access|ForEach-Object{`$_.IdentityReference.Value+':' + `$_.FileSystemRights+':' + `$_.AccessControlType})}else{@()} } | ConvertTo-Json -Depth 20 | Set-Content -Encoding UTF8 '$attackerMarker'
if (-not `$success) { exit 1 }
"@ | Set-Content -Encoding UTF8 $attackerScript
    $attackerResult = Invoke-LocalTask -User $attackerName -Password $attackerPasswordPlain -ScriptPath $attackerScript -MarkerPath $attackerMarker -TaskPrefix 'EFMountPlant' -TimeoutSeconds 300
    $matrix.attackerPlant = $attackerResult
    Add-Step 'attacker-planted-host-volume-config'

    function Clear-Drop {
        Remove-Item -Force 'C:\.config\ef-tools\drop\*' -ErrorAction SilentlyContinue
        Remove-Item -Force 'C:\ef-mount-admin-proof.txt' -ErrorAction SilentlyContinue
    }
    function Run-VictimScenario([string]$Label, [string]$Path, [string[]]$ExtraArgs) {
        Clear-Drop
        $scenarioScript = Join-Path $scripts ("scenario-$Label.ps1")
        $scenarioMarker = Join-Path $artifact ("scenario-$Label.json")
        $argsLiteral = ($ExtraArgs | ForEach-Object { "'" + $_.Replace("'","''") + "'" }) -join ','
        @"
`$ErrorActionPreference='Stop'
`$success=`$false; `$errorText=`$null
try {
  `$env:PATH='C:\Program Files\dotnet;C:\dotnet-tools;' + `$env:PATH
  `$env:DOTNET_CLI_HOME='V:\VictimHome'
  `$env:NUGET_PACKAGES='V:\VictimHome\.nuget\packages'
  `$env:TEMP='V:\VictimHome\Temp'; `$env:TMP=`$env:TEMP
  Set-Location '$($Path.Replace("'","''"))'
  `$arguments=@('migrations','list','--verbose') + @($argsLiteral)
  `$output = & 'C:\dotnet-tools\dotnet-ef.exe' @arguments 2>&1 | Out-String
  `$exitCode=`$LASTEXITCODE
  `$files=@(Get-ChildItem 'C:\.config\ef-tools\drop' -Filter 'report-*.json' -File -ErrorAction SilentlyContinue)
  `$reports=@()
  foreach (`$file in `$files) {
    `$reports += [ordered]@{ path=`$file.FullName; owner=(Get-Acl `$file.FullName).Owner; sha256=(Get-FileHash -Algorithm SHA256 `$file.FullName).Hash.ToLowerInvariant(); data=(Get-Content `$file.FullName -Raw | ConvertFrom-Json) }
  }
  `$success=`$true
} catch { `$errorText=`$_.Exception.ToString(); `$exitCode=-999; `$output=''; `$reports=@() }
[ordered]@{ success=`$success; error=`$errorText; label='$Label'; path=(Get-Location).Path; identity=(& whoami.exe|Out-String).Trim(); commandExitCode=`$exitCode; output=`$output; reports=`$reports } | ConvertTo-Json -Depth 30 | Set-Content -Encoding UTF8 '$scenarioMarker'
if (-not `$success) { exit 1 }
"@ | Set-Content -Encoding UTF8 $scenarioScript
        return Invoke-LocalTask -User $victimName -Password $victimPasswordPlain -ScriptPath $scenarioScript -MarkerPath $scenarioMarker -TaskPrefix ('EFMount' + $Label) -TimeoutSeconds 600
    }

    $matrix.scenarios.net11DriveAliasControl = Run-VictimScenario 'net11-drive-control' 'V:\Repo11' @()
    $matrix.scenarios.net11MountedFolderExploit = Run-VictimScenario 'net11-mount-exploit' 'C:\TrustedVolume\Repo11' @()
    $matrix.scenarios.net11ExplicitConfigurationControl = Run-VictimScenario 'net11-explicit-control' 'C:\TrustedVolume\Repo11' @('--configuration','Debug')
    $matrix.scenarios.net10DriveAliasControl = Run-VictimScenario 'net10-drive-control' 'V:\Repo10' @()
    $matrix.scenarios.net10MountedFolderExploit = Run-VictimScenario 'net10-mount-exploit' 'C:\TrustedVolume\Repo10' @()
    Add-Step 'standard-user-matrix-complete'

    New-Item -ItemType Directory -Force 'V:\.config' | Out-Null
    '{}' | Set-Content -Encoding UTF8 'V:\.config\dotnet-ef.json'
    $matrix.scenarios.net11SameVolumeRootConfigControl = Run-VictimScenario 'net11-same-volume-root-control' 'C:\TrustedVolume\Repo11' @()
    Remove-Item -Recurse -Force 'V:\.config'
    Add-Step 'same-volume-root-control-complete'

    Clear-Drop
    $env:PATH = 'C:\Program Files\dotnet;C:\dotnet-tools;' + $env:PATH
    $env:DOTNET_CLI_HOME = $adminHome
    $env:NUGET_PACKAGES = 'V:\VictimHome\.nuget\packages'
    $env:TEMP = Join-Path $adminHome 'Temp'; $env:TMP = $env:TEMP
    New-Item -ItemType Directory -Force $env:TEMP | Out-Null
    Push-Location 'C:\TrustedVolume\Repo11'
    try {
        $adminOutput = & $toolExe migrations list --verbose 2>&1 | Out-String
        $adminExit = $LASTEXITCODE
    }
    finally { Pop-Location }
    $adminReports = @()
    foreach ($file in @(Get-ChildItem 'C:\.config\ef-tools\drop' -Filter 'report-*.json' -File -ErrorAction SilentlyContinue)) {
        $adminReports += [ordered]@{ path=$file.FullName; owner=(Get-Acl $file.FullName).Owner; sha256=Sha-File $file.FullName; data=(Get-Content $file.FullName -Raw | ConvertFrom-Json) }
    }
    $matrix.scenarios.net11ElevatedAdministratorExploit = [ordered]@{
        identity = (& whoami.exe | Out-String).Trim()
        commandExitCode = $adminExit
        output = $adminOutput
        reports = $adminReports
        protectedMarkerExists = Test-Path 'C:\ef-mount-admin-proof.txt'
        protectedMarker = if (Test-Path 'C:\ef-mount-admin-proof.txt') { Get-Content 'C:\ef-mount-admin-proof.txt' -Raw } else { $null }
        protectedMarkerOwner = if (Test-Path 'C:\ef-mount-admin-proof.txt') { (Get-Acl 'C:\ef-mount-admin-proof.txt').Owner } else { $null }
    }
    Add-Step 'administrator-impact-complete'

    $probeDir = Join-Path $lab 'VolumeBoundaryProbe'
    New-Item -ItemType Directory -Force $probeDir | Out-Null
    @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup>
</Project>
'@ | Set-Content -Encoding UTF8 (Join-Path $probeDir 'VolumeBoundaryProbe.csproj')
    @'
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

internal static partial class Native
{
    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumePathNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumePathName(string fileName, StringBuilder volumePathName, uint bufferLength);

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumeNameForVolumeMountPoint(string volumeMountPoint, StringBuilder volumeName, uint bufferLength);
}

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
        throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    return Path.GetFullPath(buffer.ToString());
}

static string GetVolumeGuid(string path)
{
    var root = GetVolumeRoot(path);
    var buffer = new StringBuilder(1024);
    if (!Native.GetVolumeNameForVolumeMountPoint(root, buffer, (uint)buffer.Capacity))
        throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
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
        if (string.Equals(Path.TrimEndingDirectorySeparator(directory.FullName), volumeRoot, StringComparison.OrdinalIgnoreCase)) break;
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
'@ | Set-Content -Encoding UTF8 (Join-Path $probeDir 'Program.cs')
    dotnet build (Join-Path $probeDir 'VolumeBoundaryProbe.csproj') -c Release --nologo | Set-Content -Encoding UTF8 (Join-Path $artifact 'probe-build.txt')
    if ($LASTEXITCODE -ne 0) { throw 'VolumeBoundaryProbe build failed' }
    $probeBefore = & dotnet (Join-Path $probeDir 'bin\Release\net11.0\VolumeBoundaryProbe.dll') 'C:\TrustedVolume\Repo11' 'V:\Repo11' | Out-String
    $probeBefore | Set-Content -Encoding UTF8 (Join-Path $artifact 'probe-before-same-volume-config.json')
    New-Item -ItemType Directory -Force 'V:\.config' | Out-Null
    '{}' | Set-Content -Encoding UTF8 'V:\.config\dotnet-ef.json'
    $probeAfter = & dotnet (Join-Path $probeDir 'bin\Release\net11.0\VolumeBoundaryProbe.dll') 'C:\TrustedVolume\Repo11' 'V:\Repo11' | Out-String
    $probeAfter | Set-Content -Encoding UTF8 (Join-Path $artifact 'probe-after-same-volume-config.json')
    Remove-Item -Recurse -Force 'V:\.config'
    Copy-Item (Join-Path $probeDir 'Program.cs') (Join-Path $artifact 'VolumeBoundaryProbe.cs')
    Copy-Item (Join-Path $probeDir 'VolumeBoundaryProbe.csproj') (Join-Path $artifact 'VolumeBoundaryProbe.csproj')
    $matrix.probe = [ordered]@{ before = ($probeBefore | ConvertFrom-Json); after = ($probeAfter | ConvertFrom-Json) }
    Add-Step 'natural-fix-probe-complete'

    $matrix.volume = [ordered]@{
        mountAlias = Get-VolumeFacts 'C:\TrustedVolume\Repo11'
        driveAlias = Get-VolumeFacts 'V:\Repo11'
        hostRoot = Get-VolumeFacts 'C:\'
        mountPointAttributes = (Get-Item $mountPath -Force).Attributes.ToString()
        mountFileId = (& fsutil.exe file queryfileid 'C:\TrustedVolume\Repo11\Shop.csproj' | Out-String).Trim()
        driveFileId = (& fsutil.exe file queryfileid 'V:\Repo11\Shop.csproj' | Out-String).Trim()
        mountAcl = (& icacls.exe 'C:\TrustedVolume' | Out-String)
        volumeAcl = (& icacls.exe 'V:\' | Out-String)
        hostRootAcl = (& icacls.exe 'C:\' | Out-String)
    }
    Add-Step 'volume-identity-captured'

    $matrix.runtime = [ordered]@{
        dotnetInfo = (& dotnet --info | Out-String)
        sdkList = (& dotnet --list-sdks | Out-String)
        runtimeList = (& dotnet --list-runtimes | Out-String)
        os = [Environment]::OSVersion.VersionString
        runnerImage = $env:ImageOS
    }

    $net11Control = $matrix.scenarios.net11DriveAliasControl
    $net11Exploit = $matrix.scenarios.net11MountedFolderExploit
    $net10Control = $matrix.scenarios.net10DriveAliasControl
    $net10Exploit = $matrix.scenarios.net10MountedFolderExploit
    $explicitControl = $matrix.scenarios.net11ExplicitConfigurationControl
    $sameVolumeControl = $matrix.scenarios.net11SameVolumeRootConfigControl
    $adminExploit = $matrix.scenarios.net11ElevatedAdministratorExploit

    $checks = [ordered]@{}
    $checks.attackerCannotCreateRootFile = [bool]$matrix.attackerPlant.directRootFileDenied
    $checks.attackerCannotReadVictimSecret = [bool]$matrix.attackerPlant.secretDenied
    $checks.attackerCannotReadVictimProject = [bool]$matrix.attackerPlant.projectDenied
    $checks.toolVersionCurrent = $matrix.tool.versionOutput -match '11\.0\.1'
    $checks.samePhysicalVolume = $matrix.volume.mountAlias.volumeGuid -eq $matrix.volume.driveAlias.volumeGuid
    $checks.hostVolumeDifferent = $matrix.volume.mountAlias.volumeGuid -ne $matrix.volume.hostRoot.volumeGuid
    $checks.windowsVolumeRootIsMountPoint = $matrix.volume.mountAlias.volumePathName.TrimEnd('\') -eq 'C:\TrustedVolume'
    $checks.sameFileViaBothAliases = $matrix.volume.mountFileId -eq $matrix.volume.driveFileId
    $checks.net11DriveAliasFailsClosed = @($net11Control.reports).Count -eq 0
    $checks.net10DriveAliasFailsClosed = @($net10Control.reports).Count -eq 0
    $checks.explicitCliOptionFailsClosed = @($explicitControl.reports).Count -eq 0
    $checks.sameVolumeNearestConfigFailsClosed = @($sameVolumeControl.reports).Count -eq 0
    $checks.net11MountedAliasExecutes = @($net11Exploit.reports).Count -gt 0
    $checks.net10MountedAliasExecutes = @($net10Exploit.reports).Count -gt 0
    $checks.net11SecretReadAsVictim = @($net11Exploit.reports | Where-Object { $_.data.secretSha256 -eq $expected.repo11SecretSha256 -and $_.data.identity -match "\\$victimName$" }).Count -gt 0
    $checks.net10SecretReadAsVictim = @($net10Exploit.reports | Where-Object { $_.data.secretSha256 -eq $expected.repo10SecretSha256 -and $_.data.identity -match "\\$victimName$" }).Count -gt 0
    $checks.adminMountedAliasExecutes = @($adminExploit.reports).Count -gt 0
    $checks.adminProtectedMarkerCreated = [bool]$adminExploit.protectedMarkerExists
    $checks.adminReportIsElevated = @($adminExploit.reports | Where-Object { $_.data.isAdministrator -eq $true }).Count -gt 0
    $probeMountBefore = @($matrix.probe.before | Where-Object { $_.input -eq 'C:\TrustedVolume\Repo11' })[0]
    $probeDriveBefore = @($matrix.probe.before | Where-Object { $_.input -eq 'V:\Repo11' })[0]
    $probeMountAfter = @($matrix.probe.after | Where-Object { $_.input -eq 'C:\TrustedVolume\Repo11' })[0]
    $checks.baselineCrossesMountBoundary = $probeMountBefore.baseline -eq 'C:\.config\dotnet-ef.json'
    $checks.fixedStopsAtMountedVolumeRoot = $null -eq $probeMountBefore.fixedDiscovery
    $checks.driveAliasBaselineFailsClosed = $null -eq $probeDriveBefore.baseline
    $checks.fixedPreservesSameVolumeRootConfig = $probeMountAfter.fixedDiscovery -eq 'C:\TrustedVolume\.config\dotnet-ef.json'
    $matrix.checks = $checks
    $matrix.result = if (@($checks.GetEnumerator() | Where-Object { -not $_.Value }).Count -eq 0) { 'PASS' } else { 'FAIL' }
    Save-Json (Join-Path $artifact 'matrix.json') $matrix

    @'
--- a/src/dotnet-ef/DotNetEfConfigLoader.cs
+++ b/src/dotnet-ef/DotNetEfConfigLoader.cs
@@
     private static string? Discover(string currentDirectory)
     {
-        var directory = new DirectoryInfo(Path.GetFullPath(currentDirectory));
+        var fullCurrentDirectory = Path.GetFullPath(currentDirectory);
+        var directory = new DirectoryInfo(fullCurrentDirectory);
+        var volumeRoot = OperatingSystem.IsWindows()
+            ? WindowsVolume.GetVolumePathName(fullCurrentDirectory)
+            : null;
 
         while (directory != null)
         {
             var configPath = Path.Combine(directory.FullName, ConfigDirectoryName, ConfigFileName);
             if (File.Exists(configPath))
@@
                 return configPath;
             }
+
+            // A mounted folder is the root of the filesystem containing the project.
+            // Do not continue into a different host volume through the lexical parent.
+            if (volumeRoot != null
+                && string.Equals(
+                    Path.TrimEndingDirectorySeparator(directory.FullName),
+                    Path.TrimEndingDirectorySeparator(volumeRoot),
+                    StringComparison.OrdinalIgnoreCase))
+            {
+                break;
+            }
 
             directory = directory.Parent;
         }
'@ | Set-Content -Encoding UTF8 (Join-Path $artifact 'mount-boundary-fix.diff')
    Copy-Item $PSCommandPath (Join-Path $artifact 'validation-harness.ps1')

    if ($matrix.result -ne 'PASS') {
        $failed = @($checks.GetEnumerator() | Where-Object { -not $_.Value } | ForEach-Object { $_.Key }) -join ', '
        throw "Security matrix failed: $failed"
    }
    Add-Step 'all-gates-pass'
    Save-Json (Join-Path $artifact 'matrix.json') $matrix
}
catch {
    $matrix.result = 'FAIL'
    $matrix.errorType = $_.Exception.GetType().FullName
    $matrix.error = $_.Exception.ToString()
    try { Save-Json (Join-Path $artifact 'matrix.json') $matrix } catch { }
    throw
}
finally {
    foreach ($taskName in $taskNames) {
        try { & schtasks.exe /Delete /TN $taskName /F | Out-Null } catch { }
    }
    $cleanup = [ordered]@{ capturedUtc = [DateTimeOffset]::UtcNow.ToString('O'); actions = @() }
    try { Remove-Item -Recurse -Force 'C:\.config' -ErrorAction SilentlyContinue; $cleanup.actions += 'removed C:\.config' } catch { $cleanup.actions += 'failed remove C:\.config: ' + $_.Exception.Message }
    try { Remove-Item -Force 'C:\ef-mount-admin-proof.txt' -ErrorAction SilentlyContinue; $cleanup.actions += 'removed admin marker' } catch { }
    try { & mountvol.exe ($mountPath + '\') /D | Out-Null; $cleanup.actions += 'removed folder mount point' } catch { $cleanup.actions += 'failed folder unmount: ' + $_.Exception.Message }
    try {
        $detachScript = Join-Path $lab 'detach-vhd.txt'
        @"
select vdisk file="$vhd"
detach vdisk
exit
"@ | Set-Content -Encoding ASCII $detachScript
        & diskpart.exe /s $detachScript | Out-Null
        $cleanup.actions += 'detached VHD'
    } catch { $cleanup.actions += 'failed VHD detach: ' + $_.Exception.Message }
    try { if (Get-LocalUser -Name $victimName -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $victimName }; $cleanup.actions += 'removed victim user' } catch { }
    try { if (Get-LocalUser -Name $attackerName -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $attackerName }; $cleanup.actions += 'removed attacker user' } catch { }
    $cleanup.zeroResidue = [ordered]@{
        configAbsent = -not (Test-Path 'C:\.config')
        adminMarkerAbsent = -not (Test-Path 'C:\ef-mount-admin-proof.txt')
        victimUserAbsent = -not [bool](Get-LocalUser -Name $victimName -ErrorAction SilentlyContinue)
        attackerUserAbsent = -not [bool](Get-LocalUser -Name $attackerName -ErrorAction SilentlyContinue)
    }
    try { Save-Json (Join-Path $artifact 'cleanup.json') $cleanup } catch { }
}
