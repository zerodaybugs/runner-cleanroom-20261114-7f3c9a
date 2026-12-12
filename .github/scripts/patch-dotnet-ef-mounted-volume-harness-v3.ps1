Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

# Repair only true interpolation hazards. Do not rewrite valid scope variables such as $env: and $script:.
$content = $content.Replace('$path:', '${path}:')
$content = $content.Replace('$attackerSid:', '${attackerSid}:')
$content = $content.Replace('`$repo:', '`${repo}:')

# Native dotnet writes first-run/workload diagnostics to stderr even when the command can continue.
# The generated child scripts check every native exit code explicitly, so do not promote native stderr records to terminating PowerShell errors.
$content = $content.Replace('`$ErrorActionPreference=''Stop''', '`$ErrorActionPreference=''Continue''')

# The projects do not use workloads. Disable SDK advertising/workload verification so the lab exercises EF tooling rather than per-user first-run workload state.
$envAnchor = '$ProgressPreference = ''SilentlyContinue'''
$envInsert = @'
$ProgressPreference = 'SilentlyContinue'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
$env:DOTNET_SKIP_WORKLOAD_INTEGRITY_CHECK = 'true'
$env:DOTNET_SDK_VULNERABILITY_CHECK_DISABLE = 'true'
$env:MSBuildEnableWorkloadResolver = 'false'
'@.TrimEnd()
if (-not $content.Contains($envAnchor)) { throw 'Environment anchor not found' }
$content = $content.Replace($envAnchor, $envInsert)

# Start-Process -Credential builds the target user's environment. Put the same switches directly in every generated victim/scenario script.
$childAnchor = '  `$env:PATH=''C:\Program Files\dotnet;C:\dotnet-tools;'' + `$env:PATH'
$childInsert = @'
  `$env:PATH='C:\Program Files\dotnet;C:\dotnet-tools;' + `$env:PATH
  `$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1'
  `$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
  `$env:DOTNET_NOLOGO='1'
  `$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='true'
  `$env:DOTNET_SKIP_WORKLOAD_INTEGRITY_CHECK='true'
  `$env:DOTNET_SDK_VULNERABILITY_CHECK_DISABLE='true'
  `$env:MSBuildEnableWorkloadResolver='false'
'@.TrimEnd()
if (-not $content.Contains($childAnchor)) { throw 'Secondary-script environment anchor not found' }
$content = $content.Replace($childAnchor, $childInsert)

$content = $content.Replace(" restore --nologo 2>&1", " restore --nologo /p:MSBuildEnableWorkloadResolver=false 2>&1")
$content = $content.Replace(" build --no-restore --nologo 2>&1", " build --no-restore --nologo /p:MSBuildEnableWorkloadResolver=false 2>&1")

$replacement = @'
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
    $powershell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $securePassword = ConvertTo-SecureString $Password -AsPlainText -Force
    $credential = [pscredential]::new("$env:COMPUTERNAME\$User", $securePassword)
    $arguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath)
    $process = Start-Process -FilePath $powershell -Credential $credential -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
    if ($process.ExitCode -ne 0 -and -not (Test-Path $MarkerPath)) {
        throw "Secondary-logon process $TaskPrefix exited $($process.ExitCode) without marker"
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $MarkerPath) { break }
        Start-Sleep -Milliseconds 250
    }
    if (-not (Test-Path $MarkerPath)) {
        throw "Secondary-logon process $TaskPrefix exited $($process.ExitCode) without marker"
    }
    $result = Get-Content $MarkerPath -Raw | ConvertFrom-Json
    if (-not $result.success) {
        throw "Secondary-logon process $TaskPrefix failed: $($result.error)"
    }
    return $result
}
'@

$pattern = '(?s)function Invoke-LocalTask \{.*?\n\}\n\nAdd-Type'
$regex = [regex]::new($pattern)
if (-not $regex.IsMatch($content)) { throw 'Invoke-LocalTask function pattern not found' }
$content = $regex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $replacement + "`n`nAdd-Type" }, 1)

$newMount = @'
    $partition = Get-Partition -DriveLetter V
    Add-PartitionAccessPath -DiskNumber $partition.DiskNumber -PartitionNumber $partition.PartitionNumber -AccessPath ($mountPath + '\')
    $volumeGuid = (Get-Volume -DriveLetter V).Path
    if ([string]::IsNullOrWhiteSpace($volumeGuid)) { throw 'Unable to resolve V: volume GUID' }
'@
$newMount = $newMount.Replace("+ '\\'", "+ '\'")
$mountPattern = '(?ms)^\s{4}\$volumeGuid = \(& mountvol\.exe ''V:\\'' ''/L'' \| Out-String\)\.Trim\(\)\n\s{4}if \(\[string\]::IsNullOrWhiteSpace\(\$volumeGuid\)\) \{ throw ''Unable to resolve V: volume GUID'' \}\n\s{4}Invoke-Checked ''mountvol\.exe'' @\(\$mountPath \+ ''\\'', \$volumeGuid\)'
$mountRegex = [regex]::new($mountPattern)
if (-not $mountRegex.IsMatch($content)) { throw 'Original mount block not found' }
$content = $mountRegex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $newMount.TrimEnd() }, 1)

$cleanupPattern = '(?m)^\s{4}try \{ & mountvol\.exe \(\$mountPath \+ ''\\''\) /D \| Out-Null; \$cleanup\.actions \+= ''removed folder mount point'' \} catch \{ \$cleanup\.actions \+= ''failed folder unmount: '' \+ \$_\.Exception\.Message \}$'
$newCleanup = @'
    try { $partition = Get-Partition -DriveLetter V; Remove-PartitionAccessPath -DiskNumber $partition.DiskNumber -PartitionNumber $partition.PartitionNumber -AccessPath ($mountPath + '\'); $cleanup.actions += 'removed folder mount point' } catch { $cleanup.actions += 'failed folder unmount: ' + $_.Exception.Message }
'@
$newCleanup = $newCleanup.Replace("+ '\\'", "+ '\'").TrimEnd()
$cleanupRegex = [regex]::new($cleanupPattern)
if (-not $cleanupRegex.IsMatch($content)) { throw 'Original cleanup mount block not found' }
$content = $cleanupRegex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $newCleanup }, 1)

Set-Content -Path $path -Value $content -Encoding UTF8
