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

# The projects do not use workloads. Disable SDK advertising/workload verification and persistent build servers.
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
$env:MSBUILDDISABLENODEREUSE = '1'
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
  `$env:MSBUILDDISABLENODEREUSE='1'
'@.TrimEnd()
if (-not $content.Contains($childAnchor)) { throw 'Secondary-script environment anchor not found' }
$content = $content.Replace($childAnchor, $childInsert)

$content = $content.Replace(" restore --nologo 2>&1", " restore --nologo /nodeReuse:false /p:UseSharedCompilation=false /p:MSBuildEnableWorkloadResolver=false 2>&1")
$content = $content.Replace(" build --no-restore --nologo 2>&1", " build --no-restore --nologo /nodeReuse:false /p:UseSharedCompilation=false /p:MSBuildEnableWorkloadResolver=false 2>&1")
$content = $content.Replace("`$arguments=@('migrations','list','--verbose') + @(`$argsLiteral)", "`$arguments=@('migrations','list','--verbose','--no-build') + @(`$argsLiteral)")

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

# A newly formatted NTFS volume grants BUILTIN\Users read access by default. Remove that implicit shortcut from the victim project/home trees and explicitly deny the attacker SID.
$aclAnchor = '    & icacls.exe ''V:\'' /setowner "*$victimSid" /T /C | Out-Null'
$aclInsert = @'
    & icacls.exe 'V:\' /setowner "*$victimSid" /T /C | Out-Null
    foreach ($protectedPath in @($repo10, $repo11, $victimHome)) {
        & icacls.exe $protectedPath /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$($victimSid):(OI)(CI)F" /deny "*$($attackerSid):(OI)(CI)F" /T /C | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Unable to harden ACL on $protectedPath" }
    }
'@.TrimEnd()
if (-not $content.Contains($aclAnchor)) { throw 'Victim ACL anchor not found' }
$content = $content.Replace($aclAnchor, $aclInsert)

# dotnet-ef emits its banner through native stderr. Capture it without turning the banner into a terminating error.
$toolVersionPattern = '(?m)^\s{8}versionOutput = \(& \$toolExe --version \| Out-String\)\.Trim\(\)$'
$toolVersionReplacement = '        versionOutput = (& cmd.exe /d /s /c (''"'' + $toolExe + ''" --version 2>&1'') | Out-String).Trim()'
$content = [regex]::Replace($content, $toolVersionPattern, $toolVersionReplacement, 1)

$cleanupPattern = '(?m)^\s{4}try \{ & mountvol\.exe \(\$mountPath \+ ''\\''\) /D \| Out-Null; \$cleanup\.actions \+= ''removed folder mount point'' \} catch \{ \$cleanup\.actions \+= ''failed folder unmount: '' \+ \$_\.Exception\.Message \}$'
$newCleanup = @'
    try { $partition = Get-Partition -DriveLetter V; Remove-PartitionAccessPath -DiskNumber $partition.DiskNumber -PartitionNumber $partition.PartitionNumber -AccessPath ($mountPath + '\'); $cleanup.actions += 'removed folder mount point' } catch { $cleanup.actions += 'failed folder unmount: ' + $_.Exception.Message }
'@
$newCleanup = $newCleanup.Replace("+ '\\'", "+ '\'").TrimEnd()
$cleanupRegex = [regex]::new($cleanupPattern)
if (-not $cleanupRegex.IsMatch($content)) { throw 'Original cleanup mount block not found' }
$content = $cleanupRegex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $newCleanup }, 1)

# The attacker owns C:\.config during the test. Cleanup must explicitly take ownership before removal.
$configCleanupPattern = "(?m)^\s{4}try \{ Remove-Item -Recurse -Force 'C:\\\\.config' -ErrorAction SilentlyContinue; \\$cleanup\\.actions \\+= 'removed C:\\\\.config' \\} catch \\{ \\$cleanup\\.actions \\+= 'failed remove C:\\\\.config: ' \\+ \\$_\\.Exception\\.Message \\}$"
$configCleanupReplacement = @'
    try {
        if (Test-Path 'C:\.config') {
            & takeown.exe /F 'C:\.config' /R /D Y | Out-Null
            & icacls.exe 'C:\.config' /grant:r '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
            Remove-Item -Recurse -Force 'C:\.config' -ErrorAction Stop
        }
        $cleanup.actions += 'removed C:\.config'
    } catch { $cleanup.actions += 'failed remove C:\.config: ' + $_.Exception.Message }
'@.TrimEnd()
$content = [regex]::Replace($content, $configCleanupPattern, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $configCleanupReplacement }, 1)

Set-Content -Path $path -Value $content -Encoding UTF8
