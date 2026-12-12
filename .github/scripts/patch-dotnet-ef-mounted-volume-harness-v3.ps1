Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

# Repair every escaped variable immediately followed by ':' inside generated PowerShell scripts.
$content = [regex]::Replace(
    $content,
    '`\$([A-Za-z_][A-Za-z0-9_]*):',
    [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        return '`${' + $match.Groups[1].Value + '}:'
    })
# Repair the same parser hazard in the outer harness if present.
$content = [regex]::Replace(
    $content,
    '(?<!`)\$([A-Za-z_][A-Za-z0-9_]*):',
    [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        return '${' + $match.Groups[1].Value + '}:'
    })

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

$oldMount = @'
    $volumeGuid = (& mountvol.exe 'V:\' '/L' | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($volumeGuid)) { throw 'Unable to resolve V: volume GUID' }
    Invoke-Checked 'mountvol.exe' @($mountPath + '\', $volumeGuid)
'@
$oldMount = $oldMount.Replace('V:\\', 'V:\').Replace("+ '\\'", "+ '\'")
# A PowerShell here-string treats backslashes literally; reduce any remaining doubled literals.
$oldMount = $oldMount.Replace('V:\', 'V:\').Replace("+ '\\'", "+ '\'")
$newMount = @'
    $partition = Get-Partition -DriveLetter V
    Add-PartitionAccessPath -DiskNumber $partition.DiskNumber -PartitionNumber $partition.PartitionNumber -AccessPath ($mountPath + '\')
    $volumeGuid = (Get-Volume -DriveLetter V).Path
    if ([string]::IsNullOrWhiteSpace($volumeGuid)) { throw 'Unable to resolve V: volume GUID' }
'@
$newMount = $newMount.Replace("+ '\\'", "+ '\'")

# Match by the three semantic lines, independent of newline style and slash-string construction.
$mountPattern = '(?ms)^\s{4}\$volumeGuid = \(& mountvol\.exe ''V:\\'' ''/L'' \| Out-String\)\.Trim\(\)\n\s{4}if \(\[string\]::IsNullOrWhiteSpace\(\$volumeGuid\)\) \{ throw ''Unable to resolve V: volume GUID'' \}\n\s{4}Invoke-Checked ''mountvol\.exe'' @\(\$mountPath \+ ''\\'', \$volumeGuid\)'
$mountRegex = [regex]::new($mountPattern)
if ($mountRegex.IsMatch($content)) {
    $content = $mountRegex.Replace($content, $newMount.TrimEnd(), 1)
}
elseif ($content.Contains($oldMount.TrimEnd())) {
    $content = $content.Replace($oldMount.TrimEnd(), $newMount.TrimEnd())
}
else {
    throw 'Original mount block not found'
}

$cleanupPattern = '(?m)^\s{4}try \{ & mountvol\.exe \(\$mountPath \+ ''\\''\) /D \| Out-Null; \$cleanup\.actions \+= ''removed folder mount point'' \} catch \{ \$cleanup\.actions \+= ''failed folder unmount: '' \+ \$_\.Exception\.Message \}$'
$newCleanup = "    try { `$partition = Get-Partition -DriveLetter V; Remove-PartitionAccessPath -DiskNumber `$partition.DiskNumber -PartitionNumber `$partition.PartitionNumber -AccessPath (`$mountPath + '\'); `$cleanup.actions += 'removed folder mount point' } catch { `$cleanup.actions += 'failed folder unmount: ' + `$_.Exception.Message }"
$cleanupRegex = [regex]::new($cleanupPattern)
if (-not $cleanupRegex.IsMatch($content)) { throw 'Original cleanup mount block not found' }
$content = $cleanupRegex.Replace($content, $newCleanup, 1)

Set-Content -Path $path -Value $content -Encoding UTF8
