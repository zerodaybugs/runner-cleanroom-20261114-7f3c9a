Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace('$path:', '${path}:')
$content = $content.Replace('$attackerSid:', '${attackerSid}:')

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

$pattern = '(?s)function Invoke-LocalTask \{.*?\r?\n\}\r?\n\r?\nAdd-Type'
$regex = [regex]::new($pattern)
if (-not $regex.IsMatch($content)) { throw 'Invoke-LocalTask function pattern not found' }
$content = $regex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $replacement + "`r`n`r`nAdd-Type" }, 1)
Set-Content -Path $path -Value $content -Encoding UTF8
