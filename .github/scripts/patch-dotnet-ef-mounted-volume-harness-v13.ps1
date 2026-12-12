Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$oldAdmin = @'
        $adminOutput = & $toolExe migrations list --verbose 2>&1 | Out-String
        $adminExit = $LASTEXITCODE
'@.TrimEnd()
$newAdmin = @'
        $adminCommand = '"' + $toolExe + '" migrations list --verbose 2>&1'
        $adminOutput = & cmd.exe /d /s /c $adminCommand | Out-String
        $adminExit = $LASTEXITCODE
'@.TrimEnd()
if (-not $content.Contains($oldAdmin)) { throw 'Admin invocation block not found' }
$content = $content.Replace($oldAdmin, $newAdmin)

$cleanupPattern = "(?m)^\s{4}try \{ Remove-Item -Recurse -Force 'C:\\\\.config' -ErrorAction SilentlyContinue; \\$cleanup\\.actions \\+= 'removed C:\\\\.config' \} catch \{ \\$cleanup\\.actions \\+= 'failed remove C:\\\\.config: ' \+ \\$_\\.Exception\\.Message \}$"
$cleanupReplacement = @'
    try {
        if (Test-Path 'C:\.config') {
            & takeown.exe /F 'C:\.config' /R /D Y | Out-Null
            & icacls.exe 'C:\.config' /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' /T /C | Out-Null
            Remove-Item -Recurse -Force 'C:\.config' -ErrorAction Stop
        }
        $cleanup.actions += 'removed C:\.config'
    } catch { $cleanup.actions += 'failed remove C:\.config: ' + $_.Exception.Message }
'@.TrimEnd()
$cleanupRegex = [regex]::new($cleanupPattern)
if ($cleanupRegex.IsMatch($content)) {
    $content = $cleanupRegex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $cleanupReplacement }, 1)
}
elseif (-not $content.Contains("takeown.exe /F 'C:\.config'")) {
    throw 'C:\.config cleanup block not found'
}

Set-Content -Path $path -Value $content -Encoding UTF8
