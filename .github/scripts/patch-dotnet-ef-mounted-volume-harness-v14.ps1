Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$adminPattern = '(?m)^(\s*)\$adminOutput\s*=\s*&\s*\$toolExe\s+migrations\s+list\s+--verbose\s+2>&1\s*\|\s*Out-String\s*\n\s*\$adminExit\s*=\s*\$LASTEXITCODE\s*$'
$adminRegex = [regex]::new($adminPattern)
if (-not $adminRegex.IsMatch($content)) { throw 'Admin invocation structure not found' }
$content = $adminRegex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{
    param($match)
    $indent = $match.Groups[1].Value
    return $indent + '$adminCommand = ''"'' + $toolExe + ''" migrations list --verbose 2>&1''' + "`n" +
           $indent + '$adminOutput = & cmd.exe /d /s /c $adminCommand | Out-String' + "`n" +
           $indent + '$adminExit = $LASTEXITCODE'
}, 1)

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

Set-Content -Path $path -Value $content -Encoding UTF8
