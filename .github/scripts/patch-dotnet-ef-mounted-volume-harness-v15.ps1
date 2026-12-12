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

Set-Content -Path $path -Value $content -Encoding UTF8
