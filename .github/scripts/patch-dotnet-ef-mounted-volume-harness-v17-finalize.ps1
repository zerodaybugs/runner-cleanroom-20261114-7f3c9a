Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

# Move the source-generated P/Invoke type after all top-level statements. The original
# probe put a type declaration before top-level local functions, which is invalid C#.
$nativePattern = '(?ms)^(internal static partial class Native\s*\{.*?^\})\s*\n\s*(static string\? Baseline)'
$nativeRegex = [regex]::new($nativePattern)
$nativeMatch = $nativeRegex.Match($content)
if (-not $nativeMatch.Success) { throw 'VolumeBoundaryProbe Native class block not found' }
$nativeClass = $nativeMatch.Groups[1].Value
$content = $nativeRegex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $match.Groups[2].Value }, 1)

$consoleAnchor = 'Console.WriteLine(JsonSerializer.Serialize(rows, new JsonSerializerOptions { WriteIndented = true }));'
if (-not $content.Contains($consoleAnchor)) { throw 'VolumeBoundaryProbe console anchor not found' }
$content = $content.Replace($consoleAnchor, $consoleAnchor + "`n`n" + $nativeClass)

# Do not depend on the exact form of earlier cleanup patches. Insert one final forced,
# idempotent cleanup immediately before zero-residue evaluation.
$cleanupAnchor = '    $cleanup.zeroResidue = [ordered]@{'
if (-not $content.Contains($cleanupAnchor)) { throw 'Cleanup zero-residue anchor not found' }

$forcedCleanup = @'
    try {
        if (Test-Path 'C:\.config') {
            try { & dotnet.exe build-server shutdown | Out-Null } catch { }
            & takeown.exe /F 'C:\.config' /R /D Y | Out-Null
            & icacls.exe 'C:\.config' /reset /T /C | Out-Null
            & icacls.exe 'C:\.config' /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
            & attrib.exe -R -S -H 'C:\.config' /S /D 2>$null
            Remove-Item -LiteralPath 'C:\.config' -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path 'C:\.config') {
                & cmd.exe /d /s /c 'rd /s /q "C:\.config"'
            }
            if (Test-Path 'C:\.config') { throw 'C:\.config still exists after forced cleanup' }
        }
        $cleanup.actions += 'forced final C:\.config cleanup'
    } catch { $cleanup.actions += 'failed forced final C:\.config cleanup: ' + $_.Exception.Message }
'@.TrimEnd()

$content = $content.Replace($cleanupAnchor, $forcedCleanup + "`n" + $cleanupAnchor)

Set-Content -Path $path -Value $content -Encoding UTF8
