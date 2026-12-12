Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$pattern = '(?ms)^\s{4}\$currentHarnessSid\s*=.*?^\s{4}\$matrix\.expected\s*=\s*\$expected\s*$'
$regex = [regex]::new($pattern)
if (-not $regex.IsMatch($content)) { throw 'Current allow-only ACL structure not found' }

$replacement = @'
    $currentHarnessSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($protectedPath in @($repo10, $repo11, $victimHome)) {
        # Preserve orchestrator traversal while writing explicit victim/harness ACEs across the existing tree.
        & icacls.exe $protectedPath /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*$($victimSid):(OI)(CI)F" "*$($currentHarnessSid):(OI)(CI)F" /T /C | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Unable to seed explicit ACLs on $protectedPath" }
        foreach ($principalSid in @('S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', $attackerSid)) {
            & icacls.exe $protectedPath /remove:g "*$principalSid" /T /C | Out-Null
            & icacls.exe $protectedPath /remove:d "*$principalSid" /T /C | Out-Null
        }
        & icacls.exe $protectedPath /inheritance:r /T /C | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Unable to finalize ACL hardening on $protectedPath" }
    }
    $matrix.expected = $expected
'@.TrimEnd()

$content = $regex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $replacement }, 1)
Set-Content -Path $path -Value $content -Encoding UTF8
