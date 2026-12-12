Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$loopAnchor = '    foreach ($protectedPath in @($repo10, $repo11, $victimHome)) {'
$loopReplacement = @'
    $currentHarnessSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($protectedPath in @($repo10, $repo11, $victimHome)) {
'@.TrimEnd()
if (-not $content.Contains($loopAnchor)) { throw 'Protected-path ACL loop anchor not found' }
$content = $content.Replace($loopAnchor, $loopReplacement)

$grantAnchor = '"*$($victimSid):(OI)(CI)F" /deny "*$($attackerSid):(OI)(CI)F"'
$grantReplacement = '"*$($victimSid):(OI)(CI)F" "*$($currentHarnessSid):(OI)(CI)F" /deny "*$($attackerSid):(OI)(CI)F"'
if (-not $content.Contains($grantAnchor)) { throw 'Protected-path ACL grant anchor not found' }
$content = $content.Replace($grantAnchor, $grantReplacement)

Set-Content -Path $path -Value $content -Encoding UTF8
