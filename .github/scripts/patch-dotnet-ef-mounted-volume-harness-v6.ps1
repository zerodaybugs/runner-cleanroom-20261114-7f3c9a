Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$expectedBlock = @'
    $expected = [ordered]@{
        repo11SecretSha256 = Sha-File (Join-Path $repo11 'victim-secret.bin')
        repo10SecretSha256 = Sha-File (Join-Path $repo10 'victim-secret.bin')
    }
'@.TrimEnd()
if (-not $content.Contains($expectedBlock)) { throw 'Expected-hash block not found' }
$content = $content.Replace($expectedBlock, '')

$ownerAnchor = '    & icacls.exe ''V:\'' /setowner "*$victimSid" /T /C | Out-Null'
$replacement = $expectedBlock + "`n" + $ownerAnchor
if (-not $content.Contains($ownerAnchor)) { throw 'Victim ownership anchor not found' }
$content = $content.Replace($ownerAnchor, $replacement)

Set-Content -Path $path -Value $content -Encoding UTF8
