Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$pattern = '(?ms)^    \$expected = \[ordered\]@\{\n        repo11SecretSha256 = Sha-File \(Join-Path \$repo11 ''victim-secret\.bin''\)\n        repo10SecretSha256 = Sha-File \(Join-Path \$repo10 ''victim-secret\.bin''\)\n    \}\n    \$matrix\.expected = \$expected\n'
$match = [regex]::Match($content, $pattern)
if (-not $match.Success) { throw 'Expected-hash block not found' }
$expectedBlock = $match.Value.TrimEnd("`n")
$content = [regex]::Replace($content, $pattern, '', 1)

$ownerAnchor = '    & icacls.exe ''V:\'' /setowner "*$victimSid" /T /C | Out-Null'
if (-not $content.Contains($ownerAnchor)) { throw 'Victim ownership anchor not found' }
$content = $content.Replace($ownerAnchor, $expectedBlock + "`n" + $ownerAnchor)

Set-Content -Path $path -Value $content -Encoding UTF8
