Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$pattern = @'
(?ms)^\s{4}\$expected\s*=\s*\[ordered\]@\{\s*\n\s{8}repo11SecretSha256\s*=\s*Sha-File\s*\(Join-Path\s+\$repo11\s+'victim-secret\.bin'\)\s*\n\s{8}repo10SecretSha256\s*=\s*Sha-File\s*\(Join-Path\s+\$repo10\s+'victim-secret\.bin'\)\s*\n\s{4}\}
'@.Trim()
$regex = [regex]::new($pattern)
$match = $regex.Match($content)
if (-not $match.Success) { throw 'Expected-hash structure not found' }
$expectedBlock = $match.Value.TrimEnd()
$content = $regex.Replace($content, '', 1)

$ownerAnchor = '    & icacls.exe ''V:\'' /setowner "*$victimSid" /T /C | Out-Null'
if (-not $content.Contains($ownerAnchor)) { throw 'Victim ownership anchor not found' }
$content = $content.Replace($ownerAnchor, $expectedBlock + "`n" + $ownerAnchor)

Set-Content -Path $path -Value $content -Encoding UTF8
