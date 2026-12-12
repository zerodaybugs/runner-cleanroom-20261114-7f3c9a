Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$pattern = '(?ms)^\s{2}& icacls\.exe ''C:\\\.config'' .*?\n\s{2}& icacls\.exe ''C:\\\.config\\ef-tools\\drop'' .*?$'
$regex = [regex]::new($pattern)
if (-not $regex.IsMatch($content)) { throw 'Attacker config ACL structure not found' }

$new = @'
  # Existing config files require object-effective read ACEs for victim consumers.
  & icacls.exe 'C:\.config' /grant:r '*${attackerSid}:F' '*S-1-5-18:F' '*S-1-5-32-544:RX' '*S-1-5-32-545:RX' /T /C | Out-Null
  if (`$LASTEXITCODE -ne 0) { throw 'Unable to seed C:\.config ACLs' }
  & icacls.exe 'C:\.config' /inheritance:r /T /C | Out-Null
  & icacls.exe 'C:\.config' /grant:r '*${attackerSid}:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)RX' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
  & icacls.exe 'C:\.config\ef-tools\drop' /grant:r '*${attackerSid}:F' '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:M' /T /C | Out-Null
  & icacls.exe 'C:\.config\ef-tools\drop' /grant:r '*${attackerSid}:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
'@.TrimEnd()

$content = $regex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $new }, 1)
Set-Content -Path $path -Value $content -Encoding UTF8
