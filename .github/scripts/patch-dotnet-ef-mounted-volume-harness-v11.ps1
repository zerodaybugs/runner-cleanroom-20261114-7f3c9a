Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$old = @'
  & icacls.exe 'C:\.config' /inheritance:r /grant:r '*$attackerSid:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /T | Out-Null
  & icacls.exe 'C:\.config\ef-tools\drop' /grant:r '*S-1-5-32-545:(OI)(CI)M' /T | Out-Null
'@.TrimEnd()

$new = @'
  # Existing files need object-effective ACEs; future files need inheritable ACEs.
  & icacls.exe 'C:\.config' /grant:r '*$attackerSid:F' '*S-1-5-18:F' '*S-1-5-32-544:RX' '*S-1-5-32-545:RX' /T /C | Out-Null
  if (`$LASTEXITCODE -ne 0) { throw 'Unable to seed C:\.config ACLs' }
  & icacls.exe 'C:\.config' /inheritance:r /T /C | Out-Null
  & icacls.exe 'C:\.config' /grant:r '*$attackerSid:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)RX' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
  & icacls.exe 'C:\.config\ef-tools\drop' /grant:r '*$attackerSid:F' '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:M' /T /C | Out-Null
  & icacls.exe 'C:\.config\ef-tools\drop' /grant:r '*$attackerSid:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
'@.TrimEnd()

if (-not $content.Contains($old)) { throw 'Original attacker config ACL block not found' }
$content = $content.Replace($old, $new)
Set-Content -Path $path -Value $content -Encoding UTF8
