$ErrorActionPreference = 'Stop'

$baseRunner = Join-Path $PSScriptRoot 'run-opaque-workload-broker-20261204.ps1'
$source = Get-Content -LiteralPath $baseRunner -Raw
$needle = '    $payloadText = $payloadText.Replace(''$LASTEXITCODE:'', ''${LASTEXITCODE}:'')'
$insert = @'
    $payloadText = $payloadText.Replace('$Name:', '${Name}:')
    $payloadText = $payloadText.Replace("'net10.0'", "'net10.0-windows'")
    $payloadText = $payloadText.Replace("'net11.0'", "'net11.0-windows'")
'@
if (-not $source.Contains($needle)) {
    throw 'Expected normalization anchor not found in sealed runner.'
}
$patched = $source.Replace($needle, "$needle`r`n$insert")
$tempRunner = Join-Path $env:RUNNER_TEMP 'opaque-workload-broker-wrapper-v4.ps1'
[IO.File]::WriteAllText($tempRunner, $patched, [Text.UTF8Encoding]::new($false))
& pwsh.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $tempRunner
exit $LASTEXITCODE
