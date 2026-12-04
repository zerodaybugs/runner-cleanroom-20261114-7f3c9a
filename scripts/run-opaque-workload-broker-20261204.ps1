$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

$repoRoot = (Get-Location).Path
$work = Join-Path $env:RUNNER_TEMP 'opaque-workload-broker-20261204'
$receiptDir = Join-Path $work 'receipt'
$sealedDir = Join-Path $work 'sealed-result'
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $receiptDir,$sealedDir | Out-Null

$payloadPath = Join-Path $work 'payload.ps1'
$payloadLog = Join-Path $receiptDir 'payload.log.txt'
$payloadExit = -1
$runnerError = $null
$sealedPayloadHash = $null
$normalizedPayloadHash = $null

try {
    if ([string]::IsNullOrWhiteSpace($env:WRAPPING_KEY_B64)) {
        throw 'sealed runner key unavailable'
    }

    $wrappingKey = [Convert]::FromBase64String($env:WRAPPING_KEY_B64)
    if ($wrappingKey.Length -ne 32) {
        throw 'sealed runner key length invalid'
    }

    $wrappedPrivate = [IO.File]::ReadAllBytes((Join-Path $repoRoot 'bootstrap/private.pem.enc'))
    $wrapIv = [Convert]::FromHexString((Get-Content -LiteralPath (Join-Path $repoRoot 'bootstrap/private.iv.hex') -Raw).Trim())
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $wrappingKey
        $aes.IV = $wrapIv
        $decryptor = $aes.CreateDecryptor()
        try {
            $privatePemBytes = $decryptor.TransformFinalBlock($wrappedPrivate, 0, $wrappedPrivate.Length)
        }
        finally {
            $decryptor.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }

    $rsa = [Security.Cryptography.RSA]::Create()
    try {
        $rsa.ImportFromPem([Text.Encoding]::ASCII.GetString($privatePemBytes))
        $wrappedPayloadKey = [Convert]::FromBase64String((Get-Content -LiteralPath (Join-Path $repoRoot 'sealed/workload-broker-20261204.key.enc.b64') -Raw).Trim())
        $payloadKey = $rsa.Decrypt($wrappedPayloadKey, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    }
    finally {
        $rsa.Dispose()
    }
    if ($payloadKey.Length -ne 32) {
        throw 'payload key length invalid'
    }

    $cipherText = ''
    foreach ($index in '00','01','02','03','04','05','06') {
        $partPath = Join-Path $repoRoot "sealed/workload-broker-20261204.enc.part$index"
        $cipherText += (Get-Content -LiteralPath $partPath -Raw).Trim()
    }
    if ($cipherText.Length -ne 31660) {
        throw "ciphertext base64 length mismatch: $($cipherText.Length)"
    }
    $payloadCipher = [Convert]::FromBase64String($cipherText)
    $cipherHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($payloadCipher)).ToLowerInvariant()
    if ($cipherHash -ne '04ca3de771fe9481fa7a7a2f7d025f482ffe69ea23b76dec5cf6bfea670c2caa') {
        throw 'ciphertext hash mismatch'
    }

    $payloadIv = [Convert]::FromHexString((Get-Content -LiteralPath (Join-Path $repoRoot 'sealed/workload-broker-20261204.iv.hex') -Raw).Trim())
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $payloadKey
        $aes.IV = $payloadIv
        $decryptor = $aes.CreateDecryptor()
        try {
            $payloadBytes = $decryptor.TransformFinalBlock($payloadCipher, 0, $payloadCipher.Length)
        }
        finally {
            $decryptor.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }
    [IO.File]::WriteAllBytes($payloadPath, $payloadBytes)

    $expectedPayloadHash = (Get-Content -LiteralPath (Join-Path $repoRoot 'sealed/workload-broker-20261204.plain.sha256') -Raw).Trim().ToLowerInvariant()
    $sealedPayloadHash = Get-Sha256 $payloadPath
    if ($sealedPayloadHash -ne $expectedPayloadHash) {
        throw 'payload plaintext hash mismatch'
    }

    $payloadText = [IO.File]::ReadAllText($payloadPath)
    $payloadText = $payloadText.Replace('$LASTEXITCODE:', '${LASTEXITCODE}:')
    [IO.File]::WriteAllText($payloadPath, $payloadText, [Text.UTF8Encoding]::new($false))
    $normalizedPayloadHash = Get-Sha256 $payloadPath

    try {
        & pwsh.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $payloadPath *> $payloadLog
        $payloadExit = $LASTEXITCODE
    }
    catch {
        $_ | Out-String | Add-Content -LiteralPath $payloadLog -Encoding utf8
        $payloadExit = 99
    }

    $logText = if (Test-Path $payloadLog) { Get-Content -LiteralPath $payloadLog -Raw } else { '' }
    $summaryMatch = [regex]::Match($logText, '(?m)^SUMMARY_PATH=(.+)$')
    $transcriptMatch = [regex]::Match($logText, '(?m)^TRANSCRIPT_PATH=(.+)$')
    if ($summaryMatch.Success) {
        $summarySource = $summaryMatch.Groups[1].Value.Trim()
        if (Test-Path -LiteralPath $summarySource) {
            Copy-Item -LiteralPath $summarySource -Destination (Join-Path $receiptDir 'broker-summary.json')
        }
    }
    if ($transcriptMatch.Success) {
        $transcriptSource = $transcriptMatch.Groups[1].Value.Trim()
        if (Test-Path -LiteralPath $transcriptSource) {
            Copy-Item -LiteralPath $transcriptSource -Destination (Join-Path $receiptDir 'broker-validation.txt')
        }
    }

    if (-not (Test-Path -LiteralPath (Join-Path $receiptDir 'broker-summary.json'))) {
        $foundSummary = Get-ChildItem -LiteralPath $env:RUNNER_TEMP -Filter 'broker-summary.json' -Recurse -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($foundSummary) { Copy-Item -LiteralPath $foundSummary.FullName -Destination (Join-Path $receiptDir 'broker-summary.json') }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $receiptDir 'broker-validation.txt'))) {
        $foundTranscript = Get-ChildItem -LiteralPath $env:RUNNER_TEMP -Filter 'broker-validation.txt' -Recurse -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($foundTranscript) { Copy-Item -LiteralPath $foundTranscript.FullName -Destination (Join-Path $receiptDir 'broker-validation.txt') }
    }
}
catch {
    $runnerError = $_ | Out-String
    $runnerError | Set-Content -LiteralPath (Join-Path $receiptDir 'runner-error.txt') -Encoding utf8
}
finally {
    @{
        schema = 'opaque-workload-broker-wrapper-v2'
        run_id = $env:GITHUB_RUN_ID
        run_attempt = $env:GITHUB_RUN_ATTEMPT
        source_sha = $env:GITHUB_SHA
        sealed_payload_sha256 = $sealedPayloadHash
        normalized_payload_sha256 = $normalizedPayloadHash
        payload_exit_code = $payloadExit
        runner_error = -not [string]::IsNullOrWhiteSpace($runnerError)
        generated_utc = [DateTime]::UtcNow.ToString('O')
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $receiptDir 'wrapper-manifest.json') -Encoding utf8

    Get-ChildItem -LiteralPath $receiptDir -File | Sort-Object Name | ForEach-Object {
        "$(Get-Sha256 $_.FullName)  $($_.Name)"
    } | Set-Content -LiteralPath (Join-Path $receiptDir 'SHA256SUMS.txt') -Encoding ascii

    $plainZip = Join-Path $work 'result.zip'
    Compress-Archive -Path (Join-Path $receiptDir '*') -DestinationPath $plainZip -CompressionLevel Optimal -Force

    $resultKey = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
    $resultIv = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
    $plainBytes = [IO.File]::ReadAllBytes($plainZip)
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $resultKey
        $aes.IV = $resultIv
        $encryptor = $aes.CreateEncryptor()
        try {
            $cipherBytes = $encryptor.TransformFinalBlock($plainBytes, 0, $plainBytes.Length)
        }
        finally {
            $encryptor.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }

    $resultPublicPem = Get-Content -LiteralPath (Join-Path $repoRoot 'sealed/workload-broker-20261204.result-public.pem') -Raw
    $resultRsa = [Security.Cryptography.RSA]::Create()
    try {
        $resultRsa.ImportFromPem($resultPublicPem)
        $wrappedResultKey = $resultRsa.Encrypt($resultKey, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    }
    finally {
        $resultRsa.Dispose()
    }

    $cipherPath = Join-Path $sealedDir 'result.enc'
    $wrappedKeyPath = Join-Path $sealedDir 'result.key.enc'
    [IO.File]::WriteAllBytes($cipherPath, $cipherBytes)
    [IO.File]::WriteAllBytes($wrappedKeyPath, $wrappedResultKey)
    [Convert]::ToHexString($resultIv).ToLowerInvariant() | Set-Content -LiteralPath (Join-Path $sealedDir 'result.iv.hex') -Encoding ascii
    @(
        'schema=opaque-workload-broker-result-v2',
        "result_plain_sha256=$(Get-Sha256 $plainZip)",
        "result_cipher_sha256=$(Get-Sha256 $cipherPath)",
        "result_key_cipher_sha256=$(Get-Sha256 $wrappedKeyPath)",
        "payload_exit_code=$payloadExit",
        "runner_error=$(-not [string]::IsNullOrWhiteSpace($runnerError))"
    ) | Set-Content -LiteralPath (Join-Path $sealedDir 'result.metadata.txt') -Encoding ascii

    Remove-Item -LiteralPath $payloadPath,$plainZip -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $receiptDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'SEALED_WORKLOAD_BROKER_VALIDATION_COMPLETE=1'
Write-Host "PAYLOAD_EXIT_CODE=$payloadExit"
Write-Host "RUNNER_ERROR=$(-not [string]::IsNullOrWhiteSpace($runnerError))"
exit 0
