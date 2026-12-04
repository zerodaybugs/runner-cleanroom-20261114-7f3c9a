$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

$repoRoot = (Get-Location).Path
$work = Join-Path $env:RUNNER_TEMP 'opaque-path-alias-20261204'
$receiptDir = Join-Path $work 'receipt'
$sealedDir = Join-Path $work 'sealed-result'
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $receiptDir,$sealedDir | Out-Null

$payloadPath = Join-Path $work 'payload.ps1'
$rc10 = -1
$rc11 = -1
$validationError = $null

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
        $wrappedPayloadKey = [Convert]::FromBase64String((Get-Content -LiteralPath (Join-Path $repoRoot 'sealed/path-alias-20261204.key.enc.b64') -Raw).Trim())
        $payloadKey = $rsa.Decrypt($wrappedPayloadKey, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    }
    finally {
        $rsa.Dispose()
    }
    if ($payloadKey.Length -ne 32) {
        throw 'payload key length invalid'
    }

    $cipherText = ''
    foreach ($index in '00','01','02','03') {
        $partPath = Join-Path $repoRoot "sealed/path-alias-20261204.enc.part$index"
        $cipherText += (Get-Content -LiteralPath $partPath -Raw).Trim()
    }
    if ($cipherText.Length -ne 16000) {
        throw "ciphertext base64 length mismatch: $($cipherText.Length)"
    }
    $payloadCipher = [Convert]::FromBase64String($cipherText)
    if (([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($payloadCipher)).ToLowerInvariant()) -ne 'f5b74e221e5c88ce9c0171656ac70643cc71dccd4399d433c84a3b36b1509569') {
        throw 'ciphertext hash mismatch'
    }

    $payloadIv = [Convert]::FromHexString((Get-Content -LiteralPath (Join-Path $repoRoot 'sealed/path-alias-20261204.iv.hex') -Raw).Trim())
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

    $expectedPayloadHash = (Get-Content -LiteralPath (Join-Path $repoRoot 'sealed/path-alias-20261204.plain.sha256') -Raw).Trim().ToLowerInvariant()
    if ((Get-Sha256 $payloadPath) -ne $expectedPayloadHash) {
        throw 'payload plaintext hash mismatch'
    }

    function Invoke-Lane([string]$Name, [string]$Sdk, [string]$Tfm, [string]$Runtime) {
        $env:SDK_VERSION = $Sdk
        $env:TARGET_FRAMEWORK = $Tfm
        $env:EXPECTED_RUNTIME = $Runtime
        $log = Join-Path $receiptDir ($Name + '.txt')
        $status = Join-Path $receiptDir ($Name + '.status.txt')
        $rc = 0
        try {
            & pwsh.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $payloadPath *> $log
            $rc = $LASTEXITCODE
        }
        catch {
            $_ | Out-String | Add-Content -LiteralPath $log -Encoding utf8
            $rc = 99
        }
        @(
            "lane=$Name",
            "sdk=$Sdk",
            "tfm=$Tfm",
            "runtime=$Runtime",
            "exit_code=$rc"
        ) | Set-Content -LiteralPath $status -Encoding ascii
        return $rc
    }

    $rc10 = Invoke-Lane 'net10' '10.0.404' 'net10.0' '10.0.15'
    $rc11 = Invoke-Lane 'net11' '11.0.100' 'net11.0' '11.0.0'
}
catch {
    $validationError = $_ | Out-String
    $validationError | Set-Content -LiteralPath (Join-Path $receiptDir 'runner-error.txt') -Encoding utf8
}
finally {
    @{
        schema = 'opaque-path-alias-validation-v1'
        run_id = $env:GITHUB_RUN_ID
        run_attempt = $env:GITHUB_RUN_ATTEMPT
        source_sha = $env:GITHUB_SHA
        payload_sha256 = if (Test-Path $payloadPath) { Get-Sha256 $payloadPath } else { $null }
        net10_exit_code = $rc10
        net11_exit_code = $rc11
        runner_error = -not [string]::IsNullOrWhiteSpace($validationError)
        generated_utc = [DateTime]::UtcNow.ToString('O')
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $receiptDir 'manifest.json') -Encoding utf8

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

    $resultPublicPem = Get-Content -LiteralPath (Join-Path $repoRoot 'sealed/path-alias-20261204.result-public.pem') -Raw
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
        'schema=opaque-path-alias-result-v1',
        "result_plain_sha256=$(Get-Sha256 $plainZip)",
        "result_cipher_sha256=$(Get-Sha256 $cipherPath)",
        "result_key_cipher_sha256=$(Get-Sha256 $wrappedKeyPath)",
        "net10_exit_code=$rc10",
        "net11_exit_code=$rc11",
        "runner_error=$(-not [string]::IsNullOrWhiteSpace($validationError))"
    ) | Set-Content -LiteralPath (Join-Path $sealedDir 'result.metadata.txt') -Encoding ascii

    Remove-Item -LiteralPath $payloadPath,$plainZip -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $receiptDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'SEALED_VALIDATION_COMPLETE=1'
Write-Host "NET10_EXIT_CODE=$rc10"
Write-Host "NET11_EXIT_CODE=$rc11"
Write-Host "RUNNER_ERROR=$(-not [string]::IsNullOrWhiteSpace($validationError))"
exit 0
