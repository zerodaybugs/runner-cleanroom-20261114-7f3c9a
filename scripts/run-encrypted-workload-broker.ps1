param(
    [Parameter(Mandatory = $true)][string]$SdkVersion,
    [Parameter(Mandatory = $true)][string]$RepeatId
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

$root = (Get-Location).Path
$payloadKey = $null
$payloadExitCode = 1
$payloadPath = Join-Path $env:RUNNER_TEMP 'workload-broker-v1.ps1'
$payloadGzipPath = Join-Path $env:RUNNER_TEMP 'workload-broker-v1.ps1.gz'
$zipPath = Join-Path $env:RUNNER_TEMP 'workload-broker-v1.evidence.zip'
$sealedDir = Join-Path $root 'sealed-private-evidence'
$wrapperError = $null

try {
    if ([string]::IsNullOrWhiteSpace($env:WRAPPING_KEY_B64)) { throw 'wrapping key missing' }
    $wrappingKey = [Convert]::FromBase64String($env:WRAPPING_KEY_B64)
    if ($wrappingKey.Length -ne 32) { throw 'wrapping key length invalid' }

    $wrappedPrivate = [IO.File]::ReadAllBytes((Join-Path $root 'bootstrap/private.pem.enc'))
    $wrapIv = [Convert]::FromHexString((Get-Content -LiteralPath (Join-Path $root 'bootstrap/private.iv.hex') -Raw).Trim())
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $wrappingKey
        $aes.IV = $wrapIv
        $decryptor = $aes.CreateDecryptor()
        try { $privatePemBytes = $decryptor.TransformFinalBlock($wrappedPrivate, 0, $wrappedPrivate.Length) }
        finally { $decryptor.Dispose() }
    }
    finally { $aes.Dispose() }

    $rsa = [Security.Cryptography.RSA]::Create()
    try {
        $rsa.ImportFromPem([Text.Encoding]::ASCII.GetString($privatePemBytes))
        $wrappedPayloadKey = [Convert]::FromBase64String((Get-Content -LiteralPath (Join-Path $root 'sealed/workload-broker-v1.key.enc.b64') -Raw).Trim())
        $payloadKey = $rsa.Decrypt($wrappedPayloadKey, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    }
    finally { $rsa.Dispose() }
    if ($payloadKey.Length -ne 32) { throw 'payload key length invalid' }

    $payloadIv = [Convert]::FromHexString((Get-Content -LiteralPath (Join-Path $root 'sealed/workload-broker-v1.iv.hex') -Raw).Trim())
    $payloadCipher = [Convert]::FromBase64String((Get-Content -LiteralPath (Join-Path $root 'sealed/workload-broker-v1.enc.b64') -Raw).Trim())
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $payloadKey
        $aes.IV = $payloadIv
        $decryptor = $aes.CreateDecryptor()
        try { $payloadGzip = $decryptor.TransformFinalBlock($payloadCipher, 0, $payloadCipher.Length) }
        finally { $decryptor.Dispose() }
    }
    finally { $aes.Dispose() }
    [IO.File]::WriteAllBytes($payloadGzipPath, $payloadGzip)

    $expectedGzip = (Get-Content -LiteralPath (Join-Path $root 'sealed/workload-broker-v1.gzip.sha256') -Raw).Trim().ToLowerInvariant()
    if ((Get-Sha256 $payloadGzipPath) -ne $expectedGzip) { throw 'compressed payload hash mismatch' }
    $input = [IO.File]::OpenRead($payloadGzipPath)
    try {
        $gzip = [IO.Compression.GZipStream]::new($input, [IO.Compression.CompressionMode]::Decompress)
        try {
            $output = [IO.File]::Create($payloadPath)
            try { $gzip.CopyTo($output) } finally { $output.Dispose() }
        }
        finally { $gzip.Dispose() }
    }
    finally { $input.Dispose() }

    $expectedPlain = (Get-Content -LiteralPath (Join-Path $root 'sealed/workload-broker-v1.plain.sha256') -Raw).Trim().ToLowerInvariant()
    if ((Get-Sha256 $payloadPath) -ne $expectedPlain) { throw 'payload hash mismatch' }

    $env:SDK_VERSION = $SdkVersion
    $env:REPEAT_ID = $RepeatId
    & pwsh -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $payloadPath
    $payloadExitCode = $LASTEXITCODE
}
catch {
    $wrapperError = $_ | Out-String
    $payloadExitCode = 1
}
finally {
    if ($payloadKey -and $payloadKey.Length -eq 32) {
        $evidenceDirs = @(Get-ChildItem -LiteralPath $root -Directory -Filter 'evidence-workload-broker-v1-*')
        if ($evidenceDirs.Count -eq 0) {
            $fallback = Join-Path $root ("evidence-workload-broker-v1-fallback-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Force -Path $fallback | Out-Null
            @('NO_EVIDENCE_DIRECTORY', "PAYLOAD_EXIT_CODE=$payloadExitCode") | Set-Content -LiteralPath (Join-Path $fallback 'status.txt') -Encoding ascii
            if ($wrapperError) { $wrapperError | Set-Content -LiteralPath (Join-Path $fallback 'wrapper-error.txt') -Encoding utf8NoBOM }
            $evidenceDirs = @((Get-Item -LiteralPath $fallback))
        }
        elseif ($wrapperError) {
            $wrapperError | Set-Content -LiteralPath (Join-Path $evidenceDirs[0].FullName 'wrapper-error.txt') -Encoding utf8NoBOM
        }

        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        $zipStage = Join-Path $env:RUNNER_TEMP ("workload-broker-v1-stage-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Force -Path $zipStage | Out-Null
        foreach ($dir in $evidenceDirs) {
            $target = Join-Path $zipStage $dir.Name
            Copy-Item -LiteralPath $dir.FullName -Destination $target -Recurse -Force
        }
        [IO.Compression.ZipFile]::CreateFromDirectory(
            $zipStage,
            $zipPath,
            [IO.Compression.CompressionLevel]::Optimal,
            $false)
        if (-not (Test-Path -LiteralPath $zipPath)) { throw 'evidence zip was not created' }
        $plainHash = Get-Sha256 $zipPath
        $evidenceIv = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
        $plain = [IO.File]::ReadAllBytes($zipPath)
        $aes = [Security.Cryptography.Aes]::Create()
        try {
            $aes.Mode = [Security.Cryptography.CipherMode]::CBC
            $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
            $aes.Key = $payloadKey
            $aes.IV = $evidenceIv
            $encryptor = $aes.CreateEncryptor()
            try { $cipher = $encryptor.TransformFinalBlock($plain, 0, $plain.Length) }
            finally { $encryptor.Dispose() }
        }
        finally { $aes.Dispose() }

        New-Item -ItemType Directory -Force -Path $sealedDir | Out-Null
        $cipherPath = Join-Path $sealedDir 'evidence.enc'
        [IO.File]::WriteAllBytes($cipherPath, $cipher)
        [Convert]::ToHexString($evidenceIv).ToLowerInvariant() | Set-Content -LiteralPath (Join-Path $sealedDir 'evidence.iv.hex') -Encoding ascii
        $plainHash | Set-Content -LiteralPath (Join-Path $sealedDir 'evidence.plain.sha256') -Encoding ascii
        (Get-Sha256 $cipherPath) | Set-Content -LiteralPath (Join-Path $sealedDir 'evidence.cipher.sha256') -Encoding ascii
        @(
            'FORMAT=ZDB-AES-256-CBC-PKCS7-V1',
            "CANDIDATE=workload-broker-v1",
            "SDK=$SdkVersion",
            "REPEAT=$RepeatId",
            "RUNNER=$env:ImageOS",
            "PAYLOAD_EXIT_CODE=$payloadExitCode",
            "RUN_ID=$env:GITHUB_RUN_ID",
            "JOB=$env:GITHUB_JOB",
            "SOURCE_SHA=$env:GITHUB_SHA"
        ) | Set-Content -LiteralPath (Join-Path $sealedDir 'metadata.txt') -Encoding ascii

        Remove-Item -LiteralPath $zipPath,$payloadPath,$payloadGzipPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $zipStage -Recurse -Force -ErrorAction SilentlyContinue
        foreach ($dir in $evidenceDirs) { Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

if ($payloadExitCode -ne 0) { throw "private validation failed: $payloadExitCode" }
Write-Host "PRIVATE_WORKLOAD_BROKER_MATRIX=PASS SDK=$SdkVersion RUNNER=$env:ImageOS REPEAT=$RepeatId"
