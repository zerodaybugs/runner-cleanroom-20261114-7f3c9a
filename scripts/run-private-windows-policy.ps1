param(
    [Parameter(Mandatory = $true)][string]$PolicyVersion,
    [Parameter(Mandatory = $true)][string]$SdkVersion,
    [Parameter(Mandatory = $true)][string]$RepeatId
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

$root = (Get-Location).Path
$runtimeKeyPath = Join-Path $root "private-policy-$PolicyVersion.runtime.key"
$payloadGzipPath = Join-Path $root "private-policy-$PolicyVersion.ps1.gz"
$payloadPath = Join-Path $root "private-policy-$PolicyVersion.ps1"
$zipPath = Join-Path $root "private-policy-$PolicyVersion.evidence.zip"
$sealedDir = Join-Path $root 'sealed-private-evidence'
$payloadExitCode = 1
$payloadKey = $null

try {
    if ([string]::IsNullOrWhiteSpace($env:WRAPPING_KEY_B64)) {
        throw 'wrapping key missing'
    }

    $wrappingKey = [Convert]::FromBase64String($env:WRAPPING_KEY_B64)
    if ($wrappingKey.Length -ne 32) {
        throw 'wrapping key length invalid'
    }

    $wrappedPrivatePath = Join-Path $root 'bootstrap/private.pem.enc'
    $wrapIvPath = Join-Path $root 'bootstrap/private.iv.hex'
    $wrappedPrivate = [IO.File]::ReadAllBytes($wrappedPrivatePath)
    $wrapIv = [Convert]::FromHexString((Get-Content -LiteralPath $wrapIvPath -Raw).Trim())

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
        $wrappedPayloadKeyPath = Join-Path $root 'sealed/private-policy-v7.key.enc.b64'
        $wrappedPayloadKey = [Convert]::FromBase64String((Get-Content -LiteralPath $wrappedPayloadKeyPath -Raw).Trim())
        $payloadKey = $rsa.Decrypt($wrappedPayloadKey, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    }
    finally {
        $rsa.Dispose()
    }

    if ($payloadKey.Length -ne 32) {
        throw 'payload key length invalid'
    }
    [IO.File]::WriteAllBytes($runtimeKeyPath, $payloadKey)

    $payloadIvPath = Join-Path $root "sealed/private-policy-$PolicyVersion.iv.hex"
    $payloadCipherPath = Join-Path $root "sealed/private-policy-$PolicyVersion.enc.b64"
    $payloadGzipHashPath = Join-Path $root "sealed/private-policy-$PolicyVersion.gzip.sha256"
    $payloadHashPath = Join-Path $root "sealed/private-policy-$PolicyVersion.plain.sha256"

    $payloadIv = [Convert]::FromHexString((Get-Content -LiteralPath $payloadIvPath -Raw).Trim())
    $payloadCipher = [Convert]::FromBase64String((Get-Content -LiteralPath $payloadCipherPath -Raw).Trim())

    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $payloadKey
        $aes.IV = $payloadIv
        $decryptor = $aes.CreateDecryptor()
        try {
            $payloadGzip = $decryptor.TransformFinalBlock($payloadCipher, 0, $payloadCipher.Length)
        }
        finally {
            $decryptor.Dispose()
        }
    }
    finally {
        $aes.Dispose()
    }

    [IO.File]::WriteAllBytes($payloadGzipPath, $payloadGzip)
    $expectedGzipHash = (Get-Content -LiteralPath $payloadGzipHashPath -Raw).Trim().ToLowerInvariant()
    if ((Get-Sha256 $payloadGzipPath) -ne $expectedGzipHash) {
        throw 'compressed payload hash mismatch'
    }

    $input = [IO.File]::OpenRead($payloadGzipPath)
    try {
        $gzip = [IO.Compression.GZipStream]::new($input, [IO.Compression.CompressionMode]::Decompress)
        try {
            $output = [IO.File]::Create($payloadPath)
            try {
                $gzip.CopyTo($output)
            }
            finally {
                $output.Dispose()
            }
        }
        finally {
            $gzip.Dispose()
        }
    }
    finally {
        $input.Dispose()
    }

    $expectedPayloadHash = (Get-Content -LiteralPath $payloadHashPath -Raw).Trim().ToLowerInvariant()
    if ((Get-Sha256 $payloadPath) -ne $expectedPayloadHash) {
        throw 'payload hash mismatch'
    }

    $env:SDK_VERSION = $SdkVersion
    $env:REPEAT_ID = $RepeatId
    & pwsh -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $payloadPath
    $payloadExitCode = $LASTEXITCODE
}
catch {
    Write-Error $_
    $payloadExitCode = 1
}
finally {
    if ($payloadKey -and $payloadKey.Length -eq 32) {
        $evidencePattern = "evidence-policy-$PolicyVersion-*"
        $evidenceDirs = @(Get-ChildItem -LiteralPath $root -Directory -Filter $evidencePattern)
        if ($evidenceDirs.Count -eq 0) {
            $fallback = Join-Path $root "evidence-policy-$PolicyVersion-fallback"
            New-Item -ItemType Directory -Force -Path $fallback | Out-Null
            @(
                'NO_EVIDENCE_DIRECTORY',
                "PAYLOAD_EXIT_CODE=$payloadExitCode"
            ) | Set-Content (Join-Path $fallback 'status.txt') -Encoding ascii
            $evidenceDirs = @((Get-Item -LiteralPath $fallback))
        }

        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        Compress-Archive -Path $evidenceDirs.FullName -DestinationPath $zipPath -Force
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
            try {
                $cipher = $encryptor.TransformFinalBlock($plain, 0, $plain.Length)
            }
            finally {
                $encryptor.Dispose()
            }
        }
        finally {
            $aes.Dispose()
        }

        New-Item -ItemType Directory -Force -Path $sealedDir | Out-Null
        $cipherPath = Join-Path $sealedDir 'evidence.enc'
        [IO.File]::WriteAllBytes($cipherPath, $cipher)
        [Convert]::ToHexString($evidenceIv).ToLowerInvariant() | Set-Content (Join-Path $sealedDir 'evidence.iv.hex') -Encoding ascii
        $plainHash | Set-Content (Join-Path $sealedDir 'evidence.plain.sha256') -Encoding ascii
        (Get-Sha256 $cipherPath) | Set-Content (Join-Path $sealedDir 'evidence.cipher.sha256') -Encoding ascii
        @(
            'FORMAT=ZDB-AES-256-CBC-PKCS7-V1',
            "POLICY_VERSION=$PolicyVersion",
            "SDK=$SdkVersion",
            "REPEAT=$RepeatId",
            "PAYLOAD_EXIT_CODE=$payloadExitCode",
            "RUN_ID=$env:GITHUB_RUN_ID",
            "JOB=$env:GITHUB_JOB",
            "SOURCE_SHA=$env:GITHUB_SHA"
        ) | Set-Content (Join-Path $sealedDir 'metadata.txt') -Encoding ascii
        Write-Host "SEALED_PRIVATE_EVIDENCE=PASS POLICY=$PolicyVersion SDK=$SdkVersion REPEAT=$RepeatId"

        Remove-Item -LiteralPath $zipPath,$runtimeKeyPath,$payloadPath,$payloadGzipPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $root 'private-windows-validation') -Recurse -Force -ErrorAction SilentlyContinue
        foreach ($dir in $evidenceDirs) {
            Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($payloadExitCode -ne 0) {
    throw "private validation failed: $payloadExitCode"
}

Write-Host "PRIVATE_POLICY_MATRIX=PASS POLICY=$PolicyVersion SDK=$SdkVersion REPEAT=$RepeatId"
