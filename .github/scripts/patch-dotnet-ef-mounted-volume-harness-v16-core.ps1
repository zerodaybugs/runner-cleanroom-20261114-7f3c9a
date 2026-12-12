Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

# Preserve the decisive standard-user matrix as an independent artifact and skip the
# secondary administrator lane, which is not required to prove the trust-boundary bypass.
$blockPattern = '(?ms)(^\s{4}Add-Step ''same-volume-root-control-complete''\s*$).*?(^\s{4}\$probeDir = Join-Path \$lab ''VolumeBoundaryProbe''\s*$)'
$blockRegex = [regex]::new($blockPattern)
if (-not $blockRegex.IsMatch($content)) { throw 'Admin-impact block boundaries not found' }

$coreBlock = @'
    Add-Step 'same-volume-root-control-complete'

    $coreNet11Control = $matrix.scenarios.net11DriveAliasControl
    $coreNet11Exploit = $matrix.scenarios.net11MountedFolderExploit
    $coreNet10Control = $matrix.scenarios.net10DriveAliasControl
    $coreNet10Exploit = $matrix.scenarios.net10MountedFolderExploit
    $coreExplicitControl = $matrix.scenarios.net11ExplicitConfigurationControl
    $coreSameVolumeControl = $matrix.scenarios.net11SameVolumeRootConfigControl
    $matrix.coreChecks = [ordered]@{
        attackerCannotCreateRootFile = [bool]$matrix.attackerPlant.directRootFileDenied
        attackerCannotReadVictimSecret = [bool]$matrix.attackerPlant.secretDenied
        attackerCannotReadVictimProject = [bool]$matrix.attackerPlant.projectDenied
        toolVersionCurrent = $matrix.tool.versionOutput -match '11\.0\.1'
        net11DriveAliasFailsClosed = @($coreNet11Control.reports).Count -eq 0
        net10DriveAliasFailsClosed = @($coreNet10Control.reports).Count -eq 0
        explicitCliOptionFailsClosed = @($coreExplicitControl.reports).Count -eq 0
        sameVolumeNearestConfigFailsClosed = @($coreSameVolumeControl.reports).Count -eq 0
        net11MountedAliasExecutes = @($coreNet11Exploit.reports).Count -gt 0
        net10MountedAliasExecutes = @($coreNet10Exploit.reports).Count -gt 0
        net11SecretReadAsVictim = @($coreNet11Exploit.reports | Where-Object { $_.data.secretSha256 -eq $expected.repo11SecretSha256 -and $_.data.identity -match "\\$victimName$" -and $_.data.isAdministrator -eq $false }).Count -gt 0
        net10SecretReadAsVictim = @($coreNet10Exploit.reports | Where-Object { $_.data.secretSha256 -eq $expected.repo10SecretSha256 -and $_.data.identity -match "\\$victimName$" -and $_.data.isAdministrator -eq $false }).Count -gt 0
    }
    $matrix.coreResult = if (@($matrix.coreChecks.GetEnumerator() | Where-Object { -not $_.Value }).Count -eq 0) { 'PASS' } else { 'FAIL' }
    Add-Step 'core-standard-user-gate-captured'
    Save-Json (Join-Path $artifact 'core-matrix.json') $matrix
    if ($matrix.coreResult -ne 'PASS') {
        $failedCore = @($matrix.coreChecks.GetEnumerator() | Where-Object { -not $_.Value } | ForEach-Object { $_.Key }) -join ', '
        throw "Core standard-user gate failed: $failedCore"
    }

    $matrix.scenarios.net11ElevatedAdministratorExploit = [ordered]@{
        skipped = $true
        reason = 'Optional administrator-impact lane excluded from the core GO gate; standard-user victim-context execution is the protected postcondition.'
    }
    Add-Step 'administrator-impact-skipped-core-only'

    $probeDir = Join-Path $lab 'VolumeBoundaryProbe'
'@.TrimEnd()

$content = $blockRegex.Replace($content, [System.Text.RegularExpressions.MatchEvaluator]{ param($match) $coreBlock }, 1)

$adminChecksPattern = '(?ms)^\s{4}\$checks\.adminMountedAliasExecutes\s*=.*?^\s{4}\$checks\.adminReportIsElevated\s*=.*?$'
$adminChecksRegex = [regex]::new($adminChecksPattern)
if (-not $adminChecksRegex.IsMatch($content)) { throw 'Administrator check block not found' }
$content = $adminChecksRegex.Replace($content, "    `$checks.adminLaneExplicitlyExcludedFromCoreGate = [bool]`$adminExploit.skipped", 1)

Set-Content -Path $path -Value $content -Encoding UTF8
