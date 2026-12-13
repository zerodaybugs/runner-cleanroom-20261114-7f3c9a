Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$path = '.github/scripts/validate-dotnet-ef-mounted-volume-boundary.ps1'
$content = Get-Content $path -Raw
$content = $content.Replace("`r`n", "`n")

$old = '<Project Sdk="Microsoft.NET.Sdk">' + "`n" + '  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup>'
$new = '<Project Sdk="Microsoft.NET.Sdk">' + "`n" + '  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><AllowUnsafeBlocks>true</AllowUnsafeBlocks></PropertyGroup>'
if (-not $content.Contains($old)) { throw 'VolumeBoundaryProbe project template not found' }
$content = $content.Replace($old, $new)
Set-Content -Path $path -Value $content -Encoding UTF8
