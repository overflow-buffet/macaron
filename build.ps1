#!/usr/bin/env pwsh
param(
    [string]$Out = 'macaron',
    [string]$Ndk = 'C:\android-ndk',
    [switch]$NoMagiskApk
)
$ErrorActionPreference = 'Stop'

$Root     = $PSScriptRoot
$prebuilt = Join-Path $Ndk 'toolchains\llvm\prebuilt\windows-x86_64'
$tools    = Join-Path $prebuilt 'bin'
$clang    = Join-Path $tools 'clang.exe'
$objcopy  = Join-Path $tools 'llvm-objcopy.exe'
$readelf  = Join-Path $tools 'llvm-readelf.exe'
$sysroot  = Join-Path $prebuilt 'sysroot'

foreach ($p in @($clang, $objcopy)) {
    if (-not (Test-Path $p)) { throw "not found: $p  (pass -Ndk <ndk-root>)" }
}
foreach ($rel in 'macaron.c','postex\assets\singularity_magisk.sh','postex\postex.sh') {
    if (-not (Test-Path (Join-Path $Root $rel))) {
        throw "missing input: $rel (run build.ps1 from the exploit folder)"
    }
}

$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) { $pythonCmd = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $pythonCmd) { throw "Python 3 is required to fetch/verify the APK and embed targets" }
$python = $pythonCmd.Source

$bundleApk = -not $NoMagiskApk
if ($env:NO_MAGISK_APK -eq '1') { $bundleApk = $false }

Set-Location $Root
New-Item -ItemType Directory -Path build -Force | Out-Null

# 1. post-ex assets -> build\ + objects.
$apkObj = $null
if ($bundleApk) {
    $fetchScript = Join-Path $Root 'tools\fetch_magisk_apk.py'
    if (-not (Test-Path $fetchScript)) { throw "missing tools\fetch_magisk_apk.py" }
    $fetchArgs = @($fetchScript, '--out', (Join-Path $Root 'build\singularity-Magisk.apk'))
    if ($env:MAGISK_APK_URL) { $fetchArgs += @('--url', $env:MAGISK_APK_URL) }
    if ($env:MAGISK_APK_SHA256) { $fetchArgs += @('--sha256', $env:MAGISK_APK_SHA256) }
    & $python @fetchArgs
    if ($LASTEXITCODE -ne 0) { throw "fetch_magisk_apk.py failed (exit $LASTEXITCODE)" }
    $apkObj = 'build\singularity-Magisk.o'
} else {
    Remove-Item 'build\singularity-Magisk.apk','build\singularity-Magisk.o' -ErrorAction SilentlyContinue
    Write-Host '[*] building without the Singularity Magisk APK; -M will be refused at runtime' -ForegroundColor Yellow
}

Copy-Item -Force 'postex\assets\singularity_magisk.sh' 'build\'
Copy-Item -Force 'postex\postex.sh' 'build\'

Push-Location build
try {
    $objects = @(
        @('singularity_magisk.sh', 'singularity_magisk.o'),
        @('postex.sh',             'postex.o')
    )
    if ($bundleApk) {
        $objects = @(@('singularity-Magisk.apk', 'singularity-Magisk.o')) + $objects
    }
    foreach ($pair in $objects) {
        & $objcopy -I binary -O elf64-littleaarch64 -B aarch64 $pair[0] $pair[1]
        if ($LASTEXITCODE -ne 0) { throw "llvm-objcopy failed on $($pair[0]) (exit $LASTEXITCODE)" }
    }
} finally { Pop-Location }

# 1b. regenerate targets_gen.h from targets\*.json (embedded targets)
$embedScript = Join-Path $Root 'tools\embed_targets_macaron.py'
$targetsDir  = Join-Path $Root 'targets'
if ((Test-Path $embedScript) -and (Test-Path $targetsDir)) {
    & $python $embedScript $targetsDir (Join-Path $Root 'targets_gen.h')
    if ($LASTEXITCODE -ne 0) { throw "embed_targets_macaron.py failed (exit $LASTEXITCODE)" }
} else {
    Write-Warning "skipping embedded targets (need tools\embed_targets_macaron.py + targets\)"
    $gen = Join-Path $Root 'targets_gen.h'
    if (Test-Path $gen) {
        Remove-Item $gen -Force
        Write-Host "[*] removed stale targets_gen.h" -ForegroundColor DarkGray
    }
}

# 2. link
$outPath = Join-Path $Root $Out
$linkInputs = @()
if ($apkObj) { $linkInputs += $apkObj }
$linkInputs += @('build\singularity_magisk.o', 'build\postex.o')
$clangArgs = @(
    '--target=aarch64-linux-android30', "--sysroot=$sysroot",
    '-static', '-O2', '-pthread', '-Wall', '-Wextra',
    '-o', $outPath, 'macaron.c'
) + $linkInputs
& $clang @clangArgs
if ($LASTEXITCODE -ne 0) { throw "clang link failed (exit $LASTEXITCODE)" }

$size = (Get-Item $outPath).Length
Write-Host ("[+] wrote {0} ({1:N1} KB)" -f $outPath, ($size / 1KB))

# 3. quick sanity
if (Test-Path $readelf) {
    & $readelf -h $outPath | Select-String 'Type:|Machine:'
    $dyn = (& $readelf -d $outPath 2>$null | Out-String)
    if ($dyn -match 'NEEDED') { Write-Warning "binary has dynamic NEEDED entries - not fully static" }
    else { Write-Host "[+] statically linked (no NEEDED)" -ForegroundColor DarkGray }
}
