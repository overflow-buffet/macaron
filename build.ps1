#!/usr/bin/env pwsh
param(
    [string]$Out = 'macaron',
    [string]$Ndk = 'C:\android-ndk'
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
foreach ($rel in 'macaron.c','postex\assets\singularity-Magisk.apk',
                 'postex\assets\singularity_magisk.sh','postex\postex.sh') {
    if (-not (Test-Path (Join-Path $Root $rel))) {
        throw "missing input: $rel (run build.ps1 from the exploit folder)"
    }
}

Set-Location $Root
New-Item -ItemType Directory -Path build -Force | Out-Null

# 1. post-ex assets -> build\ + objects
Copy-Item -Force 'postex\assets\singularity-Magisk.apk' 'build\'
Copy-Item -Force 'postex\assets\singularity_magisk.sh'  'build\'
Copy-Item -Force 'postex\postex.sh'                     'build\'

Push-Location build
try {
    foreach ($pair in @(
        @('singularity-Magisk.apk', 'singularity-Magisk.o'),
        @('singularity_magisk.sh',  'singularity_magisk.o'),
        @('postex.sh',              'postex.o')
    )) {
        & $objcopy -I binary -O elf64-littleaarch64 -B aarch64 $pair[0] $pair[1]
        if ($LASTEXITCODE -ne 0) { throw "llvm-objcopy failed on $($pair[0]) (exit $LASTEXITCODE)" }
    }
} finally { Pop-Location }

# 1b. regenerate targets_gen.h from targets\*.json (embedded targets)
$embedScript = Join-Path $Root 'tools\embed_targets_macaron.py'
$targetsDir  = Join-Path $Root 'targets'
if ((Test-Path $embedScript) -and (Test-Path $targetsDir)) {
    & python $embedScript $targetsDir (Join-Path $Root 'targets_gen.h')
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
& $clang --target=aarch64-linux-android30 "--sysroot=$sysroot" `
    -static -O2 -pthread -Wall -Wextra `
    -o $outPath macaron.c `
    'build\singularity-Magisk.o' 'build\singularity_magisk.o' 'build\postex.o'
if ($LASTEXITCODE -ne 0) { throw "clang link failed (exit $LASTEXITCODE)" }

$size = (Get-Item $outPath).Length
Write-Host ("[+] wrote {0} ({1:N1} KB)" -f $outPath, ($size / 1KB))

# 3. quick sanity
if (Test-Path $readelf) {
    & $readelf -h $outPath | Select-String 'Type:|Machine:'
    $dyn = (& $readelf -d $outPath 2>$null | Out-String)
    if ($dyn -match 'NEEDED') { Write-Warning "binary has dynamic NEEDED entries — not fully static" }
    else { Write-Host "[+] statically linked (no NEEDED)" -ForegroundColor DarkGray }
}
