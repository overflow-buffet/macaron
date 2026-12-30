# gather-all.ps1 — cross-platform parallel batch build of Macaron target JSONs
# from OTA zips.  One command runs all Quest families by default.
#
#   - -Family all (default): q3, q3s, xse, q2, qpro sequentially
#   - -Family q3|q3s|xse|q2|qpro: single family (Dir/Model/Codename/Tag/MinKernel)
#   - -Dir/-Model/-Codename override a single-family preset (rejected with `all`)
#   - Skips zips that already have targets\<name>.json (resumable)
#   - Runs -Jobs zips in parallel per family (default 8)
#   - Reads build incremental + security patch from each zip's OTA metadata
#   - Kernel gate (after boot.img, before vmlinux-to-elf):
#       1. Embedded config IKCFG_ST..IKCFG_ED: CONFIG_KALLSYMS_ALL=n is allowed
#          (gather_target.py recovers the omitted data symbols from the boot image)
#       2. Missing embedded config: kernel release incl. commit count vs per-family MinKernel
#   - Works on Windows (pwsh 7) and Linux (pwsh 7; native pahole, no WSL)
#
# Examples:
#   .\gather-all.ps1                          # all families
#   .\gather-all.ps1 -Family q3s              # Quest 3S only
#   .\gather-all.ps1 -Family q2 -Jobs 4       # Quest 2 only
#   pwsh ./gather-all.ps1 -Family qpro -Dir /mnt/k/'Quest Firmwares/Quest Pro'

param(
    [ValidateSet('all','q3','q3s','xse','q2','qpro')]
    [string]$Family = 'all',
    [string]$Dir,
    [int]$Jobs = 8,
    [string]$Model,
    [string]$Codename,
    [string]$MinKernel,            # empty = per-family preset
    [switch]$KeepBuild
)
$ErrorActionPreference = 'Continue'

# Per-family presets.  MinKernel is the fallback when a boot.img has no embedded
# IKCFG_ST config; 4.19 builds (Q2/QPro) use a 4.19 floor so they aren't skipped
# by the 5.10 commit-count gate.
$Presets = @{
    q3   = @{ Dir = 'K:\Quest Firmwares\Quest 3';       Model = 'Quest 3';       Codename = 'eureka';      Tag = 'q3';   MinKernel = '5.10.205-01854' }
    q3s  = @{ Dir = 'K:\Quest Firmwares\Quest 3s';      Model = 'Quest 3S';      Codename = 'panther';     Tag = 'q3s';  MinKernel = '5.10.205-01854' }
    xse  = @{ Dir = 'K:\Quest Firmwares\Quest 3S Xbox'; Model = 'Quest 3S Xbox'; Codename = 'panther_xse'; Tag = 'xse';  MinKernel = '5.10.205-01854' }
    q2   = @{ Dir = 'K:\Quest Firmwares\Quest 2';       Model = 'Quest 2';       Codename = 'hollywood';   Tag = 'q2';   MinKernel = '4.19.0' }
    qpro = @{ Dir = 'K:\Quest Firmwares\Quest Pro';     Model = 'Quest Pro';     Codename = 'seacliff';    Tag = 'qpro'; MinKernel = '4.19.0' }
}

if ($Family -eq 'all') {
    if ($Dir -or $Model -or $Codename) {
        Write-Error "-Dir/-Model/-Codename can only be used with a single -Family (q3|q3s|xse|q2|qpro)"
        exit 1
    }
    $families = @('q3','q3s','xse','q2','qpro')
} else {
    $families = @($Family)
}

$IsWin = if ($null -eq $IsWindows) { $true } else { $IsWindows }
Set-Location $PSScriptRoot
$repoRoot   = Split-Path -Parent $PSScriptRoot
$targetsDir = Join-Path $repoRoot 'targets'
$workRoot   = Join-Path $PSScriptRoot 'build/gather'
$tmpRoot    = Join-Path $PSScriptRoot 'build/tmp'
$logsDir    = Join-Path $PSScriptRoot 'build/logs'

foreach ($d in @($targetsDir, $workRoot, $tmpRoot, $logsDir)) {
    New-Item -ItemType Directory -Path $d -Force | Out-Null
}

# Resolve a *working* Python (Windows Store `python3.exe` alias exists but errors)
$py = $null
foreach ($cand in @('python3', 'python')) {
    if (-not (Get-Command $cand -ErrorAction SilentlyContinue)) { continue }
    & $cand -c "import sys" 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { $py = $cand; break }
}
if (-not $py) { Write-Error "no working python found (tried python3, python)"; exit 1 }

if (-not $IsWin) { $env:PAHOLE_WSL = '0' }

$pdg = (& $py -c "import toolconf; print(toolconf.PDG)").Trim()
if (-not $pdg -or -not (Test-Path $pdg)) { Write-Error "payload-dumper-go not found (toolconf.PDG = $pdg)"; exit 1 }
$gather = Join-Path $PSScriptRoot 'gather_target_win.py'
if (-not (Test-Path $gather)) { Write-Error "gather_target_win.py not found in $PSScriptRoot"; exit 1 }

# Warm up pahole once (WSL on Windows)
if ($IsWin) {
    $wslPrefix = @()
    if ($env:WSL_DISTRO) { $wslPrefix = @('-d', $env:WSL_DISTRO) }
    try { & wsl.exe @wslPrefix -e pahole --version | Out-Null } catch {}
}

# ---------- run per family (sequential; each family internally -Jobs parallel) ----------
$grandOk = 0; $grandFail = 0; $grandVSkip = 0; $grandSkip = 0
$allFail = @(); $allVSkip = @()

foreach ($fam in $families) {
    $p = $Presets[$fam]
    $familyDir      = if ($Dir)      { $Dir }      else { $p.Dir }
    $familyModel    = if ($Model)    { $Model }    else { $p.Model }
    $familyCodename = if ($Codename) { $Codename } else { $p.Codename }
    $famMinKernel   = if ($MinKernel) { $MinKernel } else { $p.MinKernel }
    $tag            = $p.Tag
    $log            = Join-Path $PSScriptRoot "gather-batch-$tag.log"

    if (-not (Test-Path $familyDir)) {
        Write-Host "[!] [$tag] zip dir not found: $familyDir — skipping family" -ForegroundColor Yellow
        continue
    }

    if ($IsWin) {
        $repoQual  = (Split-Path -Qualifier $PSScriptRoot)
        $repoDrive = [System.IO.DriveInfo]::new($repoQual)
        $freeGB    = [math]::Round($repoDrive.AvailableFreeSpace / 1GB, 1)
        $maxBySpace = [math]::Max(1, [math]::Floor(($freeGB - 5) / 4.5))
        if ($Jobs -gt $maxBySpace) {
            Write-Host "[!] Only ${freeGB} GB free on $repoQual; capping Jobs from $Jobs to $maxBySpace" -ForegroundColor Yellow
            $Jobs = $maxBySpace
        }
        try {
            $srcLetter = (Split-Path -Qualifier $familyDir).TrimEnd(':')
            $disk = Get-Partition -DriveLetter $srcLetter -ErrorAction Stop |
                    Get-Disk -ErrorAction Stop | Get-PhysicalDisk -ErrorAction Stop
            if ($disk.MediaType -eq 'HDD') {
                Write-Host "[!] [$tag] $($disk.FriendlyName) looks like an HDD — parallel reads may thrash" -ForegroundColor Yellow
            }
        } catch {}
    }

    Write-Host "[*] [$tag] dir=$familyDir  model=$familyModel  codename=$familyCodename  jobs=$Jobs  min_kernel=$famMinKernel" -ForegroundColor DarkGray

    $zips = Get-ChildItem (Join-Path $familyDir '*.zip') | Sort-Object Name
    $skip = @(); $todo = @()
    foreach ($z in $zips) {
        $json = Join-Path $targetsDir "$($z.BaseName).json"
        if (Test-Path $json) { $skip += $z } else { $todo += $z }
    }

    Write-Host ""
    Write-Host ("=" * 72) -ForegroundColor DarkCyan
    Write-Host "[$tag] Found $($zips.Count) zips: $($skip.Count) already built, $($todo.Count) to do" -ForegroundColor Cyan
    Write-Host ("=" * 72) -ForegroundColor DarkCyan

    "[$(Get-Date -Format o)] ===== $tag GATHER BATCH START (todo=$($todo.Count), skip=$($skip.Count), jobs=$Jobs, min_kernel_fallback=$famMinKernel) =====" | Out-File $log -Append
    foreach ($s in $skip) { "[$(Get-Date -Format o)] SKIP  $($s.BaseName)" | Out-File $log -Append }
    $grandSkip += $skip.Count

    if ($todo.Count -eq 0) {
        Write-Host "[$tag] Nothing to do — all targets already exist." -ForegroundColor Green
        continue
    }

    $tasks = for ($i = 0; $i -lt $todo.Count; $i++) {
        [pscustomobject]@{
            Index = $i + 1
            Total = $todo.Count
            Name  = $todo[$i].BaseName
            Path  = $todo[$i].FullName
        }
    }

    $worker = {
        $ErrorActionPreference = 'Continue'
        $t       = $_
        $zipPath = $t.Path
        $name    = $t.Name
        $idx     = $t.Index
        $total   = $t.Total
        $sw      = [System.Diagnostics.Stopwatch]::StartNew()

        $perZipLog  = Join-Path $using:logsDir "$name.log"
        $work       = Join-Path $using:workRoot $name
        $tmp        = Join-Path $using:tmpRoot $name
        $jsonPath   = Join-Path $using:targetsDir "$name.json"

        function Write-ZipLog([string]$msg) {
            Add-Content -Path $perZipLog -Value $msg -Encoding UTF8
        }

        function Get-KernelKey([string]$rel) {
            if ($rel -match '^(\d+)\.(\d+)\.(\d+)(?:-(\d+))?') {
                $maj = [int]$Matches[1]; $min = [int]$Matches[2]; $pat = [int]$Matches[3]
                $com = if ($Matches[4]) { [int]$Matches[4] } else { 0 }
                return ('{0:D4}.{1:D4}.{2:D6}.{3:D6}' -f $maj, $min, $pat, $com)
            }
            return ''
        }

        function Get-BootInfo([string]$BootImg) {
            $info = [pscustomobject]@{
                Release     = ''
                Key         = ''
                Date        = ''
                KallsymsAll = $null
            }
            try {
                $bytes = $null
                $fs = [System.IO.File]::OpenRead($BootImg)
                try {
                    $hdr = New-Object byte[] 4096
                    $nHdr = $fs.Read($hdr, 0, $hdr.Length)
                    $magic = if ($nHdr -ge 8) { [System.Text.Encoding]::ASCII.GetString($hdr, 0, 8) } else { '' }
                    if ($magic -eq 'ANDROID!') {
                        $hdrVer = [BitConverter]::ToUInt32($hdr, 40)
                        $ksize  = [BitConverter]::ToUInt32($hdr, 8)
                        if ($hdrVer -ge 3) { $koff = 4096 } else { $koff = [BitConverter]::ToUInt32($hdr, 36) }
                        if ($ksize -gt 0 -and $koff + $ksize -le $fs.Length) {
                            $bytes = New-Object byte[] $ksize
                            $fs.Seek($koff, [System.IO.SeekOrigin]::Begin) | Out-Null
                            $fs.Read($bytes, 0, $ksize) | Out-Null
                        }
                    }
                } finally { $fs.Dispose() }
                if (-not $bytes) { $bytes = [System.IO.File]::ReadAllBytes($BootImg) }

                $s = [System.Text.Encoding]::ASCII.GetString($bytes)

                if ($s -match 'Linux version (\d+\.\d+\.\d+(?:-\d+)?(?:-g[0-9a-f]+)?)') {
                    $info.Release = $Matches[1]
                    if ($info.Release -match '^(\d+)\.(\d+)\.(\d+)(?:-(\d+))?') {
                        $maj = [int]$Matches[1]; $min = [int]$Matches[2]; $pat = [int]$Matches[3]
                        $com = if ($Matches[4]) { [int]$Matches[4] } else { 0 }
                        $info.Key = ('{0:D4}.{1:D4}.{2:D6}.{3:D6}' -f $maj, $min, $pat, $com)
                    }
                }
                if ($s -match '#1 SMP.*?(\w{3} \w{3}\s+\d+ \d+:\d+:\d+ \w+ \d{4})') {
                    $info.Date = $Matches[1]
                }

                $i = $s.IndexOf('IKCFG_ST')
                if ($i -ge 0) {
                    $j = $s.IndexOf('IKCFG_ED', $i)
                    if ($j -gt $i) {
                        $gzLen = $j - ($i + 8)
                        if ($gzLen -gt 0) {
                            $gzBytes = New-Object byte[] $gzLen
                            [Array]::Copy($bytes, $i + 8, $gzBytes, 0, $gzLen)
                            $ms = [System.IO.MemoryStream]::new($gzBytes)
                            try {
                                $gz = [System.IO.Compression.GZipStream]::new($ms, [System.IO.Compression.CompressionMode]::Decompress)
                                $sr = New-Object System.IO.StreamReader($gz)
                                try { $cfg = $sr.ReadToEnd() } finally { $sr.Dispose(); $gz.Dispose() }
                                if ($cfg -match '(?m)^CONFIG_KALLSYMS_ALL=y\s*$') { $info.KallsymsAll = $true }
                                elseif ($cfg -match '(?m)^(?:# )?CONFIG_KALLSYMS_ALL') { $info.KallsymsAll = $false }
                            } finally { $ms.Dispose() }
                        }
                    }
                }
            } catch {}
            return $info
        }

        try { Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue } catch {}
        try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue } catch {}

        $build = ''
        $secpatch = ''
        try {
            $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
            try {
                $textEntry = $zip.GetEntry('META-INF/com/android/metadata')
                if ($textEntry) {
                    $sr = New-Object System.IO.StreamReader($textEntry.Open())
                    try { $text = $sr.ReadToEnd() } finally { $sr.Dispose() }
                    foreach ($line in ($text -split "`r?`n")) {
                        if ($line -match '^\s*post-build-incremental\s*=\s*(\S+)\s*$') { $build = $Matches[1] }
                        if ($line -match '^\s*post-security-patch-level\s*=\s*(\d{4}-\d{2}-\d{2})\s*$') { $secpatch = $Matches[1] }
                    }
                }
                if (-not $secpatch) {
                    $pbEntry = $zip.GetEntry('META-INF/com/android/metadata.pb')
                    if ($pbEntry) {
                        $ms = New-Object System.IO.MemoryStream
                        $s = $pbEntry.Open()
                        try { $s.CopyTo($ms) } finally { $s.Dispose() }
                        $ascii = [System.Text.Encoding]::ASCII.GetString($ms.ToArray())
                        $dates = [regex]::Matches($ascii, '(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)') |
                                 ForEach-Object { $_.Value } | Sort-Object -Unique
                        if ($dates.Count -eq 1) { $secpatch = $dates[0] }
                        elseif ($dates.Count -gt 1) { $secpatch = ($dates | Sort-Object)[-1] }
                    }
                }
            } finally {
                $zip.Dispose()
            }
        } catch {
            Write-ZipLog "metadata read error: $_"
        }
        if (-not $build) { $build = $name -replace '^(q3sx|q3s|q3x|q3|xse|q2|qpro|hollywood|seacliff)_', '' }

        Write-ZipLog "=== $name | build=$build patch=$secpatch | $(Get-Date -Format o) ==="

        if (Test-Path $work) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
        if (Test-Path $tmp)  { Remove-Item $tmp  -Recurse -Force -ErrorAction SilentlyContinue }
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        New-Item -ItemType Directory -Path $tmp  -Force | Out-Null

        $payloadFile = Join-Path $tmp 'payload.bin'
        try {
            $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
            try {
                $entry = $zip.GetEntry('payload.bin')
                if (-not $entry) { throw "payload.bin entry not found in zip" }
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $payloadFile, $true)
            } finally {
                $zip.Dispose()
            }
        } catch {
            Write-ZipLog "zip payload extraction failed: $_"
            $sw.Stop()
            return [pscustomobject]@{ Index=$idx; Total=$total; Name=$name; Status='FAIL'; Build=$build; Patch=$secpatch; Elapsed=[math]::Round($sw.Elapsed.TotalSeconds,1); Error="zip extract: $_"; Log=$perZipLog }
        }

        $pdgOut  = & $using:pdg -p boot -o $work $payloadFile 2>&1 | Out-String
        $pdgCode = $LASTEXITCODE
        Write-ZipLog $pdgOut

        Remove-Item $payloadFile -Force -ErrorAction SilentlyContinue
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue

        $boot = Join-Path $work 'boot.img'
        if ($pdgCode -ne 0 -or -not (Test-Path $boot)) {
            $sw.Stop()
            return [pscustomobject]@{ Index=$idx; Total=$total; Name=$name; Status='FAIL'; Build=$build; Patch=$secpatch; Elapsed=[math]::Round($sw.Elapsed.TotalSeconds,1); Error="pdg exit $pdgCode / boot.img missing"; Log=$perZipLog }
        }

        $info   = Get-BootInfo $boot
        $minKey = Get-KernelKey $using:famMinKernel
        Write-ZipLog ("kernel release={0} date={1} kallsyms_all={2} key={3}" -f $info.Release, $info.Date, $info.KallsymsAll, $info.Key)

        $skipReason = $null
        if ($info.KallsymsAll -eq $false) {
            Write-ZipLog "CONFIG_KALLSYMS_ALL not enabled (embedded config); using boot-image data-symbol recovery"
        } elseif ($info.KallsymsAll -ne $true -and $info.Key -and $minKey -and $info.Key -lt $minKey) {
            $skipReason = "kernel $($info.Release) < $using:famMinKernel (fallback; no embedded config)"
        }

        if ($skipReason) {
            Write-ZipLog "SKIP: $skipReason"
            $sw.Stop()
            if (-not $using:KeepBuild) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
            return [pscustomobject]@{ Index=$idx; Total=$total; Name=$name; Status='SKIP'; Build=$build; Patch=$secpatch; Elapsed=[math]::Round($sw.Elapsed.TotalSeconds,1); Error=$skipReason; Log=$perZipLog }
        }

        $gatherArgs = @(
            '--boot', $boot,
            '--build', $build,
            '--name', $name,
            '--model', $using:familyModel,
            '--codename', $using:familyCodename
        )
        if ($secpatch) { $gatherArgs += @('--security-patch', $secpatch) }

        $gatherOut  = & $using:py $using:gather @gatherArgs 2>&1 | Out-String
        $gatherCode = $LASTEXITCODE
        Write-ZipLog $gatherOut

        $sw.Stop()
        $elapsed = [math]::Round($sw.Elapsed.TotalSeconds, 1)

        if ($gatherCode -eq 0 -and (Test-Path $jsonPath)) {
            if (-not $using:KeepBuild) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
            return [pscustomobject]@{ Index=$idx; Total=$total; Name=$name; Status='OK'; Build=$build; Patch=$secpatch; Elapsed=$elapsed; Error=''; Log=$perZipLog }
        } else {
            return [pscustomobject]@{ Index=$idx; Total=$total; Name=$name; Status='FAIL'; Build=$build; Patch=$secpatch; Elapsed=$elapsed; Error="gather exit $gatherCode / json missing"; Log=$perZipLog }
        }
    }

    $ok = @(); $fail = @(); $vskip = @()

    $tasks | ForEach-Object -Parallel $worker -ThrottleLimit $Jobs | ForEach-Object {
        $r = $_
        $b = if ($r.Build)   { $r.Build }   else { '?' }
        $p2 = if ($r.Patch)  { $r.Patch }   else { 'none' }
        $line = "[{0,3}/{1}] {2,-4} {3}  (build {4}, patch {5}, {6}s)" -f $r.Index, $r.Total, $r.Status, $r.Name, $b, $p2, $r.Elapsed
        if ($r.Status -eq 'OK') {
            Write-Host $line -ForegroundColor Green
            $ok += $r.Name
        } elseif ($r.Status -eq 'SKIP') {
            Write-Host ($line + "  $($r.Error)") -ForegroundColor DarkGray
            $vskip += $r.Name
            $allVSkip += $r.Name
        } else {
            Write-Host ($line + "  err=$($r.Error)  log=$($r.Log)") -ForegroundColor Red
            $fail += $r.Name
            $allFail += $r.Name
        }
        "[$(Get-Date -Format o)] $($r.Status)  $($r.Name) (build=$b, patch=$p2, $($r.Elapsed)s) $($r.Error)" | Out-File $log -Append
    }

    "[$(Get-Date -Format o)] ===== $tag GATHER BATCH END =====" | Out-File $log -Append

    Write-Host ""
    Write-Host ("=" * 72) -ForegroundColor DarkCyan
    Write-Host "[$tag] DONE  OK=$($ok.Count)  FAIL=$($fail.Count)  SKIP(kernel)=$($vskip.Count)  SKIP(existing)=$($skip.Count)  (log: $log)" -ForegroundColor Cyan
    Write-Host ("=" * 72) -ForegroundColor DarkCyan

    $grandOk    += $ok.Count
    $grandFail  += $fail.Count
    $grandVSkip += $vskip.Count
}

# ---------- grand total ----------
if ($families.Count -gt 1) {
    Write-Host ""
    Write-Host ("=" * 72) -ForegroundColor DarkCyan
    Write-Host "ALL FAMILIES  OK=$grandOk  FAIL=$grandFail  SKIP(kernel)=$grandVSkip  SKIP(existing)=$grandSkip" -ForegroundColor Cyan
    Write-Host ("=" * 72) -ForegroundColor DarkCyan
    if ($allFail.Count) {
        Write-Host "Failed across all families:" -ForegroundColor Yellow
        $allFail | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
    }
    if ($allVSkip.Count) {
        Write-Host "Skipped (kernel gate) across all families:" -ForegroundColor DarkGray
        $allVSkip | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }
    }
}
