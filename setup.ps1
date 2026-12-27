param(
    [switch]$CheckOnly,
    [switch]$NoLaunch,
    [switch]$NoFirewall,
    [switch]$NoShortcut,
    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }

function Write-Header($text) {
    Write-Host ""
    Write-Host "==============================================================" -ForegroundColor Cyan
    Write-Host "  $text" -ForegroundColor White
    Write-Host "==============================================================" -ForegroundColor Cyan
}

function Write-Step($num, $title) {
    Write-Host ""
    Write-Host "[$num] $title" -ForegroundColor Cyan
}

function Write-Ok($msg)   { Write-Host "  [OK]   $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "  [WARN] $msg" -ForegroundColor Yellow }
function Write-Fail($msg) { Write-Host "  [FAIL] $msg" -ForegroundColor Red }
function Write-Info($msg) { Write-Host "  [INFO] $msg" -ForegroundColor Gray }

function Refresh-UserPath {
    $machinePath = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
    $userPath = [System.Environment]::GetEnvironmentVariable("Path", "User")
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    $env:Path = "$cargoBin;$userPath;$machinePath"
}

function Find-CargoExe {
    $cmd = Get-Command cargo -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $fallback = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
    if (Test-Path $fallback) { return $fallback }
    return $null
}

function Install-RustToolchain {
    Write-Info "Rust/Cargo not found. Attempting automatic installation..."
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Info "Installing Rustup via winget..."
        & winget install --id Rustlang.Rustup -e --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE -eq 0) {
            Refresh-UserPath
            if (Find-CargoExe) {
                Write-Ok "Rust installed via winget."
                return $true
            }
        }
        Write-Warn "winget install did not complete cleanly; trying official rustup-init.exe..."
    }

    try {
        $tmpInit = Join-Path $env:TEMP "rustup-init-localdrop.exe"
        Write-Info "Downloading https://win.rustup.rs/x86_64 ..."
        Invoke-WebRequest -Uri "https://win.rustup.rs/x86_64" -OutFile $tmpInit -UseBasicParsing
        Write-Info "Running rustup-init.exe -y --default-toolchain stable ..."
        & $tmpInit -y --default-toolchain stable
        Remove-Item -Force $tmpInit -ErrorAction SilentlyContinue
        Refresh-UserPath
        if (Find-CargoExe) {
            Write-Ok "Rust installed via rustup-init.exe."
            return $true
        }
    } catch {
        Write-Fail "Failed to install Rust automatically: $($_.Exception.Message)"
    }
    return $false
}

function Build-LocalDropBinary {
    $cargo = Find-CargoExe
    if (-not $cargo) {
        if (-not (Install-RustToolchain)) {
            Write-Fail "Install Rust manually from https://rustup.rs/ and re-run setup.bat."
            return $false
        }
        $cargo = Find-CargoExe
    }
    Write-Info "Building LocalDrop Rust release binary (this may take a few minutes)..."
    Push-Location $Root
    try {
        & $cargo build --release
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "cargo build --release failed (exit $LASTEXITCODE)."
            return $false
        }
        $built = Get-ChildItem -Path (Join-Path $Root "target") -Filter "localdrop.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "\\release\\localdrop\.exe$" } |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 1
        if (-not $built) {
            Write-Fail "Compiled localdrop.exe not found under target\."
            return $false
        }
        Copy-Item -Force $built.FullName (Join-Path $Root "localdrop.exe")
        Write-Ok "Built and copied localdrop.exe ($($built.Length) bytes)."
        return $true
    } finally {
        Pop-Location
    }
}

Write-Header "LocalDrop Rust - Automated Setup & Requirements Checker"
Write-Info "Install Directory: $Root"
if ($CheckOnly) { Write-Info "Mode: CHECK-ONLY (no changes will be made)" }

$issues = 0

# Step 1: System & Architecture
Write-Step "1/6" "Checking Operating System & Architecture"
if ($env:OS -like "*Windows*") {
    $osVer = [System.Environment]::OSVersion.VersionString
    $is64 = [System.Environment]::Is64BitOperatingSystem
    Write-Ok "$osVer (64-bit: $is64)"
    if (-not $is64) {
        Write-Warn "32-bit OS detected. Pre-compiled binary targets 64-bit Windows."
        $issues++
    }
} else {
    Write-Fail "This setup script targets Windows. Build manually on Linux/macOS with: cargo build --release"
    exit 1
}

# Step 2: Binary & Rust Toolchain
Write-Step "2/6" "Checking LocalDrop Binary & Build Toolchain"
$exePath = Join-Path $Root "localdrop.exe"
$needBuild = $Rebuild -or (-not (Test-Path $exePath))

if ((Test-Path $exePath) -and (-not $Rebuild)) {
    $fi = Get-Item $exePath
    $hash = (Get-FileHash -Path $exePath -Algorithm SHA256).Hash
    Write-Ok "Pre-compiled localdrop.exe found ($([math]::Round($fi.Length / 1MB, 2)) MB) - no compiler required!"
    Write-Info "SHA-256: $hash"
} else {
    $cargo = Find-CargoExe
    if ($cargo) {
        $rustcVer = (& rustc --version 2>$null)
        Write-Ok "Rust toolchain available: $rustcVer"
    } else {
        Write-Warn "localdrop.exe missing and Rust/Cargo not installed."
    }

    if ($CheckOnly) {
        if (-not (Test-Path $exePath)) { $issues++ }
    } elseif ($needBuild) {
        if (-not (Build-LocalDropBinary)) {
            $issues++
        }
    }
}

# Step 3: Storage Folders & Categories
Write-Step "3/6" "Checking Storage Directories & Categories"
$categories = @("Images", "Videos", "Audio", "Documents", "Archives", "Apps", "Code", "Others")
$requiredDirs = @(
    "Received",
    "Shared",
    "Personal",
    "Devices",
    "Profile"
)
foreach ($cat in $categories) {
    $requiredDirs += (Join-Path "Received" $cat)
    $requiredDirs += (Join-Path "Shared" $cat)
}

$missingDirs = 0
foreach ($rel in $requiredDirs) {
    $full = Join-Path $Root $rel
    if (-not (Test-Path $full)) {
        if ($CheckOnly) {
            $missingDirs++
        } else {
            New-Item -ItemType Directory -Path $full -Force | Out-Null
        }
    }
}
if ($CheckOnly -and $missingDirs -gt 0) {
    Write-Warn "$missingDirs storage folder(s) not yet created (auto-created on setup/first launch)."
} else {
    Write-Ok "All storage roots & 8 category folders are ready."
}

# Step 4: Network & Port 8080
Write-Step "4/6" "Checking Local Network (LAN) & Port 8080"
$lanIps = @()
try {
    $lanIps = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -notlike "127.*" -and
            $_.IPAddress -notlike "169.254.*" -and
            $_.InterfaceAlias -notmatch "Loopback|vEthernet|WSL|Docker|VMware|VirtualBox"
        } |
        Select-Object -ExpandProperty IPAddress -Unique)
} catch {
    $lanIps = @()
}

if ($lanIps.Count -gt 0) {
    Write-Ok "Active LAN IPv4: $($lanIps -join ', ')"
    Write-Info "Laptop Host (Admin) : http://localhost:8080"
    Write-Info "Mobile / LAN URL    : http://$($lanIps[0]):8080"
} else {
    Write-Warn "No active Wi-Fi/Ethernet IPv4 detected. Connect to Wi-Fi or Hotspot for mobile sharing."
}

$portBusy = $null
try {
    $portBusy = Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
} catch { }
if ($portBusy) {
    $procName = (Get-Process -Id $portBusy.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    if ($procName -eq "localdrop") {
        Write-Ok "Port 8080 is already running LocalDrop (PID $($portBusy.OwningProcess))."
    } else {
        Write-Warn "Port 8080 is currently used by '$procName' (PID $($portBusy.OwningProcess)). LocalDrop will auto-select the next free port (e.g. 8081)."
    }
} else {
    Write-Ok "Port 8080 is free and ready."
}

# Step 5: Hardened Windows Firewall Rule (LocalSubnet Only)
Write-Step "5/6" "Checking Windows Firewall LAN Rule (LocalSubnet Only)"
$fwOut = (netsh advfirewall firewall show rule name="LocalDrop Rust LAN (8080)" 2>$null) -join "`n"
$fwOk = $fwOut -match "LocalDrop Rust LAN \(8080\)"
if ($fwOk) {
    Write-Ok "Hardened LAN-only firewall rule 'LocalDrop Rust LAN (8080)' is installed."
} else {
    Write-Warn "Windows Firewall rule for port 8080 is NOT installed yet (phones on Wi-Fi may be blocked)."
    if (-not $CheckOnly -and -not $NoFirewall) {
        $fwScript = Join-Path $Root "allow-firewall.bat"
        if (Test-Path $fwScript) {
            $ans = Read-Host "  Add LAN-only (LocalSubnet) firewall rule now? [Y/n]"
            if ($ans -eq "" -or $ans -match "^[Yy]") {
                Write-Info "Launching allow-firewall.bat (UAC prompt may appear)..."
                Start-Process -FilePath $fwScript -Verb RunAs -Wait
                $fwOut2 = (netsh advfirewall firewall show rule name="LocalDrop Rust LAN (8080)" 2>$null) -join "`n"
                if ($fwOut2 -match "LocalDrop Rust LAN \(8080\)") {
                    Write-Ok "Firewall rule installed successfully."
                } else {
                    Write-Warn "Firewall rule was not confirmed. You can run allow-firewall.bat manually as Administrator."
                }
            }
        }
    }
}

# Step 6: Desktop Shortcut
Write-Step "6/6" "Checking Desktop Shortcut"
$desktop = [System.Environment]::GetFolderPath("Desktop")
$lnkPath = Join-Path $desktop "LocalDrop Rust.lnk"
if (Test-Path $lnkPath) {
    Write-Ok "Desktop shortcut exists: $lnkPath"
} else {
    Write-Info "Desktop shortcut not yet created."
    if (-not $CheckOnly -and -not $NoShortcut) {
        $ans = Read-Host "  Create Desktop shortcut 'LocalDrop Rust'? [Y/n]"
        if ($ans -eq "" -or $ans -match "^[Yy]") {
            try {
                $wsh = New-Object -ComObject WScript.Shell
                $sc = $wsh.CreateShortcut($lnkPath)
                $sc.TargetPath = Join-Path $Root "start.bat"
                $sc.WorkingDirectory = $Root
                $sc.Description = "Launch LocalDrop Rust - Local IP File Sharing"
                $ico = Join-Path $Root "public\logo.ico"
                if (Test-Path $ico) {
                    $sc.IconLocation = "$ico,0"
                }
                $sc.Save()
                Write-Ok "Desktop shortcut created: $lnkPath"
            } catch {
                Write-Warn "Could not create shortcut: $($_.Exception.Message)"
            }
        }
    }
}

# Summary
Write-Header "Setup Summary"
if ($issues -eq 0) {
    Write-Ok "All requirements satisfied! LocalDrop Rust is ready to launch."
} else {
    Write-Warn "Setup completed with $issues issue(s). Review warnings above."
}

if (-not $CheckOnly -and -not $NoLaunch -and (Test-Path $exePath)) {
    $launchAns = Read-Host "Launch LocalDrop Rust now? [Y/n]"
    if ($launchAns -eq "" -or $launchAns -match "^[Yy]") {
        Start-Process -FilePath (Join-Path $Root "start.bat") -WorkingDirectory $Root
        Write-Ok "Launched start.bat!"
    }
}

exit $(if ($issues -eq 0) { 0 } else { 1 })
