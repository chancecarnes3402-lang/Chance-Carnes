#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    dev_tools_check.ps1 - find the development, debugging and driver tools on
    this PC, whether and when they were run, and the settings and
    certificates they leave behind.

.DESCRIPTION
    Why this matters for driver authenticity: driver signing kits, test
    certificates, kernel debuggers and "driver loader" tools are how
    unsigned or unofficial drivers get onto a PC. Finding them shows whether
    an odd driver came from someone developing or loading drivers on purpose.

    Checks:
      1. Installed development software (all users)
      2. Developer settings: Developer Mode, test signing, kernel debugging,
         WSL, Hyper-V, Windows Sandbox, containers
      3. Certificates: code-signing certificates, trusted publishers, and
         root certificates used for testing or traffic interception
      4. Evidence of use: Prefetch and Background Activity Moderator (BAM)
         records of when each tool last ran
      5. Known tool files on every fixed drive (C:, D:, ...), including
         drivers that are known to be abused to load other drivers, and
         whether any of those is registered as a service
      6. Tools reachable on PATH

    Read-only. Nothing is uploaded.

.PARAMETER SkipDiskSearch
    Skip step 5, the slowest part.

.PARAMETER OutputDir
    Where the report goes. Default: %USERPROFILE%\driver-scan
#>
[CmdletBinding()]
param(
    [switch]$SkipDiskSearch,
    [string]$OutputDir = (Join-Path $env:USERPROFILE 'driver-scan')
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OutFile = Join-Path $OutputDir ('devtools-{0}.txt' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$Lines   = New-Object System.Collections.Generic.List[string]
$Summary = New-Object System.Collections.Generic.List[string]

function W([string]$Text = '') { $Lines.Add($Text); Write-Host $Text }
function Format-Utc($Value) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
    return 'n/a'
}
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $out = New-Object System.Collections.Generic.List[string]
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Exe @Arguments 2>&1 | ForEach-Object { $out.Add([string]$_) } }
    finally { $ErrorActionPreference = $saved }
    return ,$out.ToArray()
}

# ---------------------------------------------------------------- catalogue
# Search = $true: look for these file names on every fixed drive.
$Catalog = @(
    [pscustomobject]@{ Search = $true; Category = 'Driver signing / packaging kit (Windows SDK or WDK)'
        Names = 'signtool.exe makecert.exe inf2cat.exe pvk2pfx.exe stampinf.exe infverif.exe devcon.exe certmgr.exe' },
    [pscustomobject]@{ Search = $true; Category = 'Kernel or user-mode debugger'
        Names = 'windbg.exe windbgx.exe kd.exe cdb.exe ntsd.exe x64dbg.exe x32dbg.exe' },
    [pscustomobject]@{ Search = $true; Category = 'Driver loader / signature-enforcement bypass tool'
        Names = 'kdmapper.exe kdu.exe dsefix.exe efidsefix.exe osrloader.exe drvmap.exe furutaka.exe' },
    [pscustomobject]@{ Search = $true; Category = 'Driver known to be abused to load other drivers (also shipped by some legitimate tools)'
        Names = 'iqvw64e.sys gdrv.sys rtcore64.sys rtcore32.sys dbutil_2_3.sys capcom.sys winring0x64.sys winring0.sys asrdrv101.sys asrdrv103.sys asrdrv104.sys mhyprot2.sys aswarpot.sys zamguard64.sys zam64.sys truesight.sys dbk64.sys kprocesshacker.sys' },
    [pscustomobject]@{ Search = $true; Category = 'Reverse engineering / memory editing tool'
        Names = 'ida.exe ida64.exe idaq.exe idaq64.exe ghidrarun.bat cheatengine.exe cheatengine-x86_64.exe processhacker.exe systeminformer.exe pchunter64.exe pchunter32.exe gmer.exe dnspy.exe ilspy.exe hxd.exe pe-bear.exe' },
    [pscustomobject]@{ Search = $false; Category = 'Compiler, build tool, runtime or IDE'
        Names = 'devenv.exe code.exe cursor.exe cl.exe msbuild.exe gcc.exe g++.exe clang.exe cmake.exe nasm.exe ml64.exe rustc.exe cargo.exe go.exe javac.exe java.exe dotnet.exe python.exe pythonw.exe py.exe git.exe node.exe docker.exe wsl.exe vboxmanage.exe vmware.exe' }
)
$ToolCat = @{}
$SearchNames = @{}
foreach ($c in $Catalog) {
    foreach ($n in ($c.Names -split '\s+')) {
        if (-not $n) { continue }
        $ToolCat[$n.ToLowerInvariant()] = $c.Category
        if ($c.Search) { $SearchNames[$n.ToLowerInvariant()] = $c.Category }
    }
}
$AbusedCat = ($Catalog | Where-Object { $_.Category -like 'Driver known to be abused*' }).Category
$LoaderCat = ($Catalog | Where-Object { $_.Category -like 'Driver loader*' }).Category

W 'DEVELOPMENT AND DRIVER TOOLS CHECK'
W ('=' * 78)
W "Computer: $env:COMPUTERNAME    Checked: $(Format-Utc (Get-Date))"
W "Report:   $OutFile"
W

# ---------------------------------------------------------------- 1. installed
W '1. INSTALLED DEVELOPMENT SOFTWARE'
try {
    $rx = 'Visual Studio|Windows Software Development Kit|Windows Driver Kit|Windows Kits|\bWDK\b|\bSDK\b|Debugging Tools|WinDbg|' +
          'Python|\bGit\b|GitHub|Node\.js|JetBrains|IntelliJ|PyCharm|Rider|CLion|Android Studio|Eclipse|MinGW|MSYS|Cygwin|LLVM|Clang|' +
          'CMake|NASM|Rust|Go Programming|Development Kit|JDK|OpenJDK|Docker|VirtualBox|VMware|Hyper-V|Ubuntu|Debian|Kali|' +
          'x64dbg|\bIDA\b|Ghidra|Cheat Engine|Process Hacker|System Informer|Wireshark|Npcap|WinPcap|Fiddler|Burp|Charles|mitmproxy|' +
          'Postman|Sysinternals|Notepad\+\+|Sublime|Cursor|Unity|Unreal|AutoHotkey|Perl|Ruby|PHP|ActiveState|OSR|Driver Loader'
    $roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
               'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    $apps = @()
    foreach ($r in $roots) {
        if (Test-Path -LiteralPath $r) {
            $apps += @(Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue | ForEach-Object {
                try { Get-ItemProperty -LiteralPath $_.PSPath } catch { }
            })
        }
    }
    # Per-user installs of other accounts (loaded profiles only)
    foreach ($sid in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $r = "Registry::HKEY_USERS\$($sid.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        if (Test-Path -LiteralPath $r) {
            $apps += @(Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue | ForEach-Object {
                try { Get-ItemProperty -LiteralPath $_.PSPath } catch { }
            })
        }
    }
    $dev = @($apps | Where-Object { $_.DisplayName -and $_.DisplayName -match $rx } | Sort-Object DisplayName -Unique)
    foreach ($a in $dev) {
        W ("   {0} {1}" -f $a.DisplayName, $a.DisplayVersion)
        W ("      publisher: {0} | installed: {1} | location: {2}" -f $a.Publisher, $a.InstallDate, $a.InstallLocation)
    }
    if ($dev.Count -eq 0) { W '   none found' }
    $Summary.Add("Installed development programs: $($dev.Count)")
} catch { W "   could not be checked: $($_.Exception.Message)" }
W

# ---------------------------------------------------------------- 2. settings
W '2. DEVELOPER SETTINGS'
try {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock'
    $dm = $null
    if (Test-Path -LiteralPath $k) { $dm = (Get-ItemProperty -LiteralPath $k).AllowDevelopmentWithoutDevLicense }
    W "   Developer Mode ............ $(if ($dm -eq 1) { 'ON' } else { 'off' })"
    if ($dm -eq 1) { $Summary.Add('Developer Mode is ON') }
} catch { W "   Developer Mode: could not be checked ($($_.Exception.Message))" }
try {
    $bcd = Invoke-Native 'bcdedit.exe' @('/enum', '{current}')
    $ts = 'No'; $dbg = 'No'; $nic = 'No'
    foreach ($l in $bcd) {
        if ($l -match '^\s*testsigning\s+(\S+)') { $ts = $Matches[1] }
        if ($l -match '^\s*debug\s+(\S+)') { $dbg = $Matches[1] }
        if ($l -match '^\s*nointegritychecks\s+(\S+)') { $nic = $Matches[1] }
    }
    W "   Test signing .............. $ts"
    W "   Kernel debugging .......... $dbg"
    W "   Integrity checks off ...... $nic"
    if ($ts -match '^(Yes|On)$') { $Summary.Add('Test signing is ON (lets self-signed drivers load)') }
    if ($dbg -match '^(Yes|On)$') { $Summary.Add('Kernel debugging is ON') }
    if ($nic -match '^(Yes|On)$') { $Summary.Add('Driver integrity checks are OFF') }
} catch { W "   Boot settings: could not be checked ($($_.Exception.Message))" }
try {
    $feat = @(Get-WindowsOptionalFeature -Online | Where-Object {
        $_.State -eq 'Enabled' -and $_.FeatureName -match 'Hyper-V|Subsystem-Linux|VirtualMachinePlatform|Containers|DisposableClientVM|IIS-WebServerRole|TelnetClient|TFTP|SMB1'
    } | ForEach-Object { $_.FeatureName })
    W "   Enabled dev features ...... $(if ($feat.Count) { $feat -join ', ' } else { 'none of interest' })"
} catch { W "   Windows features: could not be checked ($($_.Exception.Message))" }
try {
    $distros = @()
    foreach ($sid in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        $lx = "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Lxss"
        if (Test-Path -LiteralPath $lx) {
            $distros += @(Get-ChildItem -LiteralPath $lx -ErrorAction SilentlyContinue | ForEach-Object {
                try { (Get-ItemProperty -LiteralPath $_.PSPath).DistributionName } catch { }
            } | Where-Object { $_ })
        }
    }
    W "   WSL Linux distributions ... $(if ($distros.Count) { ($distros | Select-Object -Unique) -join ', ' } else { 'none' })"
} catch { W "   WSL: could not be checked ($($_.Exception.Message))" }
W

# ---------------------------------------------------------------- 3. certificates
W '3. CERTIFICATES'
W '   Code-signing certificates, trusted publishers, and root certificates whose'
W '   names suggest testing or traffic interception. A self-made certificate in'
W '   "Trusted Root" or "Trusted Publishers" is how test-signed drivers are trusted.'
try {
    $interest = 'test|WDK|driver|dev|localhost|mkcert|Fiddler|DO_NOT_TRUST|Burp|PortSwigger|Charles|mitmproxy|Proxy|self|IIS Express|ASP\.NET Core HTTPS'
    $found = 0
    foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher', 'Cert:\LocalMachine\My',
                         'Cert:\CurrentUser\Root', 'Cert:\CurrentUser\TrustedPublisher', 'Cert:\CurrentUser\My')) {
        $certs = @(Get-ChildItem -LiteralPath $store -ErrorAction SilentlyContinue)
        foreach ($c in $certs) {
            $codeSign = @($c.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId }) -contains '1.3.6.1.5.5.7.3.3'
            $selfMade = ($c.Subject -eq $c.Issuer)
            $isPub    = $store -like '*TrustedPublisher'
            $named    = ($c.Subject -match $interest)
            if ($codeSign -or $isPub -or ($named -and ($store -like '*Root' -or $selfMade))) {
                $found++
                $why = @()
                if ($codeSign) { $why += 'code signing' }
                if ($isPub) { $why += 'trusted publisher' }
                if ($selfMade) { $why += 'self-signed' }
                if ($named) { $why += 'name suggests test/interception' }
                W "   [$store] $($c.Subject)"
                W "      issuer: $($c.Issuer) | valid $(Format-Utc $c.NotBefore) to $(Format-Utc $c.NotAfter) | private key: $($c.HasPrivateKey) | $($why -join ', ')"
                W "      thumbprint: $($c.Thumbprint)"
            }
        }
    }
    if ($found -eq 0) { W '   none found' }
    $Summary.Add("Certificates of interest: $found")
} catch { W "   could not be checked: $($_.Exception.Message)" }
W

# ---------------------------------------------------------------- 4. evidence of use
W '4. EVIDENCE THE TOOLS WERE RUN'
$ran = 0
try {
    W '   Prefetch (C:\Windows\Prefetch): file created ~ first run of that record, modified ~ last run'
    $pf = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'Prefetch') -Filter '*.pf' -File -ErrorAction Stop)
    foreach ($p in ($pf | Sort-Object LastWriteTime)) {
        if ($p.Name -match '^(.+)-[0-9A-F]{8}\.pf$') {
            $exe = $Matches[1].ToLowerInvariant()
            if ($ToolCat.ContainsKey($exe)) {
                $ran++
                W ("      {0,-24} first {1}  last {2}   ({3})" -f $exe, (Format-Utc $p.CreationTime), (Format-Utc $p.LastWriteTime), $ToolCat[$exe])
            }
        }
    }
    if ($pf.Count -eq 0) { W '      Prefetch is empty or turned off' }
} catch { W "      could not be read: $($_.Exception.Message)" }
try {
    W '   Background Activity Moderator (last run time per user, kept about a week)'
    $hklm = [Microsoft.Win32.Registry]::LocalMachine
    foreach ($rootPath in @('SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'SYSTEM\CurrentControlSet\Services\bam\UserSettings')) {
        $root = $hklm.OpenSubKey($rootPath)
        if ($null -eq $root) { continue }
        try {
            foreach ($sid in $root.GetSubKeyNames()) {
                $uk = $root.OpenSubKey($sid)
                if ($null -eq $uk) { continue }
                try {
                    $user = $sid
                    try { $user = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
                    foreach ($vn in $uk.GetValueNames()) {
                        $exe = ($vn -split '\\')[-1].ToLowerInvariant()
                        if (-not $ToolCat.ContainsKey($exe)) { continue }
                        $v = $uk.GetValue($vn)
                        $when = 'n/a'
                        if ($v -is [byte[]] -and $v.Length -ge 8) { $when = Format-Utc ([DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($v, 0))) }
                        $ran++
                        W ("      {0}  last run {1}  by {2}" -f $vn, $when, $user)
                    }
                } finally { $uk.Close() }
            }
        } finally { $root.Close() }
    }
} catch { W "      could not be read: $($_.Exception.Message)" }
$Summary.Add("Run records for listed tools: $ran")
W

# ---------------------------------------------------------------- 5. disk search
W '5. TOOL FILES ON EVERY FIXED DRIVE'
$diskHits = @()
if ($SkipDiskSearch) {
    W '   skipped (-SkipDiskSearch)'
} else {
    foreach ($drv in @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) {
        Write-Host "   searching $($drv.Name) ..." -ForegroundColor Cyan
        Get-ChildItem -LiteralPath $drv.RootDirectory.FullName -Recurse -File -Force -ErrorAction SilentlyContinue |
            ForEach-Object {
                $n = $_.Name.ToLowerInvariant()
                if ($SearchNames.ContainsKey($n)) { $diskHits += $_ }
            }
    }
    foreach ($f in ($diskHits | Sort-Object { $SearchNames[$_.Name.ToLowerInvariant()] }, FullName)) {
        $cat = $SearchNames[$f.Name.ToLowerInvariant()]
        $sig = 'n/a'; $signer = ''; $hash = ''
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
            $sig = [string]$s.Status
            if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject }
        } catch { $sig = "check failed: $($_.Exception.Message)" }
        try { $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash } catch { }
        W "   $($f.FullName)"
        W "      $cat"
        W "      created $(Format-Utc $f.CreationTimeUtc) | modified $(Format-Utc $f.LastWriteTimeUtc) | signature $sig $signer"
        W "      SHA-256 $hash"
    }
    if ($diskHits.Count -eq 0) { W '   none found' }
    $Summary.Add("Tool files found on disk: $($diskHits.Count) (loader tools: $(@($diskHits | Where-Object { $SearchNames[$_.Name.ToLowerInvariant()] -eq $LoaderCat }).Count), abusable drivers: $(@($diskHits | Where-Object { $SearchNames[$_.Name.ToLowerInvariant()] -eq $AbusedCat }).Count))")
}
try {
    W '   Abusable drivers registered as services:'
    $svcRoot = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    $reg = 0
    foreach ($name in $svcRoot.GetSubKeyNames()) {
        $k = $svcRoot.OpenSubKey($name)
        if ($null -eq $k) { continue }
        try {
            $ip = [string]$k.GetValue('ImagePath')
            $file = $(if ($ip) { ($ip.Trim('"') -split '\\')[-1].ToLowerInvariant() } else { "$name.sys".ToLowerInvariant() })
            if ($SearchNames.ContainsKey($file) -and $SearchNames[$file] -eq $AbusedCat) {
                $reg++
                W "      service '$name' -> $ip (start $($k.GetValue('Start')))"
            }
        } finally { $k.Close() }
    }
    $svcRoot.Close()
    if ($reg -eq 0) { W '      none' }
    if ($reg -gt 0) { $Summary.Add("Abusable drivers registered as services: $reg") }
} catch { W "      could not be checked: $($_.Exception.Message)" }
W

# ---------------------------------------------------------------- 6. PATH
W '6. TOOLS ON PATH'
foreach ($t in @('git', 'python', 'py', 'node', 'npm', 'dotnet', 'cl', 'msbuild', 'gcc', 'clang', 'cargo', 'go', 'java', 'javac',
                 'docker', 'wsl', 'code', 'signtool', 'makecert', 'inf2cat', 'windbg', 'kd', 'cdb', 'devcon')) {
    $c = Get-Command $t -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { W ("   {0,-10} {1}" -f $t, $c.Path) }
}
W '   PATH folders:'
foreach ($p in ($env:Path -split ';' | Where-Object { $_ } | Select-Object -Unique)) { W "      $p" }
W

# ---------------------------------------------------------------- summary
W 'SUMMARY'
foreach ($s in $Summary) { W "   - $s" }
W
W 'HOW TO READ THIS'
W '   - Driver loader / bypass tools (kdmapper, KDU, DSEFix, OSR Loader...) exist to load'
W '     drivers Windows would otherwise refuse. Finding one, or a record that it ran, is'
W '     significant: keep this report and the files, and get expert help.'
W '   - "Abusable" drivers are legitimate, signed drivers with known flaws (for example'
W '     RTCore64.sys from MSI Afterburner, WinRing0 from hardware monitors). They are'
W '     normal if you use that software; if not, they are a classic way to load malware.'
W '   - A signing kit plus a self-signed code-signing certificate in Trusted Root or'
W '     Trusted Publishers plus test signing ON means someone built and test-signed'
W '     drivers on this PC. Compare the certificate thumbprint with the signer of any'
W '     unverified driver in report.txt from verify_drivers.ps1.'
W '   - Compilers, Python, Git, IDEs on their own are ordinary for a developer PC.'

$Lines | Out-File -LiteralPath $OutFile -Encoding UTF8
Write-Host ''
Write-Host "Report saved: $OutFile" -ForegroundColor Green
