#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    verify_drivers.ps1 - check whether Windows drivers and their configuration
    are authentic, and collect the evidence a quick check leaves unverified.

.DESCRIPTION
    For each driver you name with -Driver (or, if you name none, each driver
    that fails a signature check, sits in an unusual folder, or is loaded
    without being registered), the script answers six questions:

      1. Full path       Where the file really is: the service's ImagePath,
                         the path the kernel loaded it from, Driver Store
                         copies, or a disk search if the name is not
                         registered anywhere.
      2. Timestamps      Created / modified / accessed (UTC), PE link time,
                         when the service's registry key last changed, the
                         Amcache inventory record, and Windows' driver
                         install log (setupapi).
      3. Execution       Whether it is loaded now, and service-install,
                         load-failure, Code Integrity and Plug and Play
                         events, read from the live logs AND from older
                         copies (archived logs, shadow copies, Windows.old).
      4. Modified?       SHA-256/SHA-1 hashes compared with the Driver Store
                         copy, the hash Windows recorded in Amcache, and the
                         copies in shadow copies; NTFS change-journal entries.
      5. Signature       Status, the exact reason a check fails, signer,
                         timestamp and full certificate chain, revocation,
                         plus Sysinternals sigcheck and SDK signtool (kernel
                         policy) when they are available.
      6. Other versions  Shadow copies, Driver Store versions, Windows.old,
                         restore points.

    It also reports the settings that decide whether unsigned drivers can
    load (test signing, integrity checks, Secure Boot, Memory Integrity,
    vulnerable-driver blocklist, Cryptographic Services) and explains event
    log "Access denied" errors (who may read each log, how far back it goes,
    and whether it was cleared).

    The script changes no driver, service or setting. While it runs it makes
    temporary folder links to existing shadow copies and mounts a COPY of the
    Amcache hive; both are removed before it exits. Nothing is uploaded. The
    only network traffic is Windows' usual certificate revocation check.

.PARAMETER Driver
    Service names, file names (foo.sys) or full paths of the drivers to check.
    Wildcards work. Separate several with commas.

.PARAMETER All
    Check every driver in depth, not only the ones that look wrong. Slow.

.PARAMETER OutputDir
    Where results go. Default: %USERPROFILE%\driver-scan

.PARAMETER CollectFiles
    Also copy each checked driver file, and any different older versions
    found, into the evidence folder for an expert.

.PARAMETER SkipDiskSearch
    Do not search the whole disk for names that are not registered.

.PARAMETER SkipUsnJournal
    Do not read the NTFS change journal.

.PARAMETER SkipLogExport
    Do not save full copies of the event logs.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\verify_drivers.ps1 -Driver foo,bar.sys

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\verify_drivers.ps1
#>
[CmdletBinding()]
param(
    [string[]]$Driver,
    [switch]$All,
    [string]$OutputDir = (Join-Path $env:USERPROFILE 'driver-scan'),
    [switch]$CollectFiles,
    [switch]$SkipDiskSearch,
    [switch]$SkipUsnJournal,
    [switch]$SkipLogExport
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

# ============================================================================
#  Setup
# ============================================================================
$Stamp     = Get-Date -Format 'yyyyMMdd-HHmmss'
$RunDir    = Join-Path $OutputDir "scan-$Stamp"
$EvDir     = Join-Path $RunDir 'evidence'
$WorkDir   = Join-Path $RunDir 'work'
$ShadowDir = Join-Path $RunDir 'shadow-links'
foreach ($dir in @($RunDir, $EvDir, $WorkDir, $ShadowDir)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

$Now       = (Get-Date).ToUniversalTime()
$Epoch     = New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)
$Problems  = New-Object System.Collections.Generic.List[string]
$Shadows   = New-Object System.Collections.Generic.List[object]
$SysFlags  = New-Object System.Collections.Generic.List[object]
$Targets   = New-Object System.Collections.Generic.List[object]
$AllEvents = New-Object System.Collections.Generic.List[object]
$LogAccess = New-Object System.Collections.Generic.List[object]
$Report    = New-Object System.Collections.Generic.List[string]
$script:LastNativeExit = 0

# "powershell -File script.ps1 -Driver a,b" delivers one string "a,b".
$Driver = @($Driver | ForEach-Object { "$_" -split ',' } |
            ForEach-Object { $_.Trim().Trim('"').Trim("'") } | Where-Object { $_ })

$StartNames = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }
$TypeNames  = @{ 1 = 'kernel driver'; 2 = 'file system driver'; 8 = 'recognizer driver' }

# ============================================================================
#  Small helpers
# ============================================================================
function Write-Step([string]$Text) { Write-Host "[*] $Text" -ForegroundColor Cyan }
function Write-Note([string]$Text) { Write-Host "[!] $Text" -ForegroundColor Yellow }

function Add-Problem([string]$What, [string]$Why) {
    $msg = "$What could not be checked: $Why"
    $Problems.Add($msg)
    Write-Note $msg
}

function Format-Utc($Value) {
    if ($null -eq $Value) { return 'n/a' }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
    return [string]$Value
}

function Get-CN([string]$Subject) {
    if (-not $Subject) { return $null }
    if ($Subject -match 'CN=("[^"]*"|[^,]*)') { return $Matches[1].Trim('"').Trim() }
    return $Subject
}

function Get-SafeName([string]$Name) { return ($Name -replace '[^\w.-]', '_') }

function Get-Trimmed([string]$Text, [int]$Max = 200) {
    if (-not $Text) { return '' }
    $one = ($Text -replace '\s+', ' ').Trim()
    if ($one.Length -le $Max) { return $one }
    return $one.Substring(0, $Max - 3) + '...'
}

function Get-StartName($Value) {
    if ($null -eq $Value) { return 'not set' }
    $i = [int]$Value
    if ($StartNames.ContainsKey($i)) { return "$($StartNames[$i]) ($i)" }
    return "$i"
}

function Test-Yes([string]$Value) { return ($Value -match '^\s*(yes|on|true|1)\s*$') }

# Runs a console program, returns its output lines, never throws on stderr.
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $lines = New-Object System.Collections.Generic.List[string]
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { $lines.Add([string]$_) }
        $script:LastNativeExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $saved
    }
    return ,$lines.ToArray()
}

# ============================================================================
#  Native calls: registry key times, loaded kernel modules, device names
# ============================================================================
$NativeSource = @'
using System;
using System.Text;
using System.Runtime.InteropServices;

public static class DrvScanNative {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegQueryInfoKey(IntPtr hKey, IntPtr lpClass, IntPtr lpcchClass, IntPtr lpReserved,
        IntPtr lpcSubKeys, IntPtr lpcbMaxSubKeyLen, IntPtr lpcbMaxClassLen, IntPtr lpcValues,
        IntPtr lpcbMaxValueNameLen, IntPtr lpcbMaxValueLen, IntPtr lpcbSecurityDescriptor,
        out long lpftLastWriteTime);

    // Last time anything in this registry key was changed (UTC).
    public static DateTime KeyLastWriteUtc(IntPtr hKey) {
        long ft;
        int rc = RegQueryInfoKey(hKey, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
            IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft);
        if (rc != 0) throw new System.ComponentModel.Win32Exception(rc);
        return DateTime.FromFileTimeUtc(ft);
    }

    [DllImport("ntdll.dll")]
    static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int length, out int returnLength);

    // Every module loaded in the kernel right now (SystemModuleInformation),
    // including drivers that are not registered as services.
    public static string[] LoadedKernelModules() {
        int len = 1 << 20;
        for (int attempt = 0; attempt < 6; attempt++) {
            IntPtr buf = Marshal.AllocHGlobal(len);
            try {
                int needed;
                int status = NtQuerySystemInformation(11, buf, len, out needed);
                if (status == unchecked((int)0xC0000004)) { len = Math.Max(needed + 4096, len * 2); continue; }
                if (status != 0) throw new InvalidOperationException("NtQuerySystemInformation failed: 0x" + status.ToString("X8"));
                int count = Marshal.ReadInt32(buf);
                int entrySize = IntPtr.Size == 8 ? 296 : 284;
                int nameOffset = IntPtr.Size * 3 + 16;
                string[] names = new string[count];
                for (int i = 0; i < count; i++) {
                    IntPtr p = new IntPtr(buf.ToInt64() + IntPtr.Size + (long)i * entrySize + nameOffset);
                    names[i] = Marshal.PtrToStringAnsi(p);
                }
                return names;
            } finally {
                Marshal.FreeHGlobal(buf);
            }
        }
        throw new InvalidOperationException("NtQuerySystemInformation: buffer kept growing");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    // "C:" -> "\Device\HarddiskVolume3"
    public static string DosDeviceTarget(string drive) {
        StringBuilder sb = new StringBuilder(1024);
        uint n = QueryDosDevice(drive, sb, sb.Capacity);
        return n == 0 ? null : sb.ToString();
    }
}
'@
if (-not ('DrvScanNative' -as [type])) { Add-Type -TypeDefinition $NativeSource -Language CSharp }

$DevMap = @{}
foreach ($drv in [IO.DriveInfo]::GetDrives()) {
    try {
        $letter = $drv.Name.Substring(0, 2)
        $target = [DrvScanNative]::DosDeviceTarget($letter)
        if ($target) { $DevMap[$target] = $letter }
    } catch { }
}

# Turns the many ways Windows writes a driver path into a normal full path.
function Resolve-DriverPath([string]$Raw, [string]$ServiceName) {
    if ([string]::IsNullOrWhiteSpace($Raw)) {
        if ($ServiceName) { return [IO.Path]::Combine($env:SystemRoot, "System32\drivers\$ServiceName.sys") }
        return $null
    }
    $p = [Environment]::ExpandEnvironmentVariables($Raw.Trim().Trim('"'))
    if ($p -match '^\\SystemRoot\\(.*)$') { return [IO.Path]::Combine($env:SystemRoot, $Matches[1]) }
    if ($p -match '^\\\?\?\\(.*)$')       { return $Matches[1] }
    if ($p -match '^\\\\\?\\(.*)$')       { return $Matches[1] }
    if ($p -match '^(\\Device\\[^\\]+)\\(.*)$') {
        $dev = $Matches[1]; $rest = $Matches[2]
        if ($DevMap.ContainsKey($dev)) { return [IO.Path]::Combine($DevMap[$dev] + '\', $rest) }
        return $p
    }
    if ($p -match '^[A-Za-z]:\\' -or $p -match '^\\\\') { return $p }
    if ($p -match '^\\') { return ($env:SystemDrive + $p) }
    return [IO.Path]::Combine($env:SystemRoot, $p)
}

function Get-LocationClass([string]$Path) {
    if (-not $Path) { return 'unknown' }
    $p   = $Path.ToLowerInvariant()
    $win = $env:SystemRoot.TrimEnd('\').ToLowerInvariant() + '\'
    if ($p -match '\\(users|programdata|temp|tmp|appdata|downloads|\$recycle\.bin|perflogs)\\' -or
        $p.StartsWith($win + 'temp\')) { return 'suspicious' }
    if ($p.StartsWith($win + 'system32\')) { return 'standard' }
    if ($p -match '^[a-z]:\\program files( \(x86\))?\\') { return 'vendor folder' }
    if ($p.StartsWith($win)) { return 'unusual (inside the Windows folder)' }
    return 'unusual'
}

# Reads the PE header: build (link) time, machine, subsystem.
function Get-PeInfo([string]$Path) {
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $buf = New-Object byte[] 4096
        $n = $fs.Read($buf, 0, $buf.Length)
        if ($n -lt 64 -or $buf[0] -ne 0x4D -or $buf[1] -ne 0x5A) { return $null }
        $pe = [BitConverter]::ToInt32($buf, 0x3C)
        if ($pe -lt 0 -or ($pe + 24 + 72) -gt $n) { return $null }
        if ([BitConverter]::ToUInt32($buf, $pe) -ne 0x00004550) { return $null }
        $machine = [BitConverter]::ToUInt16($buf, $pe + 4)
        $stamp   = [BitConverter]::ToUInt32($buf, $pe + 8)
        $opt     = $pe + 24
        $magic   = [BitConverter]::ToUInt16($buf, $opt)
        $subsys  = [BitConverter]::ToUInt16($buf, $opt + 68)
        return [pscustomobject]@{
            Machine     = ('0x{0:X4}' -f $machine)
            Is64Bit     = ($magic -eq 0x20B)
            LinkTimeRaw = $stamp
            LinkTime    = $Epoch.AddSeconds($stamp)
            Subsystem   = $(if ($subsys -eq 1) { 'native (kernel)' } else { "$subsys" })
        }
    } finally {
        $fs.Dispose()
    }
}

function Get-Hashes([string]$Path) {
    return [pscustomobject]@{
        SHA256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        SHA1   = (Get-FileHash -LiteralPath $Path -Algorithm SHA1).Hash
        MD5    = (Get-FileHash -LiteralPath $Path -Algorithm MD5).Hash
    }
}

# Full signature detail: status, reason, signer, timestamp, chain, revocation.
function Get-SignatureInfo([string]$Path) {
    $s = Get-AuthenticodeSignature -LiteralPath $Path
    $o = [ordered]@{
        Status = [string]$s.Status; StatusMessage = [string]$s.StatusMessage
        SignatureType = 'unknown'; IsOSBinary = $null
        SignerCN = $null; SignerSubject = $null; SignerIssuerCN = $null; SignerThumbprint = $null
        SignerValidFrom = $null; SignerValidTo = $null; IsMicrosoft = $false
        TimeStamperCN = $null; Chain = @(); ChainFlags = @(); ChainProblems = @()
    }
    if ($s.PSObject.Properties['SignatureType']) { $o.SignatureType = [string]$s.SignatureType }
    if ($s.PSObject.Properties['IsOSBinary'])    { $o.IsOSBinary = [bool]$s.IsOSBinary }
    $c = $s.SignerCertificate
    if ($c) {
        $o.SignerSubject    = $c.Subject
        $o.SignerCN         = Get-CN $c.Subject
        $o.SignerIssuerCN   = Get-CN $c.Issuer
        $o.SignerThumbprint = $c.Thumbprint
        $o.SignerValidFrom  = Format-Utc $c.NotBefore
        $o.SignerValidTo    = Format-Utc $c.NotAfter
        $o.IsMicrosoft      = ($c.Subject -match 'O=Microsoft Corporation')
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        try {
            $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
            $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
            $chain.ChainPolicy.UrlRetrievalTimeout = New-TimeSpan -Seconds 15
            [void]$chain.Build($c)
            $o.Chain         = @($chain.ChainElements | ForEach-Object { Get-CN $_.Certificate.Subject })
            $o.ChainFlags    = @($chain.ChainStatus | ForEach-Object { [string]$_.Status } | Select-Object -Unique)
            $o.ChainProblems = @($chain.ChainStatus | ForEach-Object { "$($_.Status): $(([string]$_.StatusInformation).Trim())" } | Select-Object -Unique)
        } finally {
            $chain.Reset()
        }
    }
    if ($s.TimeStamperCertificate) { $o.TimeStamperCN = Get-CN $s.TimeStamperCertificate.Subject }
    return [pscustomobject]$o
}

# ============================================================================
#  Driver inventory
# ============================================================================
$Inv = @{}
$ServiceInfo = @{}

function Get-InvEntry([string]$Path) {
    $key = $Path.ToLowerInvariant()
    if (-not $Inv.ContainsKey($key)) {
        $Inv[$key] = [pscustomobject]@{
            Path = $Path; FileName = ($Path -split '\\')[-1]; Exists = $false
            Services = @(); Loaded = $false; LoadedAs = $null; State = $null; StartMode = $null
            Infs = @(); Devices = @(); Provider = $null; PnpSigner = $null
            Location = $null; SigStatus = $null; SigType = $null; Signer = $null; MicrosoftSigned = $false
            Company = $null; FileVersion = $null; FoundBy = @(); Checked = $false; FlagReasons = ''
        }
    }
    return $Inv[$key]
}

function Update-FileFacts($E) {
    if ($E.Checked) { return }
    $E.Checked  = $true
    $E.Location = Get-LocationClass $E.Path
    if ($E.State -eq 'Running') { $E.Loaded = $true }
    try { $E.Exists = [IO.File]::Exists($E.Path) } catch { $E.Exists = $false }
    if (-not $E.Exists) { return }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $E.Path
        $E.SigStatus = [string]$sig.Status
        if ($sig.PSObject.Properties['SignatureType']) { $E.SigType = [string]$sig.SignatureType }
        if ($sig.SignerCertificate) {
            $E.Signer = Get-CN $sig.SignerCertificate.Subject
            $E.MicrosoftSigned = ($sig.SignerCertificate.Subject -match 'O=Microsoft Corporation')
        }
    } catch {
        $E.SigStatus = "check failed: $($_.Exception.Message)"
    }
    try {
        $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($E.Path)
        $E.Company = $vi.CompanyName
        $E.FileVersion = $vi.FileVersion
    } catch { }
}

function New-Target([string]$Label, $Entry, [string]$FileName, [string]$Reason) {
    $t = [pscustomobject]@{
        Label = $Label; Entry = $Entry; FileName = $FileName
        Path = $(if ($Entry) { $Entry.Path } else { $null })
        Reason = $Reason
        Services = @($(if ($Entry) { $Entry.Services | Select-Object -Unique }))
        Infs = @($(if ($Entry) { $Entry.Infs | Select-Object -Unique }))
        Terms = @(); Regex = $null; SetupTerms = @(); SetupSeen = @{}
        SetupHits = (New-Object System.Collections.Generic.List[object])
        PnpUtil = @(); UsnCount = $null
        Flags = (New-Object System.Collections.Generic.List[object])
        Detail = $null
    }
    return $t
}

$TargetKeys = @{}
function Add-Target([string]$Label, $Entry, [string]$FileName, [string]$Reason) {
    $key = $(if ($Entry) { $Entry.Path.ToLowerInvariant() } else { 'name:' + $FileName.ToLowerInvariant() })
    if ($TargetKeys.ContainsKey($key)) { return }
    $TargetKeys[$key] = $true
    $Targets.Add((New-Target $Label $Entry $FileName $Reason))
}

function Add-Flag($T, [string]$Level, [string]$Text) {
    foreach ($f in $T.Flags) { if ($f.Text -eq $Text) { return } }
    $T.Flags.Add([pscustomobject]@{ Level = $Level; Text = $Text })
}

function Set-TargetTerms($T) {
    $terms = New-Object System.Collections.Generic.List[string]
    foreach ($x in (@($T.FileName) + @($T.Services) + @($T.Infs))) {
        if ($x -and $x.Length -ge 3 -and -not $terms.Contains($x)) { $terms.Add($x) }
    }
    $T.Terms = $terms.ToArray()
    if ($terms.Count -gt 0) {
        $alt = ($terms | ForEach-Object { [regex]::Escape($_) }) -join '|'
        $T.Regex = New-Object -TypeName System.Text.RegularExpressions.Regex -ArgumentList @(
            "(?<![\w.-])(?:$alt)(?![\w-])", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
}

# ============================================================================
#  Event log reading
# ============================================================================
$EventKeys = @{}
function Read-Events([string]$Source, [hashtable]$Filter, [string]$LogLabel) {
    $evs = @()
    try {
        $evs = @(Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            $LogAccess.Add([pscustomobject]@{ Source = $Source; Log = $LogLabel; Result = 'read OK, no matching events' })
            return
        }
        $msg = $_.Exception.Message
        $res = $(if ($_.Exception -is [UnauthorizedAccessException] -or $msg -match 'unauthori|denied') { "ACCESS DENIED: $msg" } else { "error: $msg" })
        $LogAccess.Add([pscustomobject]@{ Source = $Source; Log = $LogLabel; Result = $res })
        return
    }
    $added = 0
    foreach ($ev in $evs) {
        if ($null -eq $ev.TimeCreated) { continue }
        $key = '{0}|{1}|{2}' -f $ev.LogName, $ev.RecordId, $ev.TimeCreated.Ticks
        if ($EventKeys.ContainsKey($key)) { continue }
        $EventKeys[$key] = $true
        $data = (@($ev.Properties | ForEach-Object { [string]$_.Value }) -join ' | ')
        $msg = $null
        try { $msg = $ev.Message } catch { }
        if (-not $msg) { $msg = $data }
        $AllEvents.Add([pscustomobject]@{
            Source = $Source; Log = $ev.LogName; TimeUtc = $ev.TimeCreated.ToUniversalTime(); Id = $ev.Id
            Level = $ev.Level; Provider = $ev.ProviderName; RecordId = $ev.RecordId
            Data = $data; Message = (($msg -replace '\s+', ' ').Trim())
        })
        $added++
    }
    $LogAccess.Add([pscustomobject]@{ Source = $Source; Log = $LogLabel; Result = "read OK, $($evs.Count) events ($added new)" })
}

# Which events are read: driver service installs/failures, Code Integrity
# (signature enforcement), Plug and Play driver setup, security-audited installs.
$EventSpecs = @(
    @{ Log = 'System'; File = 'System.evtx'
       Filter = @{ ProviderName = 'Service Control Manager'; Id = @(7000, 7001, 7023, 7026, 7034, 7040, 7045) } },
    @{ Log = 'Microsoft-Windows-CodeIntegrity/Operational'; File = 'Microsoft-Windows-CodeIntegrity%4Operational.evtx'
       Filter = @{} },
    @{ Log = 'Microsoft-Windows-Kernel-PnP/Configuration'; File = 'Microsoft-Windows-Kernel-PnP%4Configuration.evtx'
       Filter = @{} },
    @{ Log = 'Security'; File = 'Security.evtx'
       Filter = @{ Id = @(4697) } }
)

function Remove-ShadowLinks {
    foreach ($s in $Shadows) {
        if ($s.Link -and (Test-Path -LiteralPath $s.Link)) {
            # rmdir on a directory link removes only the link, never the target.
            [void](Invoke-Native 'cmd.exe' @('/c', 'rmdir', $s.Link))
            if (Test-Path -LiteralPath $s.Link) { Write-Note "Could not remove link $($s.Link). Remove it with: rmdir `"$($s.Link)`"" }
        }
    }
    try {
        if ((Test-Path -LiteralPath $ShadowDir) -and [IO.Directory]::GetFileSystemEntries($ShadowDir).Length -eq 0) {
            [IO.Directory]::Delete($ShadowDir)
        }
    } catch { }
}

function Save-EvidenceFile([string]$Source, [string]$Label) {
    $dir = Join-Path $EvDir 'files'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $dest = Join-Path $dir (Get-SafeName $Label)
    try {
        Copy-Item -LiteralPath $Source -Destination $dest -Force
        return $dest
    } catch {
        Add-Problem "Copying $Source to the evidence folder" $_.Exception.Message
        return $null
    }
}

# ============================================================================
#  Signature verdict in plain language
# ============================================================================
function Add-SignatureFindings($T, $S, [bool]$Loaded, [string]$Signtool) {
    $m = New-Object System.Collections.Generic.List[string]
    $chainFlags = @($S.ChainFlags)
    $publicCA = ($S.Chain -join ' ') -match 'VeriSign|Symantec|DigiCert|GlobalSign|thawte|Go Daddy|Entrust|COMODO|Sectigo|GeoTrust|Starfield|SSL\.com|Certum'

    switch ($S.Status) {
        'Valid' {
            if ($S.SignerCN -eq 'Microsoft Windows' -or $S.IsOSBinary) {
                $m.Add('Signed by Microsoft as part of Windows.')
            } elseif ($S.SignerCN -like 'Microsoft Windows Hardware Compatibility Publisher*') {
                $m.Add('A third-party driver that its vendor submitted to Microsoft and Microsoft signed. This is the normal route for modern drivers.')
            } elseif ($S.IsMicrosoft) {
                $m.Add('Signed by Microsoft.')
            } else {
                $m.Add("Signed directly by '$($S.SignerCN)'. Make sure that is the company you expect for this driver.")
            }
        }
        'NotSigned' {
            $m.Add('Windows found no signature inside the file and no entry for it in its catalog (.cat) database.')
            if ($Sys.CryptSvc -ne 'Running') {
                Add-Flag $T 'YELLOW' ("The Cryptographic Services (CryptSvc) service is '$($Sys.CryptSvc)'. Without it Windows cannot look files up " +
                    "in its catalog database, so catalog-signed files (most Microsoft drivers) wrongly show as NotSigned. Start it in services.msc and run this again.")
            } elseif ($Loaded -and -not (Test-Yes $Sys.TestSigning)) {
                Add-Flag $T 'RED' ('Loaded in the kernel without a valid signature while test signing is off. 64-bit Windows normally refuses to load such a ' +
                    'driver, so it may have been loaded by abusing another driver or a boot weakness. Get expert help.')
            } else {
                Add-Flag $T 'YELLOW' 'No signature. Legitimate drivers for 64-bit Windows are signed; an unsigned driver file is unusual unless it is old or homemade software.'
            }
        }
        'HashMismatch' {
            $m.Add('The file has a signature, but its contents no longer match what was signed.')
            Add-Flag $T 'RED' 'Signature hash mismatch: the file was changed after it was signed (tampering or corruption). This is the clearest sign of modification this check can give.'
        }
        'NotTrusted' {
            $m.Add('The file is signed, but with a certificate Windows does not trust (self-made, or explicitly distrusted).')
            Add-Flag $T 'RED' 'Signed with a certificate Windows does not trust. Malware is sometimes signed with self-made or blocked certificates.'
        }
        'UnknownError' {
            $m.Add("Windows could not finish the check and said: $($S.StatusMessage)")
            if ($Signtool -eq 'PASSED') {
                $m.Add('signtool PASSED it under the kernel-mode driver policy, so Windows itself accepts this signature for drivers.')
            } elseif ($S.StatusMessage -match 'root' -or $chainFlags -contains 'UntrustedRoot' -or $chainFlags -contains 'PartialChain') {
                if ($publicCA -and -not $S.IsMicrosoft) {
                    $m.Add('This pattern is typical of older third-party drivers that were "cross-signed". The kernel trusts them through the Microsoft Code Verification Root, which is not in the normal certificate store, so an ordinary check reports an untrusted root.')
                    Add-Flag $T 'YELLOW' 'Signature ends at a root the normal check does not trust. Usually means an older cross-signed driver (normal), but confirm with sigcheck or "signtool verify /kp" (see README).'
                } else {
                    Add-Flag $T 'YELLOW' 'Signature chains to a root certificate Windows does not trust, and the signer is not a well-known public certificate authority. Have an expert look at the certificate chain below.'
                }
            } elseif ($chainFlags -contains 'NotTimeValid' -and -not $S.TimeStamperCN) {
                Add-Flag $T 'YELLOW' 'The signing certificate has expired and the signature has no timestamp, so it no longer verifies. Common for very old drivers; unusual for anything installed recently.'
            } else {
                Add-Flag $T 'YELLOW' "Windows could not complete the signature check ($($S.StatusMessage)). Run sigcheck for more detail."
            }
        }
        default {
            $m.Add("Status '$($S.Status)': $($S.StatusMessage)")
            if ($S.Status -ne 'Valid') { Add-Flag $T 'YELLOW' "Signature status is '$($S.Status)': $($S.StatusMessage)" }
        }
    }

    if ($chainFlags -contains 'Revoked') {
        Add-Flag $T 'RED' 'The signing certificate has been REVOKED by the company that issued it. Certificates are usually revoked because they were stolen or misused, and revoked certificates have signed real malware.'
    }
    if ($chainFlags -contains 'ExplicitDistrust') {
        Add-Flag $T 'RED' 'A certificate in the signing chain is on Windows'' explicit distrust list.'
    }
    if ($chainFlags -contains 'NotSignatureValid') {
        Add-Flag $T 'RED' 'A certificate in the signing chain has an invalid signature itself (a forged or broken certificate).'
    }
    if ($chainFlags -contains 'NotTimeValid' -and $S.TimeStamperCN) {
        $m.Add('The signing certificate has expired since, but the signature carries a timestamp from when it was valid, so it still counts as valid. This is normal.')
    }
    if ($chainFlags -contains 'RevocationStatusUnknown' -or $chainFlags -contains 'OfflineRevocation') {
        $m.Add('Revocation could not be checked (no internet, or the certificate authority did not answer). Run again while online to check it.')
    }
    if ($Signtool -eq 'FAILED' -and $S.Status -eq 'Valid') {
        Add-Flag $T 'YELLOW' 'Valid for normal programs, but signtool FAILED it under the kernel-mode driver policy. See the signtool output in the evidence folder.'
    }
    return ,$m.ToArray()
}

# ============================================================================
#  Per-driver analysis
# ============================================================================
function Invoke-Analysis($T, [int]$Index) {
    $e = $T.Entry
    $d = [ordered]@{}
    $d.Name       = $T.Label
    $d.FileName   = $T.FileName
    $d.Path       = $T.Path
    $d.WhyChecked = $T.Reason
    $exists = $false
    if ($T.Path) { try { $exists = [IO.File]::Exists($T.Path) } catch { } }
    $loaded = [bool]($e -and $e.Loaded)
    $d.Exists     = $exists
    $d.LoadedNow  = $loaded
    $d.LoadedAs   = $(if ($e) { $e.LoadedAs } else { $null })
    $d.Location   = $(if ($e) { $e.Location } else { $null })
    $d.FoundBy    = @($(if ($e) { $e.FoundBy | Select-Object -Unique }))
    $d.Infs       = @($T.Infs)
    $d.Devices    = @($(if ($e) { $e.Devices | Select-Object -Unique }))
    $d.Provider   = $(if ($e) { $e.Provider } else { $null })
    $d.Hashes     = $null
    $d.Signature  = $null
    $d.Notes      = New-Object System.Collections.Generic.List[string]
    $tag = '{0:D2}_{1}' -f $Index, (Get-SafeName $T.FileName)

    # ---- 1. paths and service configuration
    $svc = @()
    foreach ($sn in $T.Services) {
        if (-not $ServiceInfo.ContainsKey($sn)) { continue }
        $si = $ServiceInfo[$sn]
        $svc += [pscustomobject]@{
            Service = $sn; DisplayName = $si.DisplayName; ImagePath = $si.ImagePathRaw; ResolvesTo = $si.Path
            Start = (Get-StartName $si.Start)
            Type = $(if ($TypeNames.ContainsKey($si.Type)) { $TypeNames[$si.Type] } else { "type $($si.Type)" })
            KeyLastChanged = (Format-Utc $si.KeyLastWriteUtc)
            State = $(if ($e) { $e.State } else { $null })
            Values = $si.Values
        }
    }
    $d.Services = $svc

    $others = @($Inv.Values | Where-Object { $_.FileName -eq $T.FileName -and $_.Path -ne $T.Path })
    $d.SameNameElsewhere = @($others | ForEach-Object { "$($_.Path)  (services: $(@($_.Services | Select-Object -Unique) -join ', '); loaded: $($_.Loaded); exists: $($_.Exists))" })
    if (-not $loaded -and @($others | Where-Object { $_.Loaded }).Count -gt 0) {
        Add-Flag $T 'YELLOW' 'A different file with the same name, in another folder, is the one actually loaded in the kernel. See "Same name elsewhere".'
    }

    if ($T.Path -and $d.Location -eq 'suspicious') {
        Add-Flag $T 'RED' "Lives in a folder drivers never normally use ($($T.Path)). Malware often hides in user, temp or ProgramData folders."
    } elseif ($T.Path -and $d.Location -like 'unusual*') {
        Add-Flag $T 'YELLOW' "Unusual location for a driver: $($T.Path)"
    }

    if (-not $exists) {
        if ($T.FileName -like 'dump_*') {
            $d.Notes.Add('dump_*.sys files are in-memory copies Windows makes for crash dumps. They never exist on disk; this is normal.')
        } elseif ($loaded) {
            Add-Flag $T 'RED' 'Loaded in the kernel right now, but the file is not on disk. Malware sometimes deletes its driver file after loading it.'
        } elseif ($T.Path) {
            Add-Flag $T 'YELLOW' 'Registered as a driver service, but the file is missing. Usually a leftover from uninstalled software; it can also mean the file was deleted to hide it.'
        } else {
            Add-Flag $T 'YELLOW' 'Not registered, not loaded and not found on disk now. The history checks below look for traces of it.'
        }
    }

    # ---- 2/4/5. the file itself
    if ($exists) {
        try {
            $fi = Get-Item -LiteralPath $T.Path -Force
            $d.SizeBytes   = $fi.Length
            $d.CreatedUtc  = Format-Utc $fi.CreationTimeUtc
            $d.ModifiedUtc = Format-Utc $fi.LastWriteTimeUtc
            $d.AccessedUtc = Format-Utc $fi.LastAccessTimeUtc
            $d.Attributes  = [string]$fi.Attributes
            try { $d.Owner = (Get-Acl -LiteralPath $T.Path).Owner } catch { $d.Owner = 'unreadable' }
            $vi = $fi.VersionInfo
            $d.Version = [ordered]@{
                Company = $vi.CompanyName; Description = $vi.FileDescription; Product = $vi.ProductName
                FileVersion = $vi.FileVersion; ProductVersion = $vi.ProductVersion
                OriginalFilename = $vi.OriginalFilename; InternalName = $vi.InternalName
            }
            $d.Hashes = Get-Hashes $T.Path
            $pe = $null
            try { $pe = Get-PeInfo $T.Path } catch { }
            $d.PE = $(if ($pe) { [ordered]@{ Machine = $pe.Machine; Is64Bit = $pe.Is64Bit; Subsystem = $pe.Subsystem; LinkTimeUtc = (Format-Utc $pe.LinkTime) } } else { 'not a valid PE image' })

            $d.Signature = Get-SignatureInfo $T.Path

            if (-not $pe) {
                Add-Flag $T 'RED' 'The file is not a valid Windows program image, even though it is registered or loaded as a driver.'
            }
            $of = [string]$vi.OriginalFilename
            if ($of) {
                $ofBase = [IO.Path]::GetFileNameWithoutExtension(($of -replace '\.mui$', '').Trim())
                $fnBase = [IO.Path]::GetFileNameWithoutExtension($fi.Name)
                if ($ofBase -and $ofBase -ne $fnBase) {
                    Add-Flag $T 'YELLOW' "The file's built-in name is '$of' but it is called '$($fi.Name)' on disk. Renaming is a common disguise, though some vendors do it legitimately."
                }
            }
            if (-not $d.Signature.IsMicrosoft -and $pe -and $pe.LinkTimeRaw -gt 0 -and $pe.LinkTime -gt $fi.LastWriteTimeUtc.AddDays(1)) {
                Add-Flag $T 'YELLOW' ("The file says it was built on $(Format-Utc $pe.LinkTime) but its modified time is earlier ($(Format-Utc $fi.LastWriteTimeUtc)). " +
                    'A file cannot be modified before it is built, so a timestamp was probably altered (or the build clock was wrong).')
            }
            if (($fi.CreationTimeUtc.Ticks % 10000000) -eq 0 -and ($fi.LastWriteTimeUtc.Ticks % 10000000) -eq 0) {
                Add-Flag $T 'YELLOW' ('Created and modified times are both exact whole seconds. Tools that fake timestamps often leave this pattern (so do some installers). ' +
                    'Compare with the change journal and the MFT $FILE_NAME times (see README).')
            }
            if ($fi.LastWriteTimeUtc -gt $Now.AddDays(1) -or $fi.CreationTimeUtc -gt $Now.AddDays(1)) {
                Add-Flag $T 'YELLOW' 'A file timestamp is in the future, which means it was set artificially or the clock was wrong.'
            }
            if ($fi.CreationTimeUtc -gt $fi.LastWriteTimeUtc) {
                $d.Notes.Add('Created later than modified: normal for installed or copied files, because Windows keeps the original modified time when copying.')
            }
            if ($d.Signature.IsMicrosoft -and $pe) {
                $d.Notes.Add('For Microsoft files the PE "link time" is a build fingerprint, not a real date, so an odd year there is normal.')
            }
            if ($d.Location -eq 'suspicious' -and $d.Signature.Status -eq 'Valid' -and $d.Signature.IsMicrosoft) {
                $d.Notes.Add('Although the folder is unusual, the file carries a valid Microsoft signature (Windows Defender, for example, keeps files under ProgramData).')
            }

            # sigcheck (Sysinternals) and signtool (Windows SDK), when present
            if ($Sigcheck) {
                $out = Invoke-Native $Sigcheck @('-accepteula', '-nobanner', '-a', '-h', '-i', $T.Path)
                $out | Out-File -LiteralPath (Join-Path $EvDir "sigcheck_$tag.txt") -Encoding UTF8
                $d.Sigcheck = @($out | Where-Object { $_ -match '^\s*(Verified|Signing date|Catalog|Publisher|Company|Link date|MachineType)\s*:' } |
                                ForEach-Object { ($_.Trim() -replace '\s+', ' ') })
            }
            $d.SigntoolKernelPolicy = 'not run (signtool.exe not found)'
            if ($Signtool) {
                $out = Invoke-Native $Signtool @('verify', '/kp', '/v', '/a', $T.Path)
                $out | Out-File -LiteralPath (Join-Path $EvDir "signtool_$tag.txt") -Encoding UTF8
                $d.SigntoolKernelPolicy = $(if ($script:LastNativeExit -eq 0) { 'PASSED' } else { 'FAILED' })
            }
            $d.SignatureMeaning = Add-SignatureFindings $T $d.Signature $loaded ([string]$d.SigntoolKernelPolicy)

            if ($CollectFiles) { $d.CollectedCopy = Save-EvidenceFile $T.Path "$tag.current" }
        } catch {
            Add-Problem "File details for $($T.Path)" $_.Exception.Message
        }
    }

    # ---- Driver Store copies (Windows' master copies of installed packages)
    $d.DriverStore = @()
    $storeList = $StoreCopies[$T.FileName.ToLowerInvariant()]
    $inStoreItself = $false
    if ($storeList) {
        foreach ($f in $storeList) {
            if ($T.Path -and $f.FullName -eq $T.Path) { $inStoreItself = $true; continue }
            $h = $null; $ver = $null
            try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash } catch { }
            try { $ver = [Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName).FileVersion } catch { }
            $d.DriverStore += [pscustomobject]@{
                Path = $f.FullName; Version = $ver; ModifiedUtc = (Format-Utc $f.LastWriteTimeUtc); SHA256 = $h
                SameAsCurrent = $(if ($exists -and $h -and $d.Hashes) { $h -eq $d.Hashes.SHA256 } else { $null })
            }
        }
    }
    if ($exists -and -not $inStoreItself -and $d.DriverStore.Count -gt 0 -and
        @($d.DriverStore | Where-Object { $_.SameAsCurrent }).Count -eq 0) {
        Add-Flag $T 'YELLOW' ('Differs from every copy with the same name in the Driver Store (Windows'' master copies of installed driver packages). ' +
            'Often just an update applied outside the package, but it can mean the file was replaced.')
    }

    # ---- shadow copies and Windows.old: earlier versions of the same path
    $drive = $env:SystemDrive.ToUpper()
    $rel = "Windows\System32\drivers\$($T.FileName)"
    if ($T.Path -and $T.Path -match '^([A-Za-z]:)\\(.+)$') { $drive = $Matches[1].ToUpper(); $rel = $Matches[2] }
    $d.ShadowCopies = @()
    foreach ($s in $Shadows) {
        if (-not $s.Link -or ([string]$s.Drive).ToUpper() -ne $drive) { continue }
        $sp = [IO.Path]::Combine($s.Link, $rel)
        $row = [ordered]@{ Shadow = $s.Index; Taken = (Format-Utc $s.CreatedUtc); Present = $false
                           Version = $null; ModifiedUtc = $null; SHA256 = $null; SameAsCurrent = $null }
        if ([IO.File]::Exists($sp)) {
            $row.Present = $true
            try { $row.SHA256 = (Get-FileHash -LiteralPath $sp -Algorithm SHA256).Hash } catch { $row.SHA256 = "unreadable: $($_.Exception.Message)" }
            try { $row.Version = [Diagnostics.FileVersionInfo]::GetVersionInfo($sp).FileVersion } catch { }
            try { $row.ModifiedUtc = Format-Utc ([IO.File]::GetLastWriteTimeUtc($sp)) } catch { }
            if ($exists -and $d.Hashes) { $row.SameAsCurrent = ($row.SHA256 -eq $d.Hashes.SHA256) }
            if ($CollectFiles -and -not $row.SameAsCurrent) { [void](Save-EvidenceFile $sp "$tag.shadow$($s.Index)") }
            if ($exists -and $row.SameAsCurrent -eq $false -and $row.Version -and $d.Version -and $row.Version -eq $d.Version.FileVersion) {
                Add-Flag $T 'YELLOW' "The copy in shadow copy #$($s.Index) ($($row.Taken)) has the SAME version number but DIFFERENT contents. Real updates change the version number."
            }
        }
        $d.ShadowCopies += [pscustomobject]$row
    }
    $presentIn = @($d.ShadowCopies | Where-Object { $_.Present })
    if ($d.ShadowCopies.Count -gt 0) {
        if ($exists -and $presentIn.Count -eq 0) {
            $d.Notes.Add("Not present in any shadow copy, so it appeared after the newest one ($(@($d.ShadowCopies)[-1].Taken)).")
        } elseif ($exists -and $presentIn.Count -lt $d.ShadowCopies.Count) {
            $d.Notes.Add("First present in shadow copy #$($presentIn[0].Shadow) ($($presentIn[0].Taken)); absent from the earlier ones.")
        } elseif (-not $exists -and $presentIn.Count -gt 0) {
            Add-Flag $T 'YELLOW' "Existed at this path in shadow copy #$($presentIn[-1].Shadow) ($($presentIn[-1].Taken)) but is gone now."
        }
    }
    $wo = [IO.Path]::Combine($env:SystemDrive + '\', 'Windows.old', $rel)
    $d.WindowsOld = 'not present'
    if ($drive -eq $env:SystemDrive.ToUpper() -and [IO.File]::Exists($wo)) {
        $h = $null
        try { $h = (Get-FileHash -LiteralPath $wo -Algorithm SHA256).Hash } catch { }
        $same = $(if ($exists -and $h -and $d.Hashes) { $h -eq $d.Hashes.SHA256 } else { $null })
        $d.WindowsOld = "present at $wo (SHA-256 $h; same as current: $same)"
    }

    # ---- Amcache: what Windows recorded when it inventoried the driver
    $am = $null; $amKey = $null
    if ($T.Path -and $Amcache.ContainsKey($T.Path.ToLowerInvariant())) {
        $amKey = $T.Path.ToLowerInvariant(); $am = $Amcache[$amKey]
    } else {
        $suffix = '\' + $T.FileName.ToLowerInvariant()
        foreach ($k in $Amcache.Keys) { if ($k.EndsWith($suffix)) { $amKey = $k; $am = $Amcache[$k]; break } }
    }
    $d.AmcachePath = $amKey
    $d.Amcache = $am
    if ($am) {
        $ts = [string]$am['DriverTimeStamp']
        $tsNum = 0L
        if ($ts -and [long]::TryParse($ts, [ref]$tsNum) -and $tsNum -gt 0) { $d.AmcacheLinkTime = Format-Utc ($Epoch.AddSeconds($tsNum)) }
        $id = ([string]$am['DriverId']).ToUpperInvariant() -replace '^0000', ''
        if ($exists -and $d.Hashes -and $id.Length -eq 40) {
            $d.AmcacheHashMatches = ($id -eq $d.Hashes.SHA1)
            if (-not $d.AmcacheHashMatches) {
                Add-Flag $T 'YELLOW' 'Windows recorded a different SHA-1 for this file in Amcache. The file changed after Windows inventoried it (normal after an update; otherwise worth checking).'
            }
        }
    }

    # ---- events, install log, boot log, change journal
    $evs = @()
    if ($T.Regex) {
        $rx = $T.Regex
        $evs = @($AllEvents | Where-Object { $rx.IsMatch($_.Message) -or $rx.IsMatch($_.Data) } | Sort-Object TimeUtc)
    }
    $d.EventCount = $evs.Count
    $d.EventsRef = $evs
    $ciBad = @($evs | Where-Object { $_.Log -like '*CodeIntegrity*' -and $_.Level -ge 1 -and $_.Level -le 3 })
    if ($ciBad.Count -gt 0) {
        $ids = (@($ciBad | ForEach-Object { $_.Id } | Select-Object -Unique) -join ', ')
        Add-Flag $T 'YELLOW' "Windows Code Integrity logged $($ciBad.Count) warning(s)/error(s) about this file (event IDs $ids). Code Integrity is what checks driver signatures at load time; see events.csv."
    }
    $d.SetupApi = @($T.SetupHits)
    $d.BootLog = @()
    if ($BootLog) { $d.BootLog = @($BootLog.Lines | Where-Object { $_ -and $_.IndexOf($T.FileName, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -Unique) }
    $d.UsnJournalEntries = $T.UsnCount
    $d.PnpUtil = @($T.PnpUtil)

    $T.Detail = $d
}

# ============================================================================
#  Report writer helpers
# ============================================================================
function W([string]$Text = '') { $Report.Add($Text) }
function WKV([string]$Key, $Value, [int]$Indent = 3) {
    W ((' ' * $Indent) + ($Key + ' ').PadRight(26, '.') + ' ' + [string]$Value)
}
function Get-Verdict($Flags) {
    $red = @($Flags | Where-Object { $_.Level -eq 'RED' }).Count
    $yel = @($Flags | Where-Object { $_.Level -eq 'YELLOW' }).Count
    $v = $(if ($red) { 'NEEDS EXPERT REVIEW' } elseif ($yel) { 'CHECK THE NOTES' } else { 'NO RED FLAGS FOUND' })
    return "$v  ($red red, $yel yellow)"
}

# ============================================================================
#  Main
# ============================================================================
$Sys = [ordered]@{}
$StoreCopies = @{}
$Amcache = @{}
$AmcacheNote = 'not read'
$BootLog = $null
$Sigcheck = $null
$Signtool = $null
$LogInfo = New-Object System.Collections.Generic.List[object]
$Cleared = New-Object System.Collections.Generic.List[object]
$RestorePoints = @()
$UsnInfo = [ordered]@{}
$PnpUtilBlocks = @()

try {
    Write-Step "Results will be saved in $RunDir"

    # ------------------------------------------------------------ system
    Write-Step 'Checking the settings that control which drivers Windows will load'
    $Sys.Computer = $env:COMPUTERNAME
    $Sys.TimeZone = [TimeZoneInfo]::Local.DisplayName
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        $Sys.Windows     = "$($os.Caption) $($os.Version) (build $($os.BuildNumber))"
        $Sys.InstallDate = Format-Utc $os.InstallDate
        $Sys.LastBoot    = Format-Utc $os.LastBootUpTime
    } catch { Add-Problem 'Windows version' $_.Exception.Message }

    $Sys.TestSigning = 'No'; $Sys.NoIntegrityChecks = 'No'; $Sys.KernelDebug = 'No'; $Sys.LoadOptions = ''
    try {
        $bcd = Invoke-Native 'bcdedit.exe' @('/enum', '{current}')
        if ($script:LastNativeExit -ne 0) { throw ($bcd -join ' ') }
        $bcd | Out-File -LiteralPath (Join-Path $EvDir 'bcdedit_current.txt') -Encoding UTF8
        foreach ($l in $bcd) {
            if ($l -match '^\s*testsigning\s+(\S+)')       { $Sys.TestSigning = $Matches[1] }
            if ($l -match '^\s*nointegritychecks\s+(\S+)') { $Sys.NoIntegrityChecks = $Matches[1] }
            if ($l -match '^\s*debug\s+(\S+)')             { $Sys.KernelDebug = $Matches[1] }
            if ($l -match '^\s*loadoptions\s+(.+)$')       { $Sys.LoadOptions = $Matches[1].Trim() }
        }
    } catch {
        $Sys.TestSigning = 'unknown'; $Sys.NoIntegrityChecks = 'unknown'; $Sys.KernelDebug = 'unknown'
        Add-Problem 'Boot settings (bcdedit)' $_.Exception.Message
    }
    if (Test-Yes $Sys.TestSigning) {
        $SysFlags.Add([pscustomobject]@{ Level = 'RED'; Text = 'Test signing is ON: Windows will load drivers signed with any certificate, including self-made ones. Unless you or a developer tool turned it on, treat this as serious.' })
    }
    if ((Test-Yes $Sys.NoIntegrityChecks) -or $Sys.LoadOptions -match 'DISABLE_INTEGRITY_CHECKS') {
        $SysFlags.Add([pscustomobject]@{ Level = 'RED'; Text = 'Driver integrity checks are switched OFF in the boot settings, so unsigned drivers can load.' })
    }
    if (Test-Yes $Sys.KernelDebug) {
        $SysFlags.Add([pscustomobject]@{ Level = 'YELLOW'; Text = 'Kernel debugging is ON. Developers use it; attackers use it to get around protections.' })
    }
    foreach ($pair in @(@('TestSigning', $Sys.TestSigning), @('NoIntegrityChecks', $Sys.NoIntegrityChecks), @('KernelDebug', $Sys.KernelDebug))) {
        if ($pair[1] -notmatch '^\s*(yes|no|on|off|true|false|0|1|unknown)\s*$') {
            $SysFlags.Add([pscustomobject]@{ Level = 'YELLOW'; Text = "Could not interpret boot setting $($pair[0]) = '$($pair[1])' (non-English Windows?). Check evidence\bcdedit_current.txt." })
        }
    }

    try { $Sys.SecureBoot = $(if (Confirm-SecureBootUEFI) { 'On' } else { 'Off' }) }
    catch { $Sys.SecureBoot = "unknown ($($_.Exception.Message))" }
    if ($Sys.SecureBoot -eq 'Off') {
        $SysFlags.Add([pscustomobject]@{ Level = 'YELLOW'; Text = 'Secure Boot is OFF, so boot-level malware (bootkits) could load before Windows'' protections start.' })
    }

    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
        $Sys.MemoryIntegrity = $(if (@($dg.SecurityServicesRunning) -contains 2) { 'On (running)' }
                                elseif (@($dg.SecurityServicesConfigured) -contains 2) { 'Configured but not running' }
                                else { 'Off' })
    } catch { $Sys.MemoryIntegrity = 'unknown' }

    try {
        $ci = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\CI\Config')
        $v = $null
        if ($ci) { $v = $ci.GetValue('VulnerableDriverBlocklistEnable'); $ci.Close() }
        $Sys.VulnerableDriverBlocklist = $(if ($null -eq $v) { 'not set (Windows default applies)' } elseif ([int]$v -eq 1) { 'On' } else { "Off ($v)" })
    } catch { $Sys.VulnerableDriverBlocklist = 'unknown' }

    try { $Sys.CryptSvc = [string](Get-Service -Name CryptSvc).Status } catch { $Sys.CryptSvc = 'unknown' }
    if ($Sys.CryptSvc -ne 'Running') {
        $SysFlags.Add([pscustomobject]@{ Level = 'YELLOW'; Text = "Cryptographic Services (CryptSvc) is '$($Sys.CryptSvc)'. Catalog-signed files cannot be verified without it, so many genuine Microsoft drivers will look unsigned. Start it and run this again." })
    }

    foreach ($name in @('sigcheck64.exe', 'sigcheck.exe')) {
        if ($Sigcheck) { break }
        $local = Join-Path $PSScriptRoot $name
        if (Test-Path -LiteralPath $local) { $Sigcheck = $local; break }
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) { $Sigcheck = $cmd.Path }
    }
    $cmd = Get-Command 'signtool.exe' -ErrorAction SilentlyContinue
    if ($cmd) { $Signtool = $cmd.Path }
    elseif (${env:ProgramFiles(x86)}) {
        $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
        if (Test-Path -LiteralPath $kits) {
            $st = Get-ChildItem -LiteralPath $kits -Recurse -Filter 'signtool.exe' -File -ErrorAction SilentlyContinue |
                  Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1
            if ($st) { $Signtool = $st.FullName }
        }
    }
    $Sys.Sigcheck = $(if ($Sigcheck) { $Sigcheck } else { 'not found (optional, see README)' })
    $Sys.Signtool = $(if ($Signtool) { $Signtool } else { 'not found (optional, see README)' })

    # ------------------------------------------------------------ inventory
    Write-Step 'Reading every driver registered in the registry'
    try {
        $svcKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
        $noExpand = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        foreach ($name in $svcKey.GetSubKeyNames()) {
            $k = $null
            try {
                $k = $svcKey.OpenSubKey($name)
                if ($null -eq $k) { continue }
                $type = $k.GetValue('Type')
                if ($null -eq $type -or (([int]$type) -band 0xB) -eq 0) { continue }
                $raw = [string]$k.GetValue('ImagePath', $null, $noExpand)
                $path = Resolve-DriverPath $raw $name
                $values = [ordered]@{}
                foreach ($vn in $k.GetValueNames()) {
                    $val = $k.GetValue($vn, $null, $noExpand)
                    if ($val -is [byte[]]) { $val = 'hex:' + (($val | ForEach-Object { $_.ToString('x2') }) -join '') }
                    elseif ($val -is [array]) { $val = ($val -join '; ') }
                    $values[$(if ($vn) { $vn } else { '(Default)' })] = [string]$val
                }
                $dn = [string]$k.GetValue('DisplayName')
                if ($dn.StartsWith('@') -and $dn -match ';([^;]+)$') { $dn = $Matches[1] }
                $lw = $null
                try { $lw = [DrvScanNative]::KeyLastWriteUtc($k.Handle.DangerousGetHandle()) } catch { }
                $ServiceInfo[$name] = [pscustomobject]@{
                    Name = $name; DisplayName = $dn; ImagePathRaw = $raw; Path = $path; Type = [int]$type
                    Start = $k.GetValue('Start'); Values = $values; KeyLastWriteUtc = $lw
                }
                $ent = Get-InvEntry $path
                $ent.Services += $name
                $ent.FoundBy += 'service registry'
                $owners = [string]$values['Owners']
                foreach ($mt in [regex]::Matches($owners, '[\w.-]+\.inf')) {
                    if ($ent.Infs -notcontains $mt.Value) { $ent.Infs += $mt.Value }
                }
            } catch {
            } finally {
                if ($k) { $k.Close() }
            }
        }
        $svcKey.Close()
    } catch { Add-Problem 'Driver services in the registry' $_.Exception.Message }

    try {
        foreach ($sd in Get-CimInstance Win32_SystemDriver) {
            if ($ServiceInfo.ContainsKey($sd.Name)) {
                $ent = Get-InvEntry $ServiceInfo[$sd.Name].Path
            } else {
                $ent = Get-InvEntry (Resolve-DriverPath $sd.PathName $sd.Name)
                $ent.Services += $sd.Name
                $ent.FoundBy += 'service list only (no registry key seen)'
            }
            $ent.State = $sd.State
            $ent.StartMode = $sd.StartMode
        }
    } catch { Add-Problem 'Driver service states (WMI)' $_.Exception.Message }

    Write-Step 'Listing every module loaded in the kernel right now'
    try {
        foreach ($m in [DrvScanNative]::LoadedKernelModules()) {
            if (-not $m) { continue }
            $p = Resolve-DriverPath $m $null
            if (-not $p) { continue }
            $ent = Get-InvEntry $p
            $ent.Loaded = $true
            $ent.LoadedAs = $m
            $ent.FoundBy += 'loaded in kernel'
        }
    } catch { Add-Problem 'Loaded kernel modules' $_.Exception.Message }

    Write-Step 'Matching drivers to devices and driver packages'
    try {
        $signedByDev = @{}
        foreach ($s in Get-CimInstance Win32_PnPSignedDriver) { if ($s.DeviceID) { $signedByDev[$s.DeviceID] = $s } }
        foreach ($pe in Get-CimInstance Win32_PnPEntity) {
            if (-not $pe.Service -or -not $ServiceInfo.ContainsKey($pe.Service)) { continue }
            $ent = Get-InvEntry $ServiceInfo[$pe.Service].Path
            if ($pe.Name) { $ent.Devices += $pe.Name }
            if ($pe.DeviceID -and $signedByDev.ContainsKey($pe.DeviceID)) {
                $sd = $signedByDev[$pe.DeviceID]
                if ($sd.InfName -and $ent.Infs -notcontains $sd.InfName) { $ent.Infs += $sd.InfName }
                if ($sd.DriverProviderName) { $ent.Provider = $sd.DriverProviderName }
                if ($sd.Signer) { $ent.PnpSigner = $sd.Signer }
            }
        }
    } catch { Add-Problem 'Plug and Play driver packages' $_.Exception.Message }

    Write-Step "Checking signatures of $($Inv.Count) driver files"
    foreach ($ent in @($Inv.Values)) { Update-FileFacts $ent }

    # ------------------------------------------------------------ targets
    $Unresolved = New-Object System.Collections.Generic.List[string]
    if ($Driver.Count -gt 0) {
        Write-Step "Finding the drivers you named: $($Driver -join ', ')"
        foreach ($tok in $Driver) {
            if ($tok -match '[\\/]') {
                if (Test-Path -LiteralPath $tok -PathType Leaf) {
                    $full = (Resolve-Path -LiteralPath $tok).ProviderPath
                    $ent = Get-InvEntry $full
                    $ent.FoundBy += 'path given on the command line'
                    Update-FileFacts $ent
                    Add-Target $tok $ent $ent.FileName 'named on the command line'
                } else {
                    $Unresolved.Add((($tok -split '[\\/]')[-1]))
                }
                continue
            }
            $hit = $false
            foreach ($ent in @($Inv.Values)) {
                $names = @($ent.FileName, [IO.Path]::GetFileNameWithoutExtension($ent.FileName)) + @($ent.Services) + @($ent.Infs)
                foreach ($sn in $ent.Services) { if ($ServiceInfo.ContainsKey($sn)) { $names += $ServiceInfo[$sn].DisplayName } }
                if (@($names | Where-Object { $_ -and ($_ -like $tok) }).Count -gt 0) {
                    Add-Target $tok $ent $ent.FileName 'named on the command line'
                    $hit = $true
                }
            }
            if (-not $hit) { $Unresolved.Add($tok) }
        }
    } else {
        Write-Step 'No -Driver given: picking every driver that fails a check'
        foreach ($ent in @($Inv.Values)) {
            $why = @()
            $isDump = $ent.FileName -like 'dump_*'
            $startVal = $null
            foreach ($sn in $ent.Services) { if ($ServiceInfo.ContainsKey($sn) -and $null -ne $ServiceInfo[$sn].Start) { $startVal = [int]$ServiceInfo[$sn].Start } }
            if (-not $ent.Exists -and -not $isDump -and ($ent.Loaded -or ($null -ne $startVal -and $startVal -le 2))) { $why += 'file missing' }
            if ($ent.Exists -and $ent.SigStatus -ne 'Valid') { $why += "signature: $($ent.SigStatus)" }
            if ($ent.Location -eq 'suspicious' -or $ent.Location -like 'unusual*') { $why += "location: $($ent.Location)" }
            if ($ent.Loaded -and $ent.Services.Count -eq 0 -and -not $ent.MicrosoftSigned -and -not $isDump) { $why += 'loaded but not registered as a service' }
            $ent.FlagReasons = ($why -join '; ')
            if ($All -or $why.Count -gt 0) {
                Add-Target $ent.FileName $ent $ent.FileName $(if ($why.Count) { $why -join '; ' } else { 'all drivers (-All)' })
            }
        }
        if ($Targets.Count -gt 40) { Write-Note "$($Targets.Count) drivers selected; the deep checks will take a while." }
    }

    if ($Unresolved.Count -gt 0) {
        $patterns = @()
        foreach ($tok in $Unresolved) {
            $patterns += [pscustomobject]@{ Pattern = $tok; Token = $tok }
            if (-not [IO.Path]::HasExtension($tok)) { $patterns += [pscustomobject]@{ Pattern = "$tok.sys"; Token = $tok } }
        }
        $found = @{}
        if (-not $SkipDiskSearch) {
            Write-Step "Not registered anywhere: $($Unresolved -join ', '). Searching all fixed drives (5-20 minutes; -SkipDiskSearch skips this)"
            foreach ($fixed in @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) {
                Get-ChildItem -LiteralPath $fixed.RootDirectory.FullName -Recurse -File -Force -ErrorAction SilentlyContinue |
                    ForEach-Object {
                        $f = $_
                        foreach ($pt in $patterns) {
                            if ($f.Name -like $pt.Pattern) { $found[$f.FullName] = $pt.Token; break }
                        }
                    }
            }
        }
        foreach ($tok in $Unresolved) {
            $mine = @($found.Keys | Where-Object { $found[$_] -eq $tok })
            foreach ($fp in $mine) {
                $ent = Get-InvEntry $fp
                $ent.FoundBy += 'disk search'
                Update-FileFacts $ent
                Add-Target $tok $ent $ent.FileName 'named on the command line; not registered, found by disk search'
            }
            if ($mine.Count -eq 0) {
                $fn = $(if ([IO.Path]::HasExtension($tok)) { $tok } else { "$tok.sys" })
                Add-Target $tok $null $fn 'named on the command line; not registered and not found on disk'
            }
        }
    }
    if ($Targets.Count -eq 0) { Write-Step 'No driver needed a deep check.' }

    # ------------------------------------------------------------ older copies
    Write-Step 'Looking for older copies of the system (shadow copies, restore points, Windows.old)'
    try {
        $volLetters = @{}
        foreach ($v in Get-CimInstance Win32_Volume) { if ($v.DriveLetter -and $v.DeviceID) { $volLetters[$v.DeviceID] = $v.DriveLetter } }
        $i = 0
        foreach ($s in @(Get-CimInstance Win32_ShadowCopy | Sort-Object InstallDate)) {
            $i++
            $letter = $null
            if ($s.VolumeName -and $volLetters.ContainsKey($s.VolumeName)) { $letter = $volLetters[$s.VolumeName] }
            $Shadows.Add([pscustomobject]@{
                Index = $i; Id = $s.ID; Device = $s.DeviceObject; Drive = $letter; Link = $null
                CreatedUtc = $(if ($s.InstallDate) { $s.InstallDate.ToUniversalTime() } else { $null })
            })
        }
    } catch { Add-Problem 'Shadow copies' $_.Exception.Message }
    foreach ($s in $Shadows) {
        try {
            $link = Join-Path $ShadowDir ('vss{0:D2}' -f $s.Index)
            $out = Invoke-Native 'cmd.exe' @('/c', 'mklink', '/d', $link, ($s.Device + '\'))
            if (Test-Path -LiteralPath $link) { $s.Link = $link } else { throw ($out -join ' ') }
        } catch { Add-Problem "Opening shadow copy #$($s.Index)" $_.Exception.Message }
    }
    try {
        $RestorePoints = @(Get-ComputerRestorePoint | ForEach-Object {
            [pscustomobject]@{
                Sequence = $_.SequenceNumber; Description = $_.Description
                Created = Format-Utc ([Management.ManagementDateTimeConverter]::ToDateTime($_.CreationTime))
            }
        })
    } catch { }
    $Sys.WindowsOld = $(if (Test-Path -LiteralPath (Join-Path $env:SystemDrive 'Windows.old')) { 'present' } else { 'not present' })

    # ------------------------------------------------------------ Driver Store
    Write-Step 'Indexing the Driver Store (Windows'' master copies of driver packages)'
    $TargetNames = @{}
    foreach ($t in $Targets) { if ($t.FileName) { $TargetNames[$t.FileName.ToLowerInvariant()] = $true } }
    try {
        $repo = [IO.Path]::Combine($env:SystemRoot, 'System32\DriverStore\FileRepository')
        Get-ChildItem -LiteralPath $repo -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $n = $_.Name.ToLowerInvariant()
            if ($TargetNames.ContainsKey($n)) {
                if (-not $StoreCopies.ContainsKey($n)) { $StoreCopies[$n] = New-Object System.Collections.Generic.List[object] }
                $StoreCopies[$n].Add($_)
            }
        }
    } catch { Add-Problem 'Driver Store' $_.Exception.Message }
    foreach ($t in $Targets) {
        $list = $StoreCopies[$t.FileName.ToLowerInvariant()]
        if ($list) {
            foreach ($f in $list) {
                if ($f.Directory.Name -match '^(.+?\.inf)_') {
                    $inf = $Matches[1]
                    if ($t.Infs -notcontains $inf) { $t.Infs += $inf }
                }
            }
        }
    }

    try {
        $out = Invoke-Native 'pnputil.exe' @('/enum-drivers')
        $out | Out-File -LiteralPath (Join-Path $EvDir 'pnputil_enum-drivers.txt') -Encoding UTF8
        $cur = New-Object System.Collections.Generic.List[string]
        $blocks = New-Object System.Collections.Generic.List[string]
        foreach ($l in $out) {
            if ([string]::IsNullOrWhiteSpace($l)) {
                if ($cur.Count -gt 0) { $blocks.Add(($cur -join "`n")); $cur.Clear() }
            } else { $cur.Add($l.TrimEnd()) }
        }
        if ($cur.Count -gt 0) { $blocks.Add(($cur -join "`n")) }
        $PnpUtilBlocks = $blocks.ToArray()
        foreach ($t in $Targets) {
            $infs = @($t.Infs | Where-Object { $_ })
            if ($infs.Count -eq 0) { continue }
            $alt = ($infs | ForEach-Object { [regex]::Escape($_) }) -join '|'
            $matched = @($PnpUtilBlocks | Where-Object { $_ -match "(?<![\w.-])(?:$alt)(?![\w-])" })
            $t.PnpUtil = $matched
            foreach ($b in $matched) {
                foreach ($mt in [regex]::Matches($b, 'oem\d+\.inf')) { if ($t.Infs -notcontains $mt.Value) { $t.Infs += $mt.Value } }
            }
        }
    } catch { Add-Problem 'Driver packages (pnputil)' $_.Exception.Message }

    foreach ($t in $Targets) { Set-TargetTerms $t }

    # ------------------------------------------------------------ Amcache
    Write-Step 'Reading the Amcache driver inventory (hashes and times Windows recorded)'
    $mountName = 'DrvScanAmcache'
    $mounted = $false
    try {
        $live = [IO.Path]::Combine($env:SystemRoot, 'appcompat\Programs\Amcache.hve')
        $evHive = Join-Path $EvDir 'Amcache.hve'
        $srcDir = $null; $srcLabel = $null
        try {
            Copy-Item -LiteralPath $live -Destination $evHive -Force
            $srcDir = Split-Path -Parent $live; $srcLabel = 'current'
        } catch { }
        if (-not $srcLabel) {
            $newest = @($Shadows | Where-Object { $_.Link -and ([string]$_.Drive).ToUpper() -eq $env:SystemDrive.ToUpper() }) | Select-Object -Last 1
            if ($newest) {
                $src = [IO.Path]::Combine($newest.Link, 'Windows\appcompat\Programs\Amcache.hve')
                if ([IO.File]::Exists($src)) {
                    Copy-Item -LiteralPath $src -Destination $evHive -Force
                    $srcDir = Split-Path -Parent $src; $srcLabel = "shadow copy #$($newest.Index) ($(Format-Utc $newest.CreatedUtc))"
                }
            }
        }
        if ($srcLabel) {
            foreach ($ext in @('.LOG1', '.LOG2')) {
                $lf = Join-Path $srcDir ('Amcache.hve' + $ext)
                try { if ([IO.File]::Exists($lf)) { Copy-Item -LiteralPath $lf -Destination ($evHive + $ext) -Force } } catch { }
            }
            # Mount a throwaway copy so the evidence copy stays untouched.
            $workHive = Join-Path $WorkDir 'Amcache.hve'
            Copy-Item -LiteralPath $evHive -Destination $workHive -Force
            foreach ($ext in @('.LOG1', '.LOG2')) {
                if (Test-Path -LiteralPath ($evHive + $ext)) { Copy-Item -LiteralPath ($evHive + $ext) -Destination ($workHive + $ext) -Force }
            }
            $out = Invoke-Native 'reg.exe' @('load', "HKLM\$mountName", $workHive)
            if ($script:LastNativeExit -ne 0) { throw "reg load failed: $($out -join ' ')" }
            $mounted = $true
            $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$mountName\Root\InventoryDriverBinary")
            if ($root) {
                try {
                    foreach ($kn in $root.GetSubKeyNames()) {
                        $k = $root.OpenSubKey($kn)
                        if ($null -eq $k) { continue }
                        try {
                            $vals = [ordered]@{}
                            foreach ($vn in $k.GetValueNames()) { $vals[$vn] = [string]$k.GetValue($vn) }
                            try { $vals['RecordWrittenUtc'] = Format-Utc ([DrvScanNative]::KeyLastWriteUtc($k.Handle.DangerousGetHandle())) } catch { }
                            $Amcache[$kn.ToLowerInvariant()] = $vals
                        } finally { $k.Close() }
                    }
                } finally { $root.Close() }
                $AmcacheNote = "read from the $srcLabel Amcache ($($Amcache.Count) driver records)"
            } else {
                $AmcacheNote = "the $srcLabel Amcache has no driver inventory section (older Windows?)"
            }
        } else {
            $AmcacheNote = 'Amcache.hve is locked and no shadow copy holds a copy, so it was not read'
        }
    } catch {
        Add-Problem 'Amcache driver inventory' $_.Exception.Message
    } finally {
        if ($mounted) {
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
            $out = Invoke-Native 'reg.exe' @('unload', "HKLM\$mountName")
            if ($script:LastNativeExit -ne 0) { Add-Problem 'Unmounting the Amcache copy' "run 'reg unload HKLM\$mountName' as administrator. $($out -join ' ')" }
        }
    }

    # ------------------------------------------------------------ event logs
    Write-Step 'Reading event logs: live, archived, Windows.old and every shadow copy'
    foreach ($ln in @('System', 'Security', 'Microsoft-Windows-CodeIntegrity/Operational', 'Microsoft-Windows-Kernel-PnP/Configuration')) {
        $o = [ordered]@{ Log = $ln; Readable = $null; Enabled = $null; Records = $null; SizeMB = $null; MaxMB = $null; Mode = $null; Oldest = $null; Permissions = $null }
        try {
            $cfg = Get-WinEvent -ListLog $ln -ErrorAction Stop
            $o.Enabled = $cfg.IsEnabled; $o.Records = $cfg.RecordCount
            $o.SizeMB = [math]::Round(([double]$cfg.FileSize) / 1MB, 1); $o.MaxMB = [math]::Round(([double]$cfg.MaximumSizeInBytes) / 1MB, 1)
            $o.Mode = [string]$cfg.LogMode; $o.Permissions = $cfg.SecurityDescriptor
        } catch { $o.Readable = "settings unreadable: $($_.Exception.Message)" }
        try {
            $old = Get-WinEvent -LogName $ln -Oldest -MaxEvents 1 -ErrorAction Stop
            $o.Oldest = Format-Utc $old.TimeCreated
            $o.Readable = 'yes'
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $o.Readable = 'yes (empty)' }
            else { $o.Readable = "NO: $($_.Exception.Message)" }
        }
        $LogInfo.Add([pscustomobject]$o)
    }

    foreach ($spec in $EventSpecs) {
        Read-Events 'live log' ($spec.Filter + @{ LogName = $spec.Log }) $spec.Log
    }
    $logDir = [IO.Path]::Combine($env:SystemRoot, 'System32\winevt\Logs')
    foreach ($spec in $EventSpecs) {
        $base = [IO.Path]::GetFileNameWithoutExtension($spec.File)
        foreach ($a in @(Get-ChildItem -LiteralPath $logDir -Filter "Archive-$base-*.evtx" -File -ErrorAction SilentlyContinue)) {
            Read-Events "archived log $($a.Name)" ($spec.Filter + @{ Path = $a.FullName }) $spec.Log
        }
        $wo = [IO.Path]::Combine($env:SystemDrive + '\', 'Windows.old\Windows\System32\winevt\Logs', $spec.File)
        if ([IO.File]::Exists($wo)) { Read-Events 'Windows.old' ($spec.Filter + @{ Path = $wo }) $spec.Log }
        foreach ($s in $Shadows) {
            if (-not $s.Link -or ([string]$s.Drive).ToUpper() -ne $env:SystemDrive.ToUpper()) { continue }
            $sp = [IO.Path]::Combine($s.Link, 'Windows\System32\winevt\Logs', $spec.File)
            if ([IO.File]::Exists($sp)) { Read-Events "shadow copy #$($s.Index) ($(Format-Utc $s.CreatedUtc))" ($spec.Filter + @{ Path = $sp }) $spec.Log }
        }
    }

    foreach ($f in @(@{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Eventlog'; Id = 104 },
                     @{ LogName = 'Security'; Id = 1102 })) {
        try {
            foreach ($ev in @(Get-WinEvent -FilterHashtable $f -ErrorAction Stop)) {
                $Cleared.Add([pscustomobject]@{ Log = $f.LogName; TimeUtc = $ev.TimeCreated.ToUniversalTime(); Message = (Get-Trimmed $ev.Message 160) })
            }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Add-Problem "Log-cleared events in $($f.LogName)" $_.Exception.Message }
        }
    }
    foreach ($c in $Cleared) {
        $SysFlags.Add([pscustomobject]@{ Level = 'YELLOW'; Text = "The $($c.Log) log was cleared on $(Format-Utc $c.TimeUtc). Clearing logs is a common way to hide activity (some cleanup tools do it too). $($c.Message)" })
    }

    if (-not $SkipLogExport) {
        Write-Step 'Saving exact copies of the event logs as evidence'
        foreach ($ln in @('System', 'Security', 'Microsoft-Windows-CodeIntegrity/Operational', 'Microsoft-Windows-Kernel-PnP/Configuration')) {
            $dest = Join-Path $EvDir (($ln -replace '[\\/]', '-') + '.evtx')
            $out = Invoke-Native 'wevtutil.exe' @('epl', $ln, $dest)
            if ($script:LastNativeExit -ne 0) { Add-Problem "Exporting the $ln log" ($out -join ' ') }
        }
    }

    # ------------------------------------------------------------ install and boot logs
    Write-Step 'Searching Windows'' driver install logs (setupapi)'
    $setupFiles = @()
    $setupFiles += @(Get-ChildItem -LiteralPath ([IO.Path]::Combine($env:SystemRoot, 'INF')) -Filter 'setupapi*.log' -File -ErrorAction SilentlyContinue)
    $woInf = [IO.Path]::Combine($env:SystemDrive + '\', 'Windows.old\Windows\INF')
    if (Test-Path -LiteralPath $woInf) { $setupFiles += @(Get-ChildItem -LiteralPath $woInf -Filter 'setupapi*.log' -File -ErrorAction SilentlyContinue) }
    foreach ($t in $Targets) {
        $t.SetupTerms = @(@($t.FileName) + @($t.Infs) | Where-Object { $_ -and $_.Length -ge 5 } | Select-Object -Unique)
    }
    foreach ($sf in $setupFiles) {
        try {
            $fs = [IO.File]::Open($sf.FullName, 'Open', 'Read', 'ReadWrite, Delete')
            $sr = New-Object IO.StreamReader($fs)
            try {
                $header = ''; $start = $null
                while ($null -ne ($line = $sr.ReadLine())) {
                    if ($line.StartsWith('>>>')) {
                        if ($line.StartsWith('>>>  [')) { $header = $line.Substring(5).Trim(); $start = $null; continue }
                        if ($line -match '^>>>\s+Section start (\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})') { $start = $Matches[1]; continue }
                    }
                    foreach ($t in $Targets) {
                        foreach ($term in $t.SetupTerms) {
                            if ($line.IndexOf($term, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                                $k = "$($sf.FullName)|$header|$start"
                                if (-not $t.SetupSeen.ContainsKey($k)) {
                                    $t.SetupSeen[$k] = $true
                                    $t.SetupHits.Add([pscustomobject]@{ Log = $sf.FullName; StartLocalTime = $start; Section = $header })
                                }
                                break
                            }
                        }
                    }
                }
            } finally { $sr.Dispose(); $fs.Dispose() }
        } catch { Add-Problem "Install log $($sf.Name)" $_.Exception.Message }
    }

    $bl = [IO.Path]::Combine($env:SystemRoot, 'ntbtlog.txt')
    if ([IO.File]::Exists($bl)) {
        try {
            $BootLog = [pscustomobject]@{ Path = $bl; ModifiedUtc = [IO.File]::GetLastWriteTimeUtc($bl); Lines = @(Get-Content -LiteralPath $bl) }
            Copy-Item -LiteralPath $bl -Destination (Join-Path $EvDir 'ntbtlog.txt') -Force
        } catch { Add-Problem 'Boot log (ntbtlog.txt)' $_.Exception.Message }
    }

    # ------------------------------------------------------------ change journal
    if (-not $SkipUsnJournal -and $Targets.Count -gt 0) {
        Write-Step 'Reading the NTFS change journal for the driver file names (can take a few minutes)'
        $byVol = @{}
        foreach ($t in $Targets) {
            $vol = $env:SystemDrive.ToUpper()
            if ($t.Path -and $t.Path -match '^([A-Za-z]:)') { $vol = $Matches[1].ToUpper() }
            if (-not $byVol.ContainsKey($vol)) { $byVol[$vol] = New-Object System.Collections.Generic.List[object] }
            $byVol[$vol].Add($t)
        }
        foreach ($vol in @($byVol.Keys)) {
            try {
                $names = @($byVol[$vol] | ForEach-Object { $_.FileName } | Where-Object { $_ } | Select-Object -Unique)
                if ($names.Count -eq 0) { continue }
                $rx = New-Object -TypeName System.Text.RegularExpressions.Regex -ArgumentList @(
                    (($names | ForEach-Object { [regex]::Escape($_) }) -join '|'), [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
                $kept = New-Object System.Collections.Generic.List[string]
                $script:usnLines = 0
                $saved = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    & fsutil.exe usn readjournal $vol csv 2>$null | ForEach-Object {
                        $script:usnLines++
                        if ($script:usnLines -le 3 -or $rx.IsMatch($_)) { $kept.Add($_) }
                    }
                } finally { $ErrorActionPreference = $saved }
                $kept | Out-File -LiteralPath (Join-Path $EvDir ("usn_journal_{0}.csv" -f $vol.TrimEnd(':'))) -Encoding UTF8
                $UsnInfo[$vol] = "$($script:usnLines) journal lines read, $([math]::Max(0, $kept.Count - 3)) mention the checked files"
                foreach ($t in $byVol[$vol]) {
                    $fn = $t.FileName
                    $t.UsnCount = @($kept | Select-Object -Skip 3 | Where-Object { $_.IndexOf($fn, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count
                }
            } catch { Add-Problem "NTFS change journal on $vol" $_.Exception.Message }
        }
    }

    # ------------------------------------------------------------ deep checks
    $ti = 0
    foreach ($t in $Targets) {
        $ti++
        Write-Step "Deep check $ti/$($Targets.Count): $($t.FileName)"
        try { Invoke-Analysis $t $ti } catch { Add-Problem "Deep check of $($t.FileName)" $_.Exception.Message }
    }

    # ======================================================================
    #  Report
    # ======================================================================
    Write-Step 'Writing the report'
    $line = '-' * 78
    W 'WINDOWS DRIVER AUTHENTICITY CHECK'
    W ('=' * 78)
    WKV 'Computer' $Sys.Computer 0
    WKV 'Windows' $Sys.Windows 0
    WKV 'Installed / last boot' "$($Sys.InstallDate) / $($Sys.LastBoot)" 0
    WKV 'Checked at' (Format-Utc $Now) 0
    WKV 'Local time zone' $Sys.TimeZone 0
    WKV 'Results folder' $RunDir 0
    W
    W 'HOW TO READ THIS'
    W '   RED     a strong lead. Do not reset or reinstall Windows yet (that destroys'
    W '           the evidence); keep this folder and get expert help.'
    W '   YELLOW  unusual, often harmless. Read the note.'
    W '   Times are UTC unless marked "local".'
    W
    W 'SUMMARY'
    foreach ($t in $Targets) { WKV $t.FileName (Get-Verdict $t.Flags) }
    if ($Targets.Count -eq 0) { W '   No driver needed a deep check.' }
    WKV 'System settings' (Get-Verdict $SysFlags)
    W

    W 'SYSTEM CHECKS'
    WKV 'Test signing' "$($Sys.TestSigning)   (Yes lets drivers signed with any certificate load)"
    WKV 'Integrity checks off' "$($Sys.NoIntegrityChecks)   (Yes lets unsigned drivers load)"
    WKV 'Kernel debugging' $Sys.KernelDebug
    WKV 'Boot load options' $(if ($Sys.LoadOptions) { $Sys.LoadOptions } else { '(none)' })
    WKV 'Secure Boot' $Sys.SecureBoot
    WKV 'Memory Integrity (HVCI)' $Sys.MemoryIntegrity
    WKV 'Vulnerable-driver blocklist' $Sys.VulnerableDriverBlocklist
    WKV 'Cryptographic Services' "$($Sys.CryptSvc)   (needed to verify catalog-signed files)"
    WKV 'Shadow copies' $(if ($Shadows.Count) { "$($Shadows.Count): " + (@($Shadows | ForEach-Object { "#$($_.Index) $($_.Drive) $(Format-Utc $_.CreatedUtc)" }) -join '; ') } else { 'none' })
    WKV 'Restore points' $(if ($RestorePoints.Count) { "$($RestorePoints.Count): " + (@($RestorePoints | ForEach-Object { "$($_.Created) $($_.Description)" }) -join '; ') } else { 'none found' })
    WKV 'Windows.old' $Sys.WindowsOld
    WKV 'Amcache' $AmcacheNote
    WKV 'sigcheck' $Sys.Sigcheck
    WKV 'signtool' $Sys.Signtool
    foreach ($f in $SysFlags) { W "   [$($f.Level)] $($f.Text)" }
    W

    W 'EVENT LOGS (and why "Access denied" happens)'
    foreach ($li in $LogInfo) {
        W "   $($li.Log)"
        WKV 'Readable' $li.Readable 6
        WKV 'Oldest event still kept' "$($li.Oldest)   (anything older has been overwritten)" 6
        WKV 'Events / size / maximum' "$($li.Records) / $($li.SizeMB) MB / $($li.MaxMB) MB, mode $($li.Mode)" 6
        WKV 'Who may read it (SDDL)' $li.Permissions 6
    }
    W '   Log-cleared events:'
    if ($Cleared.Count -eq 0) { W '      none in the current System and Security logs' }
    foreach ($c in $Cleared) { W "      $(Format-Utc $c.TimeUtc)  $($c.Log): $($c.Message)" }
    W '   Copies of the logs that were read:'
    foreach ($la in $LogAccess) { W "      $($la.Source) / $($la.Log): $($la.Result)" }
    W '   Notes on "Access denied":'
    W '      - The Security log, and any .evtx file opened directly (archived, previous, or'
    W '        Windows.old logs), can only be read from an elevated "Run as administrator"'
    W '        prompt. This script runs elevated, so a denial listed above means the log''s'
    W '        permissions were changed (compare the SDDL with another PC) or the file is damaged.'
    W '      - A saved log copied to another folder keeps restrictive permissions. Copy it'
    W '        again from an elevated prompt, then open the copy.'
    W

    foreach ($t in $Targets) {
        $d = $t.Detail
        W $line
        W "DRIVER: $($t.FileName)    (you asked for / reason: $($t.Label) / $($t.Reason))"
        W "VERDICT: $(Get-Verdict $t.Flags)"
        if ($null -eq $d) { W '   The deep check failed; see PROBLEMS at the end.'; W; continue }
        W

        W '1. FULL PATH'
        WKV 'Path' $(if ($d.Path) { $d.Path } else { 'unknown (no registry entry, not loaded, not found on disk)' })
        WKV 'File exists' $d.Exists
        WKV 'Location' $d.Location
        WKV 'Loaded in kernel now' $(if ($d.LoadedNow) { "yes ($($d.LoadedAs))" } else { 'no' })
        WKV 'How it was found' ($d.FoundBy -join ', ')
        foreach ($s in $d.Services) {
            WKV "Service '$($s.Service)'" "ImagePath '$($s.ImagePath)' -> $($s.ResolvesTo)"
            WKV '  start / type / state' "$($s.Start) / $($s.Type) / $($s.State)"
            WKV '  display name' $s.DisplayName
        }
        if ($d.Infs.Count) { WKV 'Driver package (INF)' ($d.Infs -join ', ') }
        if ($d.Provider) { WKV 'Package provider' $d.Provider }
        if ($d.Devices.Count) { WKV 'Devices using it' ($d.Devices -join '; ') }
        if ($d.SameNameElsewhere.Count) { foreach ($o in $d.SameNameElsewhere) { WKV 'Same name elsewhere' $o } }
        W

        W '2. TIMESTAMPS (UTC)'
        if ($d.Exists) {
            WKV 'File created' $d.CreatedUtc
            WKV 'File modified' $d.ModifiedUtc
            WKV 'File last accessed' $d.AccessedUtc
            if ($d.PE -is [System.Collections.IDictionary]) { WKV 'PE link (build) time' $d.PE.LinkTimeUtc }
        }
        foreach ($s in $d.Services) { WKV "Service key '$($s.Service)'" "last changed $($s.KeyLastChanged)" }
        if ($d.Amcache) {
            WKV 'Amcache record written' $d.Amcache['RecordWrittenUtc']
            WKV 'Amcache file modified' $d.Amcache['DriverLastWriteTime']
            if ($d.AmcacheLinkTime) { WKV 'Amcache link time' $d.AmcacheLinkTime }
        } else { WKV 'Amcache record' 'none found' }
        if ($d.SetupApi.Count) {
            WKV 'Install log entries' "$($d.SetupApi.Count) (times are LOCAL)"
            foreach ($h in @($d.SetupApi | Select-Object -First 15)) { W "      $($h.StartLocalTime)  $(Get-Trimmed $h.Section 120)" }
            if ($d.SetupApi.Count -gt 15) { W "      ... $($d.SetupApi.Count - 15) more in details.json" }
        } else { WKV 'Install log entries' 'none found' }
        WKV 'NTFS change journal' $(if ($null -ne $d.UsnJournalEntries) { "$($d.UsnJournalEntries) entries (evidence\usn_journal_*.csv)" } else { 'not read' })
        W '   These file times are the NTFS $STANDARD_INFORMATION times, which programs can'
        W '   change. The harder-to-fake $FILE_NAME times need a forensic tool (see README).'
        W

        W '3. EXECUTION RECORDS'
        WKV 'Loaded right now' $(if ($d.LoadedNow) { 'yes' } else { 'no' })
        WKV 'Events mentioning it' "$($d.EventCount)  (all of them in events.csv)"
        $evs = @($d.EventsRef)
        $show = $evs
        if ($evs.Count -gt 30) { $show = @($evs | Select-Object -First 10) + @($evs | Select-Object -Last 20) }
        $shown = 0
        foreach ($ev in $show) {
            $shown++
            if ($evs.Count -gt 30 -and $shown -eq 11) { W "      ... $($evs.Count - 30) more ..." }
            $logShort = ($ev.Log -replace '^Microsoft-Windows-', '') -replace '/.*$', ''
            $src = $(if ($ev.Source -ne 'live log') { " [$($ev.Source)]" } else { '' })
            W ("      {0}  {1,-14} {2,5}  {3}{4}" -f (Format-Utc $ev.TimeUtc), $logShort, $ev.Id, (Get-Trimmed $ev.Message 150), $src)
        }
        if ($d.BootLog.Count) {
            WKV 'Boot log (ntbtlog.txt)' "modified $(Format-Utc $BootLog.ModifiedUtc)"
            foreach ($b in @($d.BootLog | Select-Object -First 5)) { W "      $b" }
        }
        W '   Event IDs: 7045 service installed; 7000/7026 failed to load; 7040 start type'
        W '   changed; Kernel-PnP 400/410 device configured/started; CodeIntegrity 30xx'
        W '   signature checks at load time; Security 4697 service installed (if audited).'
        W

        W '4. WAS IT MODIFIED?'
        if ($d.Hashes) {
            WKV 'SHA-256' $d.Hashes.SHA256
            WKV 'SHA-1' $d.Hashes.SHA1
            WKV 'MD5' $d.Hashes.MD5
        } else { WKV 'Hashes' 'no file to hash' }
        if ($d.DriverStore.Count) {
            foreach ($ds in $d.DriverStore) { WKV 'Driver Store copy' "same: $($ds.SameAsCurrent); v$($ds.Version); $($ds.Path)" }
        } else { WKV 'Driver Store copy' 'none' }
        if ($d.Amcache) {
            WKV 'Amcache SHA-1 matches' $(if ($null -ne $d.AmcacheHashMatches) { $d.AmcacheHashMatches } else { 'not comparable' })
        }
        if ($d.ShadowCopies.Count) {
            foreach ($sc in $d.ShadowCopies) {
                $state = $(if (-not $sc.Present) { 'not present' } elseif ($null -eq $sc.SameAsCurrent) { "present, v$($sc.Version), SHA-256 $($sc.SHA256)" }
                          elseif ($sc.SameAsCurrent) { 'identical to current' } else { "DIFFERENT: v$($sc.Version), modified $($sc.ModifiedUtc)" })
                WKV "Shadow copy #$($sc.Shadow)" "$($sc.Taken): $state"
            }
        } else { WKV 'Shadow copies' 'none available for this drive' }
        WKV 'Windows.old' $d.WindowsOld
        W

        W '5. SIGNATURE'
        if ($d.Signature) {
            $s = $d.Signature
            WKV 'Status' $s.Status
            WKV 'Windows says' $s.StatusMessage
            WKV 'Signature kind' "$($s.SignatureType)   (Catalog = listed in a Windows .cat file; Authenticode = inside the file)"
            WKV 'Signer' "$($s.SignerCN)   issued by $($s.SignerIssuerCN)"
            WKV 'Signer valid' "$($s.SignerValidFrom) to $($s.SignerValidTo)"
            WKV 'Signer thumbprint' $s.SignerThumbprint
            WKV 'Timestamp by' $(if ($s.TimeStamperCN) { $s.TimeStamperCN } else { 'none' })
            WKV 'Certificate chain' ($s.Chain -join '  >  ')
            WKV 'Chain problems' $(if ($s.ChainProblems.Count) { $s.ChainProblems -join ' | ' } else { 'none' })
            if ($d.Sigcheck) { foreach ($sl in $d.Sigcheck) { WKV 'sigcheck' $sl } }
            WKV 'signtool (kernel policy)' $d.SigntoolKernelPolicy
            if ($d.Version) {
                WKV 'Company / product' "$($d.Version.Company) / $($d.Version.Product)"
                WKV 'Version / original name' "$($d.Version.FileVersion) / $($d.Version.OriginalFilename)"
            }
            W '   What this means:'
            foreach ($mline in @($d.SignatureMeaning)) { W "      $mline" }
        } else { W '   No file on disk to check.' }
        W

        W '6. OTHER VERSIONS'
        $versions = @()
        $versions += @($d.DriverStore | ForEach-Object { "Driver Store: v$($_.Version), SHA-256 $($_.SHA256)" })
        $versions += @($d.ShadowCopies | Where-Object { $_.Present -and $_.SameAsCurrent -ne $true } | ForEach-Object { "Shadow copy #$($_.Shadow) ($($_.Taken)): v$($_.Version), SHA-256 $($_.SHA256)" })
        if ($d.WindowsOld -ne 'not present') { $versions += "Windows.old: $($d.WindowsOld)" }
        if ($versions.Count) { foreach ($v in ($versions | Select-Object -Unique)) { W "   $v" } } else { W '   No other versions found.' }
        if ($d.PnpUtil.Count) { W '   Driver packages listed by pnputil:'; foreach ($b in $d.PnpUtil) { foreach ($bl2 in ($b -split "`n")) { W "      $bl2" } } }
        W

        W 'FINDINGS'
        if ($t.Flags.Count -eq 0) { W '   No red or yellow flags.' }
        foreach ($f in @($t.Flags | Sort-Object { if ($_.Level -eq 'RED') { 0 } else { 1 } })) { W "   [$($f.Level)] $($f.Text)" }
        foreach ($n in $d.Notes) { W "   [note] $n" }
        W
    }

    W $line
    W 'WHAT THIS CHECK CANNOT PROVE'
    W '   - Malware that is already running in the kernel (a rootkit) can hide files and'
    W '     registry keys from every program on the same Windows, including this one. For'
    W '     certainty, run a Microsoft Defender Offline scan, or have the disk examined'
    W '     from another computer.'
    W '   - Event logs only reach back to the "oldest event still kept" above; shadow'
    W '     copies extend that window only as far back as the oldest shadow copy.'
    W '   - Hashes prove whether a file changed, not who changed it. Search the SHA-256'
    W '     on VirusTotal (searching uploads only the hash, not the file).'
    W
    W 'PROBLEMS DURING THIS RUN'
    if ($Problems.Count -eq 0) { W '   none' }
    foreach ($p in $Problems) { W "   $p" }

    $Report | Out-File -LiteralPath (Join-Path $RunDir 'report.txt') -Encoding UTF8

    # ------------------------------------------------------------ data files
    @($Inv.Values | Sort-Object Path | ForEach-Object {
        [pscustomobject]@{
            Path = $_.Path; FileName = $_.FileName; Exists = $_.Exists
            Services = (@($_.Services | Select-Object -Unique) -join ';'); Loaded = $_.Loaded
            State = $_.State; StartMode = $_.StartMode; Location = $_.Location
            SignatureStatus = $_.SigStatus; SignatureType = $_.SigType; Signer = $_.Signer
            MicrosoftSigned = $_.MicrosoftSigned; Company = $_.Company; FileVersion = $_.FileVersion
            Infs = (@($_.Infs) -join ';'); FlagReasons = $_.FlagReasons
            DeepChecked = $TargetKeys.ContainsKey($_.Path.ToLowerInvariant())
        }
    }) | Export-Csv -LiteralPath (Join-Path $RunDir 'inventory.csv') -NoTypeInformation -Encoding UTF8

    $evRows = New-Object System.Collections.Generic.List[object]
    foreach ($t in $Targets) {
        if ($null -eq $t.Detail) { continue }
        foreach ($ev in @($t.Detail.EventsRef)) {
            $evRows.Add([pscustomobject]@{
                Driver = $t.FileName; TimeUtc = (Format-Utc $ev.TimeUtc); Log = $ev.Log; Id = $ev.Id; Level = $ev.Level
                Provider = $ev.Provider; RecordId = $ev.RecordId; Source = $ev.Source; Message = $ev.Message; Data = $ev.Data
            })
        }
    }
    $evRows | Export-Csv -LiteralPath (Join-Path $RunDir 'events.csv') -NoTypeInformation -Encoding UTF8

    $json = @($Targets | ForEach-Object {
        $copy = [ordered]@{}
        if ($_.Detail) { foreach ($k in $_.Detail.Keys) { if ($k -ne 'EventsRef') { $copy[$k] = $_.Detail[$k] } } }
        [pscustomobject]@{ Driver = $_.FileName; Verdict = (Get-Verdict $_.Flags); Findings = @($_.Flags); Detail = $copy }
    })
    ConvertTo-Json -InputObject $json -Depth 6 | Out-File -LiteralPath (Join-Path $RunDir 'details.json') -Encoding UTF8
    $sysOut = [ordered]@{ System = $Sys; Findings = @($SysFlags); Logs = @($LogInfo); LogCopiesRead = @($LogAccess)
                          Cleared = @($Cleared | ForEach-Object { [pscustomobject]@{ Log = $_.Log; TimeUtc = (Format-Utc $_.TimeUtc); Message = $_.Message } })
                          ShadowCopies = @($Shadows | ForEach-Object { [pscustomobject]@{ Index = $_.Index; Drive = $_.Drive; Taken = (Format-Utc $_.CreatedUtc); Id = $_.Id } })
                          RestorePoints = $RestorePoints; UsnJournal = $UsnInfo; Problems = @($Problems) }
    ConvertTo-Json -InputObject $sysOut -Depth 5 | Out-File -LiteralPath (Join-Path $RunDir 'system.json') -Encoding UTF8
} finally {
    Remove-ShadowLinks
    try { if (Test-Path -LiteralPath $WorkDir) { Remove-Item -LiteralPath $WorkDir -Recurse -Force } } catch { }
}

# ---------------------------------------------------------------- manifest
# Hash every output file so later changes to the evidence can be detected.
try {
    $manifest = @(Get-ChildItem -LiteralPath $RunDir -File) + @(Get-ChildItem -LiteralPath $EvDir -Recurse -File) |
        Where-Object { $_.Name -ne 'MANIFEST-SHA256.txt' } |
        ForEach-Object { '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash, $_.FullName.Substring($RunDir.Length + 1) }
    $manifest | Out-File -LiteralPath (Join-Path $RunDir 'MANIFEST-SHA256.txt') -Encoding UTF8
} catch { Write-Note "Could not write the evidence manifest: $($_.Exception.Message)" }

Write-Host ''
Write-Host '============================== SUMMARY ==============================' -ForegroundColor White
foreach ($t in $Targets) {
    $v = Get-Verdict $t.Flags
    $color = $(if ($v -like 'NEEDS*') { 'Red' } elseif ($v -like 'CHECK*') { 'Yellow' } else { 'Green' })
    Write-Host ("  {0,-32} {1}" -f $t.FileName, $v) -ForegroundColor $color
}
$sv = Get-Verdict $SysFlags
Write-Host ("  {0,-32} {1}" -f 'System settings', $sv) -ForegroundColor $(if ($sv -like 'NEEDS*') { 'Red' } elseif ($sv -like 'CHECK*') { 'Yellow' } else { 'Green' })
if ($Problems.Count) { Write-Note "$($Problems.Count) step(s) could not run; see the end of the report." }
Write-Host ''
Write-Host "Full report:  $(Join-Path $RunDir 'report.txt')"
Write-Host "Evidence:     $EvDir"
Write-Host 'Keep this folder. If anything is RED, do not reset Windows before an expert has seen it.'
