# Windows driver authenticity check

A quick check of drivers often ends with "authenticity not conclusively
verified", "signature verification failed" or "event log: Access denied".
[`verify_drivers.ps1`](verify_drivers.ps1) collects the evidence that settles
those questions, for the drivers you name (or for every driver that looks
wrong), and saves it in one folder you can hand to an expert.

| Open question | What the script collects |
|---|---|
| Complete file paths | Service `ImagePath`, the path the kernel actually loaded it from, Driver Store copies, and a disk search if the name isn't registered anywhere |
| Original creation / modification times | File times (UTC), PE build time, when the service's registry key last changed, Amcache inventory record, Windows' driver-install log (`setupapi.dev.log`), NTFS change journal |
| Historical execution records | Loaded right now? Service-install, load-failure, Code Integrity and Plug and Play events from the live logs **and** archived logs, Windows.old and every shadow copy |
| Were the files modified? | SHA-256/SHA-1/MD5, compared with the Driver Store copy, the SHA-1 Windows recorded in Amcache, and older copies in shadow copies |
| Why signature verification failed | Exact status and Windows' reason, signer, timestamp, full certificate chain, revocation, plus sigcheck / signtool kernel-policy results when available |
| Do other versions exist? | Shadow copies, Driver Store versions, Windows.old, restore points |

It also checks the settings that decide whether unsigned drivers can load
(test signing, integrity checks, Secure Boot, Memory Integrity, the
vulnerable-driver blocklist) and explains event-log "Access denied" errors.

The script **changes nothing** on the PC and **uploads nothing**.

---

## Run it

1. Copy this `windows-scan` folder to the PC.
2. Open **PowerShell as administrator** (Start, type `powershell`, right-click,
   **Run as administrator**). Without that, Windows denies access to the logs
   and files the script needs. That is the usual cause of "Access denied".
3. Run:

```powershell
cd <path-to>\windows-scan
Unblock-File .\verify_drivers.ps1
powershell -ExecutionPolicy Bypass -File .\verify_drivers.ps1 -Driver name1,name2,name3,name4
```

Use the driver names exactly as your earlier report shows them: a service
name (`foo`), a file name (`foo.sys`) or a full path. Leave out `-Driver` to
check every driver that fails a signature check, sits in an odd folder, or is
loaded without being registered.

| Option | Effect |
|---|---|
| `-All` | Deep-check every driver (slow) |
| `-CollectFiles` | Also copy the driver files, and any different older versions, into the evidence folder. Microsoft Defender may quarantine a copy, which tells you something too. |
| `-SkipDiskSearch` | Skip the whole-disk search for unregistered names (can take 5-20 minutes) |
| `-SkipUsnJournal` | Skip the NTFS change journal |
| `-SkipLogExport` | Don't save full copies of the event logs |
| `-OutputDir D:\cases` | Save results somewhere other than `%USERPROFILE%\driver-scan` |

### Optional: stronger signature checks

- **Sigcheck** (Microsoft Sysinternals, free):
  <https://learn.microsoft.com/sysinternals/downloads/sigcheck>. Put
  `sigcheck64.exe` in this folder and the script uses it automatically.
- **signtool** (Windows SDK): if it's installed, the script runs
  `signtool verify /kp`, which checks the file against the **kernel-mode
  driver** signing policy, the same rule Windows applies when loading a driver.

### Check for development and driver tools

[`dev_tools_check.ps1`](dev_tools_check.ps1) lists the development,
debugging and driver tools on the PC: installed programs, driver signing
kits, kernel debuggers, driver loaders, and drivers known to be abused to
load others. It searches every fixed drive (C:, D:, ...) and records when
each tool last ran, using Prefetch and BAM. It also checks Developer Mode,
test signing, WSL and Hyper-V, and lists code-signing, test and
traffic-interception certificates. Run it the same way:

```powershell
powershell -ExecutionPolicy Bypass -File .\dev_tools_check.ps1
```

The report is saved as `%USERPROFILE%\driver-scan\devtools-<date>.txt`.

---

## Reading the results

Everything is in `%USERPROFILE%\driver-scan\scan-<date>\`:

| File | Contents |
|---|---|
| `report.txt` | Plain-language report: a summary, then one section per driver answering the six questions |
| `inventory.csv` | Every driver on the system, with path, signature status, signer and whether it's loaded |
| `events.csv` | Every event that mentions a checked driver, from every log copy that was read |
| `details.json`, `system.json` | All the raw findings |
| `evidence\` | Exported `.evtx` logs, an Amcache copy, the change-journal entries, pnputil/bcdedit output, sigcheck/signtool output |
| `MANIFEST-SHA256.txt` | Hash of every output file, so any later change to the evidence can be detected |

| You see | Meaning |
|---|---|
| **RED** | A strong lead (for example: changed after signing, a revoked certificate, loaded without a valid signature, or running from a user or temp folder). **Don't reset or reinstall Windows yet**, because that destroys the evidence. Keep the folder and get expert help. |
| **YELLOW** | Unusual, often harmless. The report says why. |
| NO RED FLAGS | Every check that ran came back consistent. |

### Why a signature check fails (common causes)

| Status | Usual meaning |
|---|---|
| `HashMismatch` | The file was changed after it was signed. Treat as serious. |
| `NotSigned` | No signature and no catalog entry. If **Cryptographic Services** is stopped, genuine Microsoft files show this too, and the report checks for that. |
| `UnknownError` + "root certificate which is not trusted" | Typical of older **cross-signed** third-party drivers: the kernel trusts them through the Microsoft Code Verification Root, which isn't in the normal certificate store. `signtool verify /kp` settles it. |
| Expired certificate | Fine if the signature has a timestamp; a problem if it doesn't. |
| Revoked certificate | The issuer withdrew it, usually because it was stolen or misused. Treat as serious. |

### Why event logs say "Access denied"

- The Security log, and any `.evtx` file opened directly (archived logs, a
  "previous" log, or logs inside `Windows.old`), can only be read from an
  **administrator** prompt.
- A log file copied to another folder keeps its restrictive permissions. Copy
  it again from an administrator prompt and open the copy.
- If the script still can't read a log while running as administrator, the
  log's permissions were changed or the file is damaged. The report shows each
  log's permissions, how far back it goes, and any "log was cleared" events.

---

## What it can't prove, and next steps

- **Rootkits.** Malware already running in the kernel can hide from every
  program on that Windows, this script included. Run a **Microsoft Defender
  Offline scan** (Windows Security > Virus & threat protection > Scan options),
  or have the disk examined from another computer.
- **Faked timestamps.** The file times shown are NTFS `$STANDARD_INFORMATION`
  values, which programs can change. NTFS keeps a second, harder-to-fake set
  (`$FILE_NAME`). To read them, run Eric Zimmerman's free **MFTECmd** on a
  copy of `$MFT`.
- **Reputation.** Search each SHA-256 on <https://www.virustotal.com>.
  Searching sends only the hash, not the file.
- **Autoruns** (Sysinternals) with *Options > Scan Options > Verify code
  signatures* shows everything that starts automatically, drivers included.
- **Expert help.** If anything is RED, or you think you're being targeted, the
  Access Now Digital Security Helpline (<https://www.accessnow.org/help/>)
  helps at-risk people for free. Otherwise, use a reputable local incident
  response firm.

**Only run this on computers you own or have permission to examine.**
