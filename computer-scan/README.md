# Computer scan: everything in one report

One command that gathers everything on **your own** computer that can show
spying, hidden remote access, or someone tampering with your phone, and puts
it all in one report: a single page you open in your browser, plus a
plain-text summary.

It works on **Windows, macOS and Linux**. Nothing is uploaded anywhere.

> **Left out on purpose:** anything containing the word **"Commander"** is
> skipped everywhere (programs, history, searches, rules, findings). The
> summary says how many items were left out. Use `--exclude WORD` to change
> the word, or `--no-exclude` to keep everything.

---

## What it collects

| Area | What's included |
|---|---|
| **Browsers**: Microsoft Edge, Firefox, Chrome, Brave, Opera, Vivaldi, Safari (every profile, every user account it can read) | Full browsing history · **every search, including the search terms inside the history** (Google, Bing, DuckDuckGo, YouTube, Yahoo, Amazon and more) · a list of unique search terms with counts · sites visited, one line per site · downloads (with browser warnings) · bookmarks · extensions and how each one was installed · signed-in accounts · sites with saved logins (site and username only) · form/autofill entries · default search engine, homepage, startup pages, proxy · policies forced on the browser |
| **Firewall** | On/off state for each network type, default actions, **every rule** with its program and ports (Windows); application firewall, stealth mode, allowed apps and packet filter (macOS); ufw/nftables/iptables (Linux) |
| **Network** | Live connections and **which program owns each one** · recently looked-up domains (DNS cache) · devices on your network · proxy · VPN · saved Wi-Fi networks (names only) · hosts file · folders shared on the network · remote-access ports that are listening |
| **Software** | Installed programs and Store apps · running programs · services · scheduled tasks · startup items · background items (macOS) · install history · system and kernel extensions (macOS) · desktop/Start-menu shortcuts (Windows) · Linux inside Windows (WSL) |
| **Security settings** | Antivirus status, **exclusions** and detections · hidden start-up tricks (sign-in-screen backdoor, hidden WMI triggers, sign-in hijacks, program hijacks) · Windows Developer Mode · trusted root certificates · group policies · Remote Desktop / SSH / Remote Registry · configuration profiles and device management (macOS) · privacy permissions such as Screen Recording, Accessibility and Input Monitoring (macOS) |
| **Accounts** | User accounts · administrators · Remote Desktop sign-ins and where they came from · computers this one connected to · SSH keys that can log in · **every command typed in terminals** (bash, zsh, fish, PowerShell) |
| **Phones** | USB and Bluetooth devices seen (Apple, Samsung, Google and other phone makers are labeled) · **phones paired with this computer** ("Trust This Computer") · iPhone backups on this computer |
| **Developer programs that connect to phones** | iPhones connected to **Xcode** for development · **provisioning profiles**, which list the exact iPhones a developer account can install apps on (the scan checks whether *your* iPhone is on that list) · **Android debugging (adb) keys** and phones connected in USB-debugging mode · **Apple Configurator**, which can fully manage ("supervise") iPhones |
| **From the iPhone itself** (optional) | The phone's **App Privacy Report**: every domain each app on the phone contacted, and which apps used the camera, microphone, location, contacts and photos · the spyware-scan results from [`../iphone-scan`](../iphone-scan/README.md) |

**Not collected:** saved passwords, cookies, credit cards, Wi-Fi passwords.

## What it flags

Every finding is labeled **HIGH** (look first), **REVIEW** (make sure you
recognize it) or **INFO** (good to know):

- **Remote-access tools**: AnyDesk, TeamViewer, RustDesk, ScreenConnect, VNC, Chrome Remote Desktop, ngrok and about 50 more
- **Stalkerware, monitoring and keyloggers**: mSpy, FlexiSPY, Hoverwatch, Spyrix, Refog, KidLogger, and many more, on the computer, in the browser history, in the DNS cache, and in the phone's App Privacy Report
- **Traffic interception**: Fiddler, Charles, mitmproxy, Burp, Proxyman, Wireshark, and their **certificates**, which let someone read a phone's traffic if the phone trusts them
- **Phone tools and developer programs**: sideloading (AltStore, Sideloadly), jailbreak tools, phone data extraction (Cellebrite, Elcomsoft, Dr.Fone, Tenorshare, iMyFone), Apple Configurator, adb/platform-tools, Xcode device connections, **a developer profile that can install apps on your own iPhone (HIGH)**, apps sideloaded in Windows developer mode, browser extensions loaded in developer mode
- **Searches and commands**: searches for spyware, remote-access or phone tools; terminal commands that clear logs, turn security off, download-and-run code, set up auto-start or remote access, or use phone tools
- **Browsers in remote-control mode**: a browser started with remote debugging or a folder-loaded extension, a trick password stealers use
- **Hidden start-up tricks (Windows)**: the sign-in-screen "sticky keys" backdoor, hidden WMI triggers, extra programs at sign-in, automatic sign-in without a password, browser shortcuts with hidden arguments
- **Device management (MDM)**: Intune, Jamf, Workspace ONE and others; enrolled Macs and installed profiles
- **Risky settings**: firewall off · antivirus off or told to ignore folders · Remote Desktop on · remote sign-ins from other IP addresses · proxies · hosts-file redirects · forced browser policies · hijacked search engine · encoded scripts in scheduled tasks or startup items · programs running from temporary folders
- **Phone-related downloads**: `.mobileconfig` profiles (HIGH), `.ipa` / `.apk` app files

A flag is a **lead, not proof**. Many items are fine if you installed them
yourself (for example Zoom in the firewall rules, or a developer tool you use).

- **What changed**: every run is compared with the previous one, so new programs, extensions, certificates, firewall rules, profiles, paired phones and the like are listed at the top

---

## Run it

**Before you start:** close Edge, Firefox and Chrome. A running browser locks
its history.

### Windows

1. Install Python once (skip this if you have it). Open **Terminal** and run:
   ```
   winget install -e --id Python.Python.3.12
   ```
2. Download this repository (green **Code** button > **Download ZIP**) and unzip it.
3. Open the `computer-scan` folder, right-click **`scan_computer.bat`**, and
   choose **Run as administrator**.

### macOS

1. Give Terminal **Full Disk Access**: *System Settings > Privacy & Security >
   Full Disk Access*, turn on Terminal. Without this, macOS hides Safari data
   and privacy permissions.
2. Run:
   ```bash
   cd computer-scan
   sudo python3 computer_scan.py
   ```

### Linux

```bash
cd computer-scan
sudo python3 computer_scan.py
```

`sudo` / *Run as administrator* is optional, but without it the scan can't
see some things, such as antivirus exclusions, other users' browsers,
firewall details and paired phones. The summary lists anything it couldn't read.

### Add the iPhone to the same report (recommended)

1. **App Privacy Report** (shows every domain the phone's apps contacted):
   on the iPhone, open *Settings > Privacy & Security > App Privacy Report*.
   Turn it on if it's off, use the phone normally for a day, then come back
   and tap the **share** button at the top (on older iOS: **Save App
   Activity**). Send the `.ndjson` file to the computer with AirDrop, email
   or Files.
2. **Spyware scan** (optional): run [`../iphone-scan/scan_iphone.sh`](../iphone-scan/README.md)
   first. It saves results in `~/iphone-scan/scan-<date>/results`.
3. Run the computer scan with both:
   ```bash
   python3 computer_scan.py \
     --app-privacy-report ~/Downloads/App_Privacy_Report.ndjson \
     --mvt-results ~/iphone-scan/scan-<date>/results
   ```
   On Windows: `scan_computer.bat --app-privacy-report "%USERPROFILE%\Downloads\App_Privacy_Report.ndjson"`

---

### Run it again later

Run the same command again in a week or after anything strange happens. The
new report starts with **Changes since the previous scan**: everything that
appeared or disappeared, such as new programs, extensions, firewall rules,
certificates, profiles or paired phones. Use `--compare <older scan folder>`
to compare with a specific scan, or `--no-compare` to skip it.

## Reading the results

Everything goes to `computer-scan/scan-<date>/` in your home folder:

| File | What it is |
|---|---|
| `report.html` | **Everything in one page.** Findings at the top, then every section. Use the search box to search across all of it (history, programs, firewall rules...). |
| `summary.txt` | The findings and a list of everything collected |
| `data/*.csv` | Every table in full (opens in Excel / Numbers), for example `history.csv`, `searches.csv`, `fw_rules.csv`, `connections.csv` |
| `raw/*.txt` | Raw command output (ipconfig, firewall summary, policies...) |

| You see | What to do |
|---|---|
| **HIGH** remote access or stalkerware you didn't install | Don't delete it yet. Disconnect from the internet, write down what you found, and get help (see below). Deleting it can alert whoever installed it and destroys evidence. |
| **HIGH** firewall off / antivirus off by policy / remote sign-ins from an unknown IP | Turn the firewall back on, change your passwords **from a different, trusted device**, and turn off Remote Desktop if you don't use it. |
| **HIGH** developer profile that includes your iPhone, or sign-in-screen backdoor / hidden WMI trigger | Don't delete anything yet; get expert help (below). For the iPhone, also check *Settings > General > VPN & Device Management* for a developer app you don't recognize. |
| **HIGH** `.mobileconfig` download or interception certificate | On the iPhone, check *Settings > General > VPN & Device Management* and remove profiles you don't recognize. Then run the iPhone scan. |
| **REVIEW** items | Check that you recognize each one. Most will be normal. |

**Getting help** (free for people at risk): Access Now Digital Security
Helpline <https://www.accessnow.org/help/>, Amnesty Security Lab
<https://securitylab.amnesty.org/get-help/>. If you think a partner or family
member is monitoring you, a domestic-violence advocate can help you plan
safely before you remove their access (US: The Hotline, 1-800-799-7233).

**Keep the report folder private.** It contains your full browsing and search
history. Delete it when you're done.

**Only scan computers you own or have permission to scan.**
