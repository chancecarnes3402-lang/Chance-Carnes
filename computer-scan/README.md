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
| **Browsers**: Microsoft Edge, Firefox, Chrome, Brave, Opera, Vivaldi (every profile, every user account it can read) | Full browsing history · **every search, including the search terms inside the history** (Google, Bing, DuckDuckGo, YouTube, Yahoo, Amazon and more) · a list of unique search terms with counts · sites visited, one line per site · downloads (with browser warnings) · bookmarks · extensions and how each one was installed · signed-in accounts · sites with saved logins (site and username only) · form/autofill entries · default search engine, homepage, startup pages, proxy · policies forced on the browser |
| **Firewall** | On/off state for each network type, default actions, **every rule** with its program and ports (Windows); application firewall, stealth mode, allowed apps and packet filter (macOS); ufw/nftables/iptables (Linux) |
| **Network** | Live connections and **which program owns each one** · recently looked-up domains (DNS cache) · devices on your network · proxy · VPN · saved Wi-Fi networks (names only) · hosts file · folders shared on the network · remote-access ports that are listening |
| **Software** | Installed programs and Store apps · running programs · services · scheduled tasks · startup items · background items (macOS) · install history |
| **Security settings** | Antivirus status, **exclusions** and detections · trusted root certificates · group policies · Remote Desktop / SSH / Remote Registry · configuration profiles and device management (macOS) · privacy permissions such as Screen Recording, Accessibility and Input Monitoring (macOS) |
| **Accounts** | User accounts · administrators · Remote Desktop sign-ins and where they came from · SSH keys that can log in |
| **Phones** | USB and Bluetooth devices seen (Apple, Samsung, Google and other phone makers are labeled) · **phones paired with this computer** ("Trust This Computer") · iPhone backups on this computer |
| **From the iPhone itself** (optional) | The phone's **App Privacy Report**: every domain each app on the phone contacted, and which apps used the camera, microphone, location, contacts and photos · the spyware-scan results from [`../iphone-scan`](../iphone-scan/README.md) |

**Not collected:** saved passwords, cookies, credit cards, Wi-Fi passwords.

## What it flags

Every finding is labeled **HIGH** (look first), **REVIEW** (make sure you
recognize it) or **INFO** (good to know):

- **Remote-access tools**: AnyDesk, TeamViewer, RustDesk, ScreenConnect, VNC, Chrome Remote Desktop, ngrok and about 50 more
- **Stalkerware, monitoring and keyloggers**: mSpy, FlexiSPY, Hoverwatch, Spyrix, Refog, KidLogger, and many more, on the computer, in the browser history, in the DNS cache, and in the phone's App Privacy Report
- **Traffic interception**: Fiddler, Charles, mitmproxy, Burp, Proxyman, Wireshark, and their **certificates**, which let someone read a phone's traffic if the phone trusts them
- **Phone tools and developer programs**: sideloading (AltStore, Sideloadly), jailbreak tools, phone data extraction (Cellebrite, Elcomsoft, Dr.Fone, Tenorshare, iMyFone), Apple Configurator, adb/platform-tools, apps sideloaded in Windows developer mode, browser extensions loaded in developer mode
- **Device management (MDM)**: Intune, Jamf, Workspace ONE and others; enrolled Macs and installed profiles
- **Risky settings**: firewall off · antivirus off or told to ignore folders · Remote Desktop on · remote sign-ins from other IP addresses · proxies · hosts-file redirects · forced browser policies · hijacked search engine · encoded scripts in scheduled tasks or startup items · programs running from temporary folders
- **Phone-related downloads**: `.mobileconfig` profiles (HIGH), `.ipa` / `.apk` app files

A flag is a **lead, not proof**. Many items are fine if you installed them
yourself (for example Zoom in the firewall rules, or a developer tool you use).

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
