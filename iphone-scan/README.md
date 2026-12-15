# iPhone hidden-threat scan

The strongest ways to find what is hidden on **your own** iPhone: spyware
(Pegasus, Predator and similar), stalkerware, secret device management,
hidden apps, trackers, and people quietly logged in to your account.

> **Important:** iPhones do not allow "antivirus" apps to look inside other
> apps. An App Store app that claims to "scan for viruses" can't do it. The
> real tools below work by analyzing a **backup** or **diagnostic logs** of
> the phone. That is how researchers found every major iPhone spyware case.

---

## The strongest tools, ranked

| Rank | Tool | What it finds | Cost | Needs a computer |
|---|---|---|---|---|
| 1 | **MVT, Mobile Verification Toolkit** (Amnesty International) | Known mercenary spyware: Pegasus, Predator, Reign, and others, from an encrypted backup | Free, open source | Yes (Mac/Linux) |
| 2 | **Expert forensic help** (Amnesty Security Lab, Access Now) | Everything MVT finds, plus new spyware an expert can spot by hand | Free for at-risk people | No |
| 3 | **iVerify** (iVerify Basic app) | Spyware traces in diagnostic logs, jailbreaks, risky settings | Paid app | No |
| 4 | **iMazing "Detect Spyware"** | Same public spyware indicators as MVT, with a point-and-click interface | Free feature | Yes (Mac or **Windows**) |
| 5 | **Apple's built-in checks** (Safety Check, Device Management, and others below) | Stalkerware, shared access, profiles, hidden apps, trackers | Free | No |

Use **#1 (or #4 on Windows)** plus **#5**. Add **#3** if you can't use a
computer. Go to **#2** if anything is flagged or you think you are being
targeted.

---

## 1. Deep scan with MVT (one command)

This folder has a script that does the whole deep scan for you:
[`scan_iphone.sh`](scan_iphone.sh).

It installs MVT, downloads the latest spyware indicators, makes an
**encrypted** backup of the phone over USB (encrypted backups hold far more
evidence), decrypts it on your computer, scans it with every MVT module, and
prints a plain-language summary. Nothing is uploaded anywhere.

### Install the requirements (once)

**macOS**
```bash
brew install python libimobiledevice
```

**Linux (Debian/Ubuntu)**
```bash
sudo apt install python3 python3-venv libimobiledevice-utils usbmuxd
```

### Run it

```bash
cd iphone-scan
chmod +x scan_iphone.sh
./scan_iphone.sh
```

1. Plug the iPhone in with a cable, unlock it, tap **Trust**.
2. If backup encryption is off, the script turns it on and asks you to pick
   a backup password. Remember it.
3. Wait for the backup (can take a while with lots of photos).
4. Type the backup password when asked. The scan runs.
5. Read the **SUMMARY**. When it's done, the script offers to delete the
   decrypted copy of your data.

### Already have a backup? (Finder, iTunes, Apple Devices, iMazing)

```bash
./scan_iphone.sh --backup ~/Library/Application\ Support/MobileSync/Backup/<DEVICE-ID>
```

Windows backups live in `%USERPROFILE%\Apple\MobileSync\Backup\` or
`%APPDATA%\Apple Computer\MobileSync\Backup\`. Run the script in WSL and
point `--backup` at that folder (for example `/mnt/c/Users/<you>/Apple/MobileSync/Backup/<DEVICE-ID>`).
For the strongest scan, tick **Encrypt local backup** before backing up.

### Add the shutdown.log check (catches traces after reboots)

Every reboot, iOS logs processes that were slow to quit. Spyware has been
caught this way because it runs from folders real apps never use.

1. On the iPhone, press and hold **both volume buttons + the side button**
   for about 1 second until it vibrates. Wait about 10 minutes.
2. Go to **Settings > Privacy & Security > Analytics & Improvements >
   Analytics Data**, find the file starting with `sysdiagnose_`, and AirDrop
   or share it to your computer.
3. Run:
   ```bash
   ./scan_iphone.sh --backup <BACKUP-FOLDER> --sysdiagnose ~/Downloads/sysdiagnose_*.tar.gz
   ```
   Or check only the log: `python3 shutdown_log_check.py path/to/shutdown.log`

### Reading the results

| You see | Meaning |
|---|---|
| `CRITICAL` or `HIGH` alerts | Something matched a known spyware indicator. **Don't reset the phone** (that destroys evidence). Contact an expert (section 2). |
| `MEDIUM` / `LOW` | Unusual but often harmless. Look at `alerts.json`. |
| shutdown.log `SUSPICIOUS` | A process ran from a spyware-style location. Keep the sysdiagnose file and get expert review. |
| No alerts | Good sign, but **not a guarantee**: brand-new spyware may not have public indicators yet. Re-run in a few weeks; the script fetches new indicators every time. |

Output files (in `~/iphone-scan/scan-<date>/results/`):
- `alerts.json`, `alerts_timeline.csv`: every alert, with time and module
- `*_detected.json`: the exact records that matched spyware indicators
- `timeline.csv`: a full activity timeline from the phone

### Running MVT by hand (what the script does)

```bash
python3 -m venv ~/mvt && ~/mvt/bin/pip install -U mvt
~/mvt/bin/mvt-ios download-iocs
~/mvt/bin/mvt-ios decrypt-backup -d decrypted/ <BACKUP-FOLDER>   # asks for the password
~/mvt/bin/mvt-ios check-backup -o results/ decrypted/
```
Docs: <https://docs.mvt.re>

---

## 2. Expert help (free for people at risk)

If anything is flagged, or you are a journalist, activist, lawyer, politician,
or someone in a dangerous situation, get a human expert. They can spot spyware
that has no public indicators yet.

- **Amnesty International Security Lab**: <https://securitylab.amnesty.org/get-help/>
- **Access Now Digital Security Helpline** (24/7, many languages): <https://www.accessnow.org/help/>
- **Apple Threat Notifications**: if Apple detects mercenary spyware targeting
  you, it emails and iMessages your Apple Account address and shows a banner
  when you sign in at <https://account.apple.com>. Take these seriously.
- If you are worried about a partner or family member spying on you, a
  domestic-violence advocate can help you plan before you remove their access,
  since removing it can alert them. In the US: The Hotline, 1-800-799-7233.

---

## 3. iVerify (no computer needed)

Install **iVerify Basic** from the App Store. Its threat scan analyzes the
phone's diagnostic data for signs of known spyware and has detected real
Pegasus infections. It also checks for jailbreaks and walks you through
hardening settings. It's the strongest option you can run from the phone alone.

## 4. iMazing "Detect Spyware" (easiest on Windows)

Download iMazing (Mac or Windows) from <https://imazing.com>, connect the phone,
choose **Detect Spyware**. It makes an encrypted backup and checks it against
the same public indicators MVT uses. The spyware check is free.

---

## 5. Built-in checks: what's hidden in plain sight (10 minutes)

Most real-world iPhone spying is not exotic spyware. It's someone with your
Apple Account password, a sneaky profile, or shared access. Check all of these:

- [ ] **Safety Check**: *Settings > Privacy & Security > Safety Check >
      Manage Sharing & Access*. Shows every person and app with access to your
      location, photos, and more, and every device signed in to your account.
      Remove anything you don't recognize.
- [ ] **Hidden device management / profiles**: *Settings > General > VPN &
      Device Management*. On a personal phone this should be **empty**. A
      profile or "Mobile Device Management" you didn't install can monitor
      traffic and control the phone.
- [ ] **Devices on your Apple Account**: *Settings > [your name]*, scroll to
      the device list. Remove anything that isn't yours.
- [ ] **Account security**: *Settings > [your name] > Sign-In & Security*.
      Check the trusted phone numbers and email. Change your Apple Account
      password if anyone else might know it, and keep two-factor on.
- [ ] **Hidden apps**: open the **App Library** (swipe left past your last
      home screen), scroll to the bottom, open the **Hidden** folder.
- [ ] **Location sharing**: *Find My app > People*. Make sure you know
      everyone listed. Also *Settings > Privacy & Security > Location
      Services > Share My Location*.
- [ ] **Trackers (AirTags and others)**: in the *Find My app > Me*, make sure
      **Tracking Notifications** are on. An "item found moving with you" alert
      means a tracker may be on you or your car.
- [ ] **App Privacy Report**: *Settings > Privacy & Security > App Privacy
      Report*. Turn it on, then check back after a day. It shows which apps
      used your camera, mic, location, and which internet domains they contacted.
- [ ] **Keyboards with "Full Access"**: *Settings > General > Keyboard >
      Keyboards*. A third-party keyboard with Full Access can see what you type.
      Remove any you don't trust.
- [ ] **Screen Time / Family Sharing**: *Settings > Screen Time* and
      *Settings > [your name] > Family*. Someone else may be managing your phone.
- [ ] **Automations**: *Shortcuts app > Automation*. Look for automations you
      didn't create (for example, forwarding messages).
- [ ] **Jailbreak signs**: apps named Cydia, Sileo, Zebra, or Filza mean the
      phone was jailbroken, which makes spyware much easier to install.

## 6. Check the computer too, all in one report

Phones are often reached through the computer they're plugged into: a
sideloading tool, a configuration profile downloaded in the browser, or
remote-access software. [`../computer-scan`](../computer-scan/README.md)
collects everything on the computer (browsers, firewall, connections,
programs, paired phones) and can add this scan's results and the iPhone's
App Privacy Report into the same report:

```bash
python3 ../computer-scan/computer_scan.py --mvt-results ~/iphone-scan/scan-<date>/results \
  --app-privacy-report ~/Downloads/App_Privacy_Report.ndjson
```

## 7. Lock it down afterwards

- **Update iOS** right away: *Settings > General > Software Update*. Most
  spyware relies on bugs already fixed in updates.
- **Restart the phone daily.** Many zero-click spyware implants don't survive
  a reboot.
- **Lockdown Mode** if you might be targeted: *Settings > Privacy & Security >
  Lockdown Mode*. It blocks the attack paths spyware has used.
- **Stolen Device Protection**: *Settings > Face ID & Passcode*.
- Use a 6-digit or longer passcode, and never tell it to anyone.

---

**Only scan devices you own or have permission to scan.**
