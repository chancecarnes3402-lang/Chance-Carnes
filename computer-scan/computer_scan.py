#!/usr/bin/env python3
"""
computer_scan.py - one command that gathers everything on YOUR OWN computer
that can show spying, hidden remote access or phone tampering, and puts it
all in one report.

What it collects, from every user account it can read:
  * Browsers (Microsoft Edge, Firefox, Chrome, Brave, Opera, Vivaldi, Safari):
    full browsing history, every search typed (including the search terms
    inside the history), downloads, bookmarks, extensions, signed-in
    accounts, sites with saved logins (no passwords), form/autofill entries,
    default search engine, homepage, proxy and browser policies.
  * Firewall: on/off state and every rule.
  * Network: live connections and the program behind each one, recently
    looked-up domains (DNS cache), devices on your network, proxy, VPN,
    Wi-Fi networks, hosts file, shared folders, listening remote-access ports.
  * Software: installed programs and apps, running programs, services,
    scheduled tasks, startup items, root certificates, antivirus status,
    antivirus exclusions and detections, remote login settings and history.
  * Phones: USB and Bluetooth devices, phones this computer is paired with
    ("Trust This Computer"), iPhone backups. Optionally the iPhone's own
    App Privacy Report (every domain each app on the phone contacted) and
    the results of ../iphone-scan (MVT).

It also looks for developer programs that connect to phones (Xcode device
records, iPhone provisioning profiles, Android debugging keys, Apple
Configurator), commands typed in terminals, browsers started in remote-control
mode, and hidden start-up tricks. Each run is compared with the previous one,
so you can see what is new.

Then it flags remote-access tools, stalkerware and keyloggers, traffic
interception tools and certificates, phone sideloading / jailbreak / data
extraction tools, device management, developer tools and risky settings.

Anything containing the word "Commander" is left out (change it with
--exclude, or turn it off with --no-exclude).

Nothing leaves this computer. Saved passwords, cookies, credit cards and
Wi-Fi passwords are NOT collected.

Usage:
  python3 computer_scan.py
  python3 computer_scan.py --app-privacy-report App_Privacy_Report.ndjson
  python3 computer_scan.py --mvt-results ~/iphone-scan/scan-<date>/results
  python3 computer_scan.py --out DIR --exclude commander --exclude other
  python3 computer_scan.py --no-exclude

For the most complete scan, close your browsers first and run it as
Administrator (Windows) or with sudo (macOS/Linux).
"""

import argparse
import collections
import csv
import datetime as dt
import html
import json
import os
import platform
import plistlib
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import urllib.parse
import uuid
from pathlib import Path

SYSTEM = platform.system()
WINDOWS = SYSTEM == "Windows"
MAC = SYSTEM == "Darwin"
LINUX = SYSTEM == "Linux"
UTC = dt.timezone.utc

# --------------------------------------------------------------------------
# What to look for
# --------------------------------------------------------------------------

RISK_CATEGORIES = [
    ("HIGH", "Remote access / remote control",
     "It can let someone see or control this computer from somewhere else. "
     "Fine only if you installed it yourself and use it",
     ["teamviewer", "anydesk", "rustdesk", "screenconnect", "connectwise control",
      "splashtop", "logmein", "gotomypc", "goto resolve", "bomgar", "beyondtrust",
      "dameware", "radmin", "supremo", "ammyy", "ultraviewer", "aeroadmin",
      "litemanager", "remote utilities", "rutserv", "rfusclient", "netsupport",
      "meshagent", "meshcentral", "tacticalrmm", "tactical rmm", "ninjarmm",
      "ninjaone", "kaseya", "atera", "n-able", "take control", "zoho assist",
      "action1", "pulseway", "syncro", "simplehelp", "fleetdeck", "dwagent",
      "dwservice", "jump desktop", "nomachine", "parsec", "chrome remote desktop",
      "remoting_host", "tightvnc", "realvnc", "ultravnc", "tigervnc", "winvnc",
      "vncserver", "x11vnc", "ngrok", "getscreen", "iperius remote", "showmypc",
      "remotepc", "anyviewer", "hoptodesk"]),
    ("HIGH", "Monitoring, stalkerware or keylogger",
     "It can record what you type, your screen, your messages or a phone's "
     "location. Fine only if you knowingly use it (for example parental controls)",
     ["spyrix", "refog", "kidlogger", "ardamax", "revealer keylogger", "keylogger",
      "spytech", "spyagent", "realtime-spy", "webwatcher", "flexispy", "mspy",
      "hoverwatch", "teramind", "activtrak", "hubstaff", "veriato", "spector 360",
      "spector pro", "interguard", "work examiner", "staffcop", "kickidler",
      "clever control", "net nanny", "qustodio", "norton family", "safe kids",
      "mobicip", "wolfeye", "pctattletale", "spyzie", "cocospy", "eyezy", "umobix",
      "xnspy", "spyic", "kidsguard", "clevguard", "famisafe", "ikeymonitor",
      "thetruthspy", "highster", "spyera", "mobistealth", "spyhuman", "minspy",
      "spyine", "neatspy", "spyier", "phonsee", "spybubble", "mobile spy",
      "copy9", "phonesheriff", "phone sheriff", "spyfone", "snoopza", "cerberus",
      "life360", "pumpic"]),
    ("HIGH", "Traffic interception",
     "It can read and change internet traffic, including a phone's traffic if "
     "the phone trusts its certificate. Fine only if you installed it yourself",
     ["fiddler", "do_not_trust_fiddlerroot", "charles proxy", "charles.app", "xk72",
      "mitmproxy", "mitmweb", "burp suite", "burpsuite", "portswigger", "proxyman",
      "owasp zap", "zaproxy", "http debugger", "httpdebugger", "httptoolkit",
      "http toolkit", "wireshark", "tshark", "proxifier"]),
    ("REVIEW", "Phone tools: sideloading, jailbreak, data extraction",
     "It can install apps on, copy data from, or change a phone plugged into "
     "this computer",
     ["altserver", "altstore", "sideloadly", "3utools", "imazing", "ifunbox",
      "itools", "cydia", "sileo", "impactor", "apple configurator",
      "libimobiledevice", "ideviceinstaller", "frida", "objection", "checkra1n",
      "palera1n", "unc0ver", "dr.fone", "drfone", "wondershare", "tenorshare",
      "ultdata", "4ukey", "reiboot", "imyfone", "anytrans", "phonerescue",
      "elcomsoft", "oxygen forensic", "cellebrite", "magnet axiom", "belkasoft",
      "platform-tools", "adb.exe", "android debug bridge", "scrcpy", "vysor",
      "airdroid", "trollstore", "appdb", "tutuapp", "iosgods", "panda helper"]),
    ("REVIEW", "Device management (MDM / RMM)",
     "It lets an organization manage, watch and change this device. "
     "Normal on a work or school computer, not on a personal one",
     ["intune", "company portal", "jamf", "workspace one", "airwatch", "maas360",
      "meraki", "mosyle", "kandji", "hexnode", "scalefusion", "manageengine",
      "addigy", "miradore", "filewave", "simplemdm", "absolute software",
      "computrace", "rpcnet", "lojack", "mobileiron", "ivanti", "sophos mobile"]),
    ("INFO", "Developer tools",
     "Normal for programmers. Worth knowing about if you did not install them",
     ["xcode", "android studio", "visual studio", "node.js", "nodejs", "docker",
      "git", "github desktop", "postman", "jdk", "java development kit",
      "intellij", "pycharm", "eclipse", "developer mode"]),
]

RISK = [(lvl, cat, why,
         re.compile(r"(?<![a-z0-9])(" + "|".join(re.escape(w) for w in words)
                    + r")(?![a-z0-9])", re.I))
        for lvl, cat, why, words in RISK_CATEGORIES]

RISK_DOMAINS = {
    "Monitoring / stalkerware site": [
        "mspy.com", "flexispy.com", "hoverwatch.com", "spyzie.com", "spyzie.io",
        "cocospy.com", "eyezy.com", "umobix.com", "xnspy.com", "spyic.com",
        "clevguard.com", "kidsguard.com", "famisafe.wondershare.com",
        "ikeymonitor.com", "thetruthspy.com", "highstermobile.com", "spyera.com",
        "mobistealth.com", "spyhuman.com", "webwatcher.com", "pctattletale.com",
        "spyrix.com", "refog.com", "kidlogger.net", "minspy.com", "spyine.com",
        "neatspy.com", "spyier.com", "phonsee.com", "snoopza.com", "spybubble.com",
        "copy9.com", "pumpic.com", "spyfone.com", "mobile-spy.com", "ardamax.com",
        "realtime-spy.com", "spytech-web.com", "teramind.co", "activtrak.com"],
    "Remote access site": [
        "anydesk.com", "teamviewer.com", "rustdesk.com", "screenconnect.com",
        "splashtop.com", "ammyy.com", "ultraviewer.net", "supremocontrol.com",
        "aeroadmin.com", "getscreen.me", "remotedesktop.google.com", "ngrok.com",
        "ngrok.io", "ngrok-free.app", "logmein.com", "remoteutilities.com",
        "meshcentral.com", "hoptodesk.com", "anyviewer.com", "nomachine.com",
        "dwservice.net"],
    "Phone sideloading / jailbreak / data extraction site": [
        "altstore.io", "sideloadly.io", "3u.com", "3utools.com", "imazing.com",
        "appdb.to", "iosgods.com", "ignition.fun", "usescarlet.com", "checkra.in",
        "palera.in", "unc0ver.dev", "drfone.wondershare.com", "tenorshare.com",
        "imyfone.com", "elcomsoft.com", "cellebrite.com"],
    "Traffic interception site": [
        "charlesproxy.com", "getfiddler.com", "mitmproxy.org", "mitm.it",
        "portswigger.net", "proxyman.io", "httptoolkit.com", "wireshark.org"],
}

KNOWN_SEARCH_HOSTS = ("google.", "bing.com", "duckduckgo.com", "yahoo.", "ecosia.org",
                      "search.brave.com", "startpage.com", "yandex.", "baidu.com",
                      "qwant.com", "naver.com", "seznam.cz", "so.com", "sogou.com",
                      "msn.com", "aol.com", "you.com", "perplexity.ai")

PHONE_VENDORS = {"05AC": "Apple", "18D1": "Google", "04E8": "Samsung",
                 "22B8": "Motorola", "12D1": "Huawei", "2717": "Xiaomi",
                 "2A70": "OnePlus", "0BB4": "HTC", "1004": "LG", "0FCE": "Sony",
                 "2A45": "Meizu", "22D9": "Oppo", "2D95": "Vivo", "1EBF": "Nothing"}

REMOTE_PORTS = {22: "Remote login (SSH)", 3389: "Remote Desktop", 5900: "Screen sharing (VNC)",
                5901: "Screen sharing (VNC)", 5902: "Screen sharing (VNC)",
                3283: "Apple Remote Desktop", 5938: "TeamViewer", 7070: "AnyDesk",
                21116: "RustDesk", 21118: "RustDesk"}

USER_WRITABLE = re.compile(r"[\\/](appdata|temp|tmp|downloads|users[\\/]public|"
                           r"users[\\/]shared|\$recycle\.bin)[\\/]", re.I)
SCRIPT_LAUNCHER = re.compile(r"(powershell|pwsh)(\.exe)?\b.*\s-(e|en|enc|encodedcommand)\s|"
                             r"\bmshta(\.exe)?\b.*https?:|regsvr32.*/i:https?:|"
                             r"frombase64string|downloadstring\(", re.I)

SEV_ORDER = {"HIGH": 0, "REVIEW": 1, "INFO": 2}

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def fmt_time(d):
    try:
        return d.astimezone().strftime("%Y-%m-%d %H:%M:%S") if d else ""
    except (OverflowError, OSError, ValueError):
        return d.strftime("%Y-%m-%d %H:%M:%S UTC")


def _num(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def from_unix(v, scale=1):
    v = _num(v)
    if v <= 0:
        return ""
    try:
        return fmt_time(dt.datetime.fromtimestamp(v / scale, UTC))
    except (OverflowError, OSError, ValueError):
        return ""


def from_webkit(v):
    """Chromium time: microseconds since 1601-01-01."""
    v = _num(v)
    if v <= 0:
        return ""
    try:
        return fmt_time(dt.datetime(1601, 1, 1, tzinfo=UTC) + dt.timedelta(microseconds=v))
    except (OverflowError, ValueError):
        return ""


def from_mac(v):
    """Apple absolute time: seconds since 2001-01-01."""
    try:
        v = float(v)
    except (TypeError, ValueError):
        return ""
    if v <= 0:
        return ""
    try:
        return fmt_time(dt.datetime(2001, 1, 1, tzinfo=UTC) + dt.timedelta(seconds=v))
    except (OverflowError, ValueError):
        return ""


DATE_RX = re.compile(r"^/Date\((-?\d+)\)/$")


def clean(v):
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    if isinstance(v, dict):
        if "DateTime" in v:
            return str(v["DateTime"])
        return json.dumps(v, ensure_ascii=False, default=str)
    if isinstance(v, (list, tuple)):
        if all(not isinstance(x, (dict, list)) for x in v):
            return "; ".join(clean(x) for x in v)
        return json.dumps(v, ensure_ascii=False, default=str)
    s = str(v)
    m = DATE_RX.match(s)
    if m:
        return from_unix(int(m.group(1)), 1000)
    return s


def exists(p):
    try:
        return p.exists()
    except OSError:
        return False


def subdirs(p):
    try:
        return sorted(d for d in p.iterdir() if d.is_dir())
    except OSError:
        return []


def files(p, pattern="*"):
    try:
        return sorted(f for f in p.glob(pattern) if f.is_file())
    except OSError:
        return []


def read_text(p):
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def load_json(p):
    t = read_text(p)
    if t is None:
        return None
    try:
        return json.loads(t)
    except ValueError:
        return None


def deep(d, *keys):
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def host_of(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def domain_category(host):
    host = (host or "").lower().rstrip(".")
    for cat, doms in RISK_DOMAINS.items():
        for d in doms:
            if host == d or host.endswith("." + d):
                return cat, d
    return None, None


def short(s, n=180):
    s = re.sub(r"\s+", " ", str(s)).strip()
    return s if len(s) <= n else s[:n - 1] + "…"


def is_admin():
    try:
        if WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def run(cmd, timeout=180):
    """Run a command; return (stdout, error)."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, timeout=timeout)
    except FileNotFoundError:
        return None, "command not found: " + str(cmd[0])
    except subprocess.TimeoutExpired:
        return None, "timed out"
    except OSError as e:
        return None, str(e)
    enc = "oem" if WINDOWS else "utf-8"
    out = p.stdout.decode(enc, "replace")
    err = p.stderr.decode(enc, "replace").strip()
    if p.returncode != 0 and not out.strip():
        return None, err or "exit code %d" % p.returncode
    return out, err


def ps_rows(script, timeout=300):
    """Run PowerShell and return its objects as a list of dicts."""
    import base64
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        return None, "PowerShell not found"
    full = ("$ErrorActionPreference='SilentlyContinue';"
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
            "$r=@(" + script + ");"
            "if($r.Count){ConvertTo-Json -InputObject $r -Depth 3 -Compress}else{'[]'}")
    enc = base64.b64encode(full.encode("utf-16-le")).decode("ascii")
    try:
        p = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                            "Bypass", "-EncodedCommand", enc],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "timed out"
    except OSError as e:
        return None, str(e)
    out = p.stdout.decode("utf-8", "replace").lstrip("\ufeff").strip()
    return parse_ps_json(out, p.stderr.decode("utf-8", "replace"))


def parse_ps_json(out, err=""):
    if not out:
        return None, short(err) or "no output"
    try:
        data = json.loads(out)
    except ValueError:
        return None, "unreadable output: " + short(out, 120)
    if isinstance(data, dict):
        data = [data]
    return [r if isinstance(r, dict) else {"Value": r} for r in data], None


def parse_reg(text):
    """Parse `reg query /s` output into rows."""
    rows, key = [], None
    rx = re.compile(r"^\s{4}(.+?)\s{4}(REG_[A-Z_]+)(?:\s{4}(.*))?$")
    for line in text.splitlines():
        if line.startswith("HKEY_"):
            key = line.strip()
            continue
        m = rx.match(line.rstrip())
        if m and key:
            rows.append({"Key": key, "Name": m.group(1).strip(), "Type": m.group(2),
                         "Value": (m.group(3) or "").strip()})
    return rows


def read_plist(p):
    try:
        with open(p, "rb") as f:
            return plistlib.load(f)
    except Exception:
        return None


# --------------------------------------------------------------------------
# The report
# --------------------------------------------------------------------------


class Report:
    def __init__(self, out_dir, excludes, html_rows):
        self.out = out_dir
        self.tmp = Path(tempfile.mkdtemp(prefix="computer-scan-"))
        self.tables = {}
        self.texts = {}
        self.flags = []
        self.notes = []
        self.excluded = collections.Counter()
        self.excludes = excludes
        self.ex = (re.compile("|".join(re.escape(e) for e in excludes), re.I)
                   if excludes else None)
        self.html_rows = html_rows

    # -- filtering -----------------------------------------------------
    def _hit(self, values):
        return bool(self.ex) and any(v and self.ex.search(str(v)) for v in values)

    def table(self, key, title, section, rows, scan=False):
        kept = []
        for r in rows:
            r = {str(k): clean(v) for k, v in r.items()}
            if self._hit(r.values()):
                self.excluded[title] += 1
                continue
            kept.append(r)
        t = self.tables.setdefault(key, {"title": title, "section": section,
                                         "rows": [], "scan": scan})
        t["rows"].extend(kept)
        return kept

    def text(self, key, title, section, text):
        if text is None:
            return None
        lines = text.splitlines()
        if self.ex:
            kept = [ln for ln in lines if not self.ex.search(ln)]
            if len(kept) != len(lines):
                self.excluded[title] += len(lines) - len(kept)
            lines = kept
        body = "\n".join(lines).strip()
        t = self.texts.setdefault(key, {"title": title, "section": section, "text": ""})
        t["text"] = (t["text"] + "\n\n" + body).strip()
        return body

    def flag(self, level, category, message):
        if self._hit([message, category]):
            self.excluded["Findings"] += 1
            return
        self.flags.append((level, category, short(message, 400)))

    def note(self, msg):
        self.notes.append(short(msg, 300))

    # -- collection helpers -------------------------------------------
    def cmd(self, key, title, section, args, timeout=180):
        out, err = run(args, timeout)
        if out is None:
            self.note("%s: %s" % (title, err))
            return None
        return self.text(key, title, section, out)

    def ps(self, key, title, section, script, scan=False, timeout=300):
        rows, err = ps_rows(script, timeout)
        if rows is None:
            self.note("%s: %s" % (title, err))
            return []
        return self.table(key, title, section, rows, scan)

    def db(self, path):
        """Open a copy of a (possibly locked) SQLite database."""
        conn = None
        try:
            dst = self.tmp / ("%s-%s" % (uuid.uuid4().hex, path.name))
            shutil.copyfile(str(path), str(dst))
            for suf in ("-wal", "-journal"):
                src = Path(str(path) + suf)
                if exists(src):
                    try:
                        shutil.copyfile(str(src), str(dst) + suf)
                    except OSError:
                        pass
            conn = sqlite3.connect(str(dst))
        except OSError as e:
            try:
                conn = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
            except (sqlite3.Error, ValueError):
                self.note("Could not open %s (%s). Close the browser and run again."
                          % (path, e))
                return None
        conn.row_factory = sqlite3.Row
        conn.text_factory = lambda b: b.decode("utf-8", "replace")
        return conn

    @staticmethod
    def q(conn, *sqls):
        """Run the first query that works (schemas differ between versions)."""
        for sql in sqls:
            try:
                return [dict(r) for r in conn.execute(sql)]
            except sqlite3.Error:
                continue
        return []

    def cleanup(self):
        shutil.rmtree(str(self.tmp), ignore_errors=True)


# --------------------------------------------------------------------------
# Accounts on this computer
# --------------------------------------------------------------------------


def invoking_home():
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and not WINDOWS:
        try:
            import pwd
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except (KeyError, ImportError):
            pass
    return Path.home()


def user_homes():
    seen = []

    def add(p):
        try:
            p = p.resolve()
            if p.is_dir() and p not in seen:
                seen.append(p)
        except OSError:
            pass

    add(invoking_home())
    add(Path.home())
    if WINDOWS:
        base = Path(os.environ.get("SystemDrive", "C:") + "\\Users")
    elif MAC:
        base = Path("/Users")
    else:
        base = Path("/home")
    skip = {"public", "default", "default user", "all users", "shared", "guest",
            "defaultapppool"}
    for d in subdirs(base):
        if d.name.lower() not in skip and not d.name.startswith("."):
            add(d)
    if LINUX:
        add(Path("/root"))
    return seen


# --------------------------------------------------------------------------
# Browsers
# --------------------------------------------------------------------------

SEARCH_RULES = [
    (r"(^|\.)google\.[a-z.]+$", r"^/(search|webhp)?$", ("q",)),
    (r"(^|\.)bing\.com$", r"^/(search|images/search|videos/search)", ("q",)),
    (r"(^|\.)duckduckgo\.com$", None, ("q",)),
    (r"(^|\.)search\.yahoo\.[a-z.]+$", None, ("p",)),
    (r"(^|\.)youtube\.com$", r"^/results", ("search_query",)),
    (r"(^|\.)yandex\.[a-z.]+$", r"search", ("text",)),
    (r"(^|\.)baidu\.com$", r"^/s", ("wd", "word")),
    (r"(^|\.)ecosia\.org$", r"search", ("q",)),
    (r"(^|\.)startpage\.com$", None, ("query", "q")),
    (r"^search\.brave\.com$", None, ("q",)),
    (r"(^|\.)amazon\.[a-z.]+$", r"^/s", ("k", "field-keywords")),
    (r"(^|\.)ebay\.[a-z.]+$", r"^/sch", ("_nkw",)),
    (r"(^|\.)(reddit|tiktok|facebook|instagram|x|twitter|pinterest|linkedin)\.com$",
     r"search", ("q", "keywords", "query")),
    (r"(^|\.)wikipedia\.org$", None, ("search",)),
    (r"(^|\.)msn\.com$", r"search", ("q",)),
    (r"(^|\.)perplexity\.ai$", r"search", ("q",)),
]
SEARCH_RULES = [(re.compile(h, re.I), re.compile(p, re.I) if p else None, params)
                for h, p, params in SEARCH_RULES]


def search_term(url):
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return None, None
    if u.scheme not in ("http", "https"):
        return None, None
    host = (u.hostname or "").lower()
    qs = urllib.parse.parse_qs(u.query + "&" + u.fragment.split("?")[-1]
                               if "q=" in u.fragment else u.query)
    for hrx, prx, params in SEARCH_RULES:
        if hrx.search(host) and (prx is None or prx.search(u.path)):
            for p in params:
                if qs.get(p) and qs[p][0].strip():
                    return host, qs[p][0].strip()
            return None, None
    if "search" in u.path.lower():
        for p in ("q", "query", "search", "term", "keyword", "keywords"):
            if qs.get(p) and qs[p][0].strip():
                return host, qs[p][0].strip()
    return None, None


def firefox_profiles(home):
    if WINDOWS:
        roots = [home / "AppData/Roaming/Mozilla/Firefox/Profiles"]
    elif MAC:
        roots = [home / "Library/Application Support/Firefox/Profiles"]
    else:
        roots = [home / ".mozilla/firefox", home / "snap/firefox/common/.mozilla/firefox",
                 home / ".var/app/org.mozilla.firefox/.mozilla/firefox"]
    for r in roots:
        for d in subdirs(r):
            if exists(d / "places.sqlite"):
                yield d


CHROMIUM = [
    ("Microsoft Edge", "AppData/Local/Microsoft/Edge/User Data",
     "Library/Application Support/Microsoft Edge", ".config/microsoft-edge"),
    ("Chrome", "AppData/Local/Google/Chrome/User Data",
     "Library/Application Support/Google/Chrome", ".config/google-chrome"),
    ("Chromium", "AppData/Local/Chromium/User Data",
     "Library/Application Support/Chromium", ".config/chromium"),
    ("Brave", "AppData/Local/BraveSoftware/Brave-Browser/User Data",
     "Library/Application Support/BraveSoftware/Brave-Browser",
     ".config/BraveSoftware/Brave-Browser"),
    ("Opera", "AppData/Roaming/Opera Software/Opera Stable",
     "Library/Application Support/com.operasoftware.Opera", ".config/opera"),
    ("Opera GX", "AppData/Roaming/Opera Software/Opera GX Stable",
     "Library/Application Support/com.operasoftware.OperaGX", None),
    ("Vivaldi", "AppData/Local/Vivaldi/User Data",
     "Library/Application Support/Vivaldi", ".config/vivaldi"),
]


def chromium_profiles(home):
    for name, win, mac, lin in CHROMIUM:
        rel = win if WINDOWS else mac if MAC else lin
        if not rel:
            continue
        base = home / rel
        if not exists(base):
            continue
        for d in [base] + subdirs(base):
            if exists(d / "History"):
                yield name, d


class Browsers:
    def __init__(self, R):
        self.R = R
        self.history = []
        self.searches = []
        self.downloads = []
        self.bookmarks = []
        self.extensions = []
        self.settings = []
        self.logins = []
        self.forms = []
        self.engines = []
        self.policies = []

    # -- Firefox -------------------------------------------------------
    def firefox(self, home, prof):
        R, br = self.R, "Firefox"
        label = "%s: %s" % (home.name, prof.name)
        conn = R.db(prof / "places.sqlite")
        if conn:
            for h in R.q(conn, "SELECT v.visit_date AS t, p.url, p.title, p.visit_count "
                               "FROM moz_historyvisits v JOIN moz_places p "
                               "ON p.id = v.place_id"):
                self.history.append({"Time": from_unix(h["t"], 1e6), "Browser": br,
                                     "Profile": label, "Title": h["title"],
                                     "URL": h["url"], "Times visited": h["visit_count"]})
            for b in R.q(conn, "SELECT b.dateAdded AS t, b.title, p.url FROM moz_bookmarks b "
                               "JOIN moz_places p ON p.id = b.fk WHERE b.type = 1"):
                self.bookmarks.append({"Added": from_unix(b["t"], 1e6), "Browser": br,
                                       "Profile": label, "Title": b["title"], "URL": b["url"]})
            for d in R.q(conn, "SELECT a.dateAdded AS t, p.url, a.content FROM moz_annos a "
                               "JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id "
                               "JOIN moz_places p ON p.id = a.place_id "
                               "WHERE n.name = 'downloads/destinationFileURI'"):
                target = urllib.parse.unquote(str(d["content"] or "").replace("file://", ""))
                self.downloads.append({"Time": from_unix(d["t"], 1e6), "Browser": br,
                                       "Profile": label, "Saved as": target,
                                       "From URL": d["url"], "Warning": ""})
            conn.close()

        if exists(prof / "formhistory.sqlite"):
            conn = R.db(prof / "formhistory.sqlite")
            if conn:
                for f in R.q(conn, "SELECT fieldname, value, timesUsed, firstUsed, lastUsed "
                                   "FROM moz_formhistory"):
                    if f["fieldname"] == "searchbar-history":
                        self.searches.append({"Time": from_unix(f["lastUsed"], 1e6),
                                              "Browser": br, "Profile": label,
                                              "Search engine": "Firefox search bar",
                                              "Search terms": f["value"], "URL": ""})
                    self.forms.append({"Browser": br, "Profile": label,
                                       "Field": f["fieldname"], "Value": f["value"],
                                       "Times used": f["timesUsed"],
                                       "First used": from_unix(f["firstUsed"], 1e6),
                                       "Last used": from_unix(f["lastUsed"], 1e6)})
                conn.close()

        ext = load_json(prof / "extensions.json") or {}
        sideload = {"app-system-share", "app-system-local", "app-global",
                    "winreg-app-user", "winreg-app-global", "app-system-user"}
        for a in ext.get("addons", []) or []:
            if a.get("type") in ("locale", "dictionary"):
                continue
            name = deep(a, "defaultLocale", "name") or a.get("id")
            loc = a.get("location", "")
            perms = (deep(a, "userPermissions", "permissions") or []) + \
                    (deep(a, "userPermissions", "origins") or [])
            how = {"app-profile": "Installed by user", "app-temporary":
                   "TEMPORARY / developer-loaded", "app-builtin": "Built in",
                   "app-system-defaults": "Built in", "app-system-addons": "Built in"}.get(
                       loc, "Installed by another program (%s)" % loc)
            self.extensions.append({"Browser": br, "Profile": label, "Name": name,
                                    "ID": a.get("id"), "Version": a.get("version"),
                                    "Enabled": a.get("active"), "How installed": how,
                                    "Installed": from_unix(a.get("installDate"), 1000),
                                    "Source": a.get("sourceURI") or "",
                                    "Permissions": "; ".join(map(str, perms))})
            if a.get("type") == "extension" and loc not in ("app-builtin",
                                                           "app-system-defaults",
                                                           "app-system-addons"):
                if loc == "app-temporary":
                    R.flag("REVIEW", "Browser extension",
                           "Firefox (%s): developer-loaded extension '%s'." % (label, name))
                elif loc in sideload:
                    R.flag("REVIEW", "Browser extension",
                           "Firefox (%s): extension '%s' was put there by another program "
                           "(%s), not installed by you from the add-ons site." % (label, name, loc))
                elif a.get("signedState") is not None and a.get("signedState") <= 0:
                    R.flag("REVIEW", "Browser extension",
                           "Firefox (%s): extension '%s' is not signed by Mozilla." % (label, name))

        logins = load_json(prof / "logins.json") or {}
        for lg in logins.get("logins", []) or []:
            self.logins.append({"Browser": br, "Profile": label,
                                "Site": lg.get("hostname"), "Username": "(encrypted)",
                                "Created": from_unix(lg.get("timeCreated"), 1000),
                                "Last used": from_unix(lg.get("timeLastUsed"), 1000),
                                "Times used": lg.get("timesUsed")})

        rx = re.compile(r'user_pref\("([^"]+)",\s*(.*)\);')
        want = re.compile(r"^(network\.proxy\.|network\.trr\.(mode|uri)|browser\.startup\."
                          r"homepage$|security\.enterprise_roots|xpinstall\.signatures|"
                          r"devtools\.debugger\.remote-enabled|devtools\.chrome\.enabled|"
                          r"services\.sync\.username|identity\.fxaccounts\.account|"
                          r"browser\.search\.)")
        prefs = {}
        for fname in ("prefs.js", "user.js"):
            t = read_text(prof / fname)
            if t is None:
                continue
            if fname == "user.js":
                R.flag("REVIEW", "Browser settings",
                       "Firefox (%s) has a user.js file that forces settings every time "
                       "Firefox starts. Programs sometimes use this to hijack the browser."
                       % label)
            for k, v in rx.findall(t):
                if want.search(k):
                    prefs[k] = v.strip().strip('"')
                    self.settings.append({"Browser": br, "Profile": label,
                                          "Setting": "%s (%s)" % (k, fname), "Value": prefs[k]})
        if prefs.get("network.proxy.type") in ("1", "2", "4"):
            R.flag("REVIEW", "Proxy", "Firefox (%s) sends traffic through a proxy: %s" % (
                label, ", ".join("%s=%s" % (k, v) for k, v in prefs.items()
                                 if k.startswith("network.proxy."))))
        if prefs.get("xpinstall.signatures.required") == "false":
            R.flag("REVIEW", "Browser settings",
                   "Firefox (%s) allows unsigned extensions." % label)
        if prefs.get("devtools.debugger.remote-enabled") == "true":
            R.flag("REVIEW", "Browser settings",
                   "Firefox (%s) has remote debugging turned on (a developer setting that "
                   "lets other programs control the browser)." % label)

    # -- Chromium family -----------------------------------------------
    def chromium(self, home, br, prof):
        R = self.R
        prefs = load_json(prof / "Preferences") or {}
        sprefs = load_json(prof / "Secure Preferences") or {}
        pname = deep(prefs, "profile", "name")
        label = "%s: %s" % (home.name, prof.name)
        if pname and pname != prof.name:
            label += " (%s)" % pname

        conn = R.db(prof / "History")
        if conn:
            for h in R.q(conn, "SELECT v.visit_time AS t, u.url, u.title, u.visit_count "
                               "FROM visits v JOIN urls u ON u.id = v.url"):
                self.history.append({"Time": from_webkit(h["t"]), "Browser": br,
                                     "Profile": label, "Title": h["title"], "URL": h["url"],
                                     "Times visited": h["visit_count"]})
            for k in R.q(conn, "SELECT k.term, u.url, u.last_visit_time AS t "
                               "FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id"):
                self.searches.append({"Time": from_webkit(k["t"]), "Browser": br,
                                      "Profile": label, "Search engine": host_of(k["url"]),
                                      "Search terms": k["term"], "URL": k["url"],
                                      "_kw": True})
            danger = {0: "", 1: "Dangerous file", 2: "Dangerous site", 3: "Dangerous content",
                      4: "Possibly dangerous", 5: "Uncommon file", 6: "You overrode a warning",
                      7: "Dangerous host", 8: "Possibly unwanted", 9: "Allowlisted by policy",
                      10: "Scanning", 11: "Unsafe", 12: "Deep scanned"}
            for d in R.q(conn,
                         "SELECT d.start_time AS t, d.target_path, d.tab_url, d.referrer, "
                         "d.total_bytes, d.danger_type, (SELECT c.url FROM downloads_url_chains c "
                         "WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1) AS url "
                         "FROM downloads d",
                         "SELECT start_time AS t, target_path, '' AS tab_url, '' AS referrer, "
                         "total_bytes, danger_type, '' AS url FROM downloads"):
                dtp = _num(d["danger_type"])
                self.downloads.append({"Time": from_webkit(d["t"]), "Browser": br,
                                       "Profile": label, "Saved as": d["target_path"],
                                       "From URL": d["url"] or d["tab_url"],
                                       "Page": d["referrer"], "Size": d["total_bytes"],
                                       "Warning": danger.get(dtp, str(dtp))})
            conn.close()

        if exists(prof / "Login Data"):
            conn = R.db(prof / "Login Data")
            if conn:
                for lg in R.q(conn, "SELECT origin_url, username_value, date_created, "
                                    "date_last_used, times_used FROM logins",
                              "SELECT origin_url, username_value, date_created, "
                                    "0 AS date_last_used, times_used FROM logins"):
                    self.logins.append({"Browser": br, "Profile": label,
                                        "Site": lg["origin_url"],
                                        "Username": lg["username_value"],
                                        "Created": from_webkit(lg["date_created"]),
                                        "Last used": from_webkit(lg["date_last_used"]),
                                        "Times used": lg["times_used"]})
                conn.close()

        if exists(prof / "Web Data"):
            conn = R.db(prof / "Web Data")
            if conn:
                for k in R.q(conn, "SELECT short_name, keyword, url FROM keywords"):
                    self.engines.append({"Browser": br, "Profile": label,
                                         "Name": k["short_name"], "Keyword": k["keyword"],
                                         "URL": k["url"]})
                for f in R.q(conn, "SELECT name, value, count, date_created, date_last_used "
                                   "FROM autofill"):
                    self.forms.append({"Browser": br, "Profile": label, "Field": f["name"],
                                       "Value": f["value"], "Times used": f["count"],
                                       "First used": from_unix(f["date_created"]),
                                       "Last used": from_unix(f["date_last_used"])})
                conn.close()

        # Extensions
        loc_names = {1: "Web store", 2: "Installed by another program",
                     3: "Installed by another program (registry)",
                     4: "UNPACKED / developer mode", 5: "Built in",
                     6: "Installed by another program", 7: "Forced by policy",
                     8: "Loaded from command line (developer)", 9: "Forced by policy",
                     10: "Built in"}
        settings = {}
        for src in (prefs, sprefs):
            for k, v in (deep(src, "extensions", "settings") or {}).items():
                if isinstance(v, dict):
                    settings.setdefault(k, {}).update(v)
        ext_dir = prof / "Extensions"
        ids = set(settings) | {d.name for d in subdirs(ext_dir)}
        for eid in sorted(ids):
            s = settings.get(eid, {})
            loc = s.get("location")
            man = s.get("manifest") or {}
            mdir = None
            if s.get("path") and os.path.isabs(str(s.get("path"))):
                mdir = Path(s["path"])
            else:
                vers = subdirs(ext_dir / eid)
                mdir = vers[-1] if vers else None
            if mdir and not man:
                man = load_json(mdir / "manifest.json") or {}
            name = resolve_msg(man.get("name") or eid, man, mdir)
            perms = (man.get("permissions") or []) + (man.get("host_permissions") or [])
            how = loc_names.get(loc, "Unknown (%s)" % loc if loc is not None else "Unknown")
            self.extensions.append({
                "Browser": br, "Profile": label, "Name": name, "ID": eid,
                "Version": man.get("version", ""),
                "Enabled": "No" if s.get("state") == 0 or s.get("disable_reasons") else "Yes",
                "How installed": how,
                "Installed": from_webkit(s.get("first_install_time") or s.get("install_time")),
                "Source": "Web store" if s.get("from_webstore") else "",
                "Permissions": "; ".join(str(p) for p in perms if not isinstance(p, dict))})
            if loc in (4, 8):
                R.flag("REVIEW", "Browser extension",
                       "%s (%s): extension '%s' was loaded in developer mode from %s. "
                       "Developer-loaded extensions skip the store's checks."
                       % (br, label, name, s.get("path", "a folder")))
            elif loc in (2, 3, 6, 7, 9):
                R.flag("REVIEW", "Browser extension",
                       "%s (%s): extension '%s' was %s, not added by you from the store."
                       % (br, label, name, how.lower()))

        if deep(prefs, "extensions", "ui", "developer_mode"):
            R.flag("REVIEW", "Browser settings",
                   "%s (%s): extension developer mode is ON." % (br, label))

        def setting(name, value):
            if value not in (None, "", [], {}):
                self.settings.append({"Browser": br, "Profile": label, "Setting": name,
                                      "Value": clean(value)})

        for acc in prefs.get("account_info") or []:
            setting("Signed-in account", "%s %s" % (acc.get("email", ""),
                                                   acc.get("full_name", "")))
        setting("Last signed-in user", deep(prefs, "google", "services", "last_username"))
        dsp = deep(prefs, "default_search_provider_data", "template_url_data") or {}
        if dsp:
            setting("Default search engine", "%s %s" % (dsp.get("short_name", ""),
                                                       dsp.get("url", "")))
            h = host_of(str(dsp.get("url", "")).replace("{", "").replace("}", ""))
            if h and not any(k in h for k in KNOWN_SEARCH_HOSTS):
                R.flag("REVIEW", "Browser settings",
                       "%s (%s): the default search engine is an unusual site (%s). Search "
                       "hijackers change this." % (br, label, h))
        setting("Homepage", prefs.get("homepage"))
        setting("Startup pages", deep(prefs, "session", "startup_urls"))
        setting("Download folder", deep(prefs, "download", "default_directory"))
        proxy = prefs.get("proxy")
        if isinstance(proxy, dict) and proxy:
            setting("Proxy", proxy)
            if proxy.get("mode") not in (None, "system", "direct"):
                R.flag("REVIEW", "Proxy", "%s (%s) sends traffic through a proxy: %s"
                       % (br, label, clean(proxy)))

    # -- Safari (macOS) -------------------------------------------------
    def safari(self, home):
        R, br = self.R, "Safari"
        sd = home / "Library/Safari"
        label = home.name
        if exists(sd / "History.db"):
            conn = R.db(sd / "History.db")
            if conn:
                for h in R.q(conn, "SELECT v.visit_time AS t, i.url, v.title, i.visit_count "
                                   "FROM history_visits v JOIN history_items i "
                                   "ON i.id = v.history_item"):
                    self.history.append({"Time": from_mac(h["t"]), "Browser": br,
                                         "Profile": label, "Title": h["title"], "URL": h["url"],
                                         "Times visited": h["visit_count"]})
                conn.close()
        elif MAC and exists(sd):
            R.note("Safari history (%s): give Terminal 'Full Disk Access' in System Settings > "
                   "Privacy & Security to read it." % home.name)
        dl = read_plist(sd / "Downloads.plist") or {}
        for d in dl.get("DownloadHistory", []) or []:
            when = d.get("DownloadEntryDateAddedKey") or d.get("DownloadEntryDateFinishedKey")
            self.downloads.append({"Time": fmt_time(when.replace(tzinfo=UTC))
                                   if isinstance(when, dt.datetime) else "",
                                   "Browser": br, "Profile": label,
                                   "Saved as": d.get("DownloadEntryPath", ""),
                                   "From URL": d.get("DownloadEntryURL", ""),
                                   "Size": d.get("DownloadEntryProgressTotalToLoad", ""),
                                   "Warning": ""})
        bm = read_plist(sd / "Bookmarks.plist") or {}

        def walk(node, folder):
            for c in node.get("Children", []) or []:
                if c.get("WebBookmarkType") == "WebBookmarkTypeLeaf":
                    self.bookmarks.append({"Added": "", "Browser": br, "Profile": label,
                                           "Title": deep(c, "URIDictionary", "title") or folder,
                                           "URL": c.get("URLString", "")})
                else:
                    walk(c, c.get("Title", folder))
        walk(bm, "")

    # -- policies forced on browsers ------------------------------------
    def browser_policies(self):
        R = self.R
        paths = []
        if WINDOWS:
            pf = [os.environ.get("ProgramFiles", r"C:\Program Files"),
                  os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
            ff_dirs = [Path(p) / "Mozilla Firefox" for p in pf]
        elif MAC:
            ff_dirs = [Path("/Applications/Firefox.app/Contents/Resources")]
            paths += files(Path("/Library/Managed Preferences"), "**/*.plist")
        else:
            ff_dirs = [Path("/usr/lib/firefox"), Path("/usr/lib64/firefox"),
                       Path("/opt/firefox"), Path("/usr/lib/firefox-esr")]
            paths.append(Path("/etc/firefox/policies/policies.json"))
            for d in ("/etc/opt/chrome/policies/managed", "/etc/opt/edge/policies/managed",
                      "/etc/chromium/policies/managed", "/etc/brave/policies/managed"):
                paths += files(Path(d), "*.json")
        for d in ff_dirs:
            paths.append(d / "distribution" / "policies.json")
            for cfg in files(d, "*.cfg") + files(d / "defaults" / "pref", "*.js"):
                t = read_text(cfg) or ""
                if cfg.suffix == ".cfg" or "general.config.filename" in t:
                    paths.append(cfg)
        for p in paths:
            if not exists(p):
                continue
            data = read_plist(p) if p.suffix == ".plist" else load_json(p)
            if data is None:
                data = read_text(p) or ""
            if isinstance(data, dict) and "policies" in data:
                data = data["policies"]
            items = data.items() if isinstance(data, dict) else [("(file)", data)]
            for k, v in items:
                self.policies.append({"Source": str(p), "Name": k, "Value": clean(v)})
            R.flag("REVIEW", "Browser or device policy",
                   "Settings are forced by policy file %s (%d setting(s)). On a personal "
                   "computer nothing should be forcing browser settings."
                   % (p, len(list(items))))

    # -- searches inside the history -----------------------------------
    def derive_searches(self):
        seen = set()
        out = []
        for h in self.history:
            eng, term = search_term(h["URL"] or "")
            if term:
                out.append({"Time": h["Time"], "Browser": h["Browser"], "Profile": h["Profile"],
                            "Search engine": eng, "Search terms": term, "URL": h["URL"]})
                seen.add((h["Browser"], h["Profile"], term.lower()))
        for s in self.searches:
            if s.pop("_kw", False) and (s["Browser"], s["Profile"],
                                        str(s["Search terms"]).lower()) in seen:
                continue
            out.append(s)
        out.sort(key=lambda r: r["Time"], reverse=True)
        self.searches = out

    def collect(self):
        R = self.R
        for home in user_homes():
            for prof in firefox_profiles(home):
                self.firefox(home, prof)
            for br, prof in chromium_profiles(home):
                self.chromium(home, br, prof)
            if exists(home / "Library/Safari"):
                self.safari(home)
        self.browser_policies()
        self.derive_searches()
        self.history.sort(key=lambda r: r["Time"], reverse=True)
        self.downloads.sort(key=lambda r: r["Time"], reverse=True)

        hist = R.table("history", "Browsing history (all browsers, newest first)",
                       "Browsers", self.history)
        R.table("searches", "Every search (from search boxes and inside the history)",
                "Searches", self.searches)
        uniq = collections.OrderedDict()
        for s in R.tables["searches"]["rows"]:
            key = s["Search terms"].lower()
            u = uniq.setdefault(key, {"Search terms": s["Search terms"], "Times": 0,
                                      "First": s["Time"], "Last": s["Time"], "Where": set()})
            u["Times"] += 1
            if s["Time"] and (not u["First"] or s["Time"] < u["First"]):
                u["First"] = s["Time"]
            if s["Time"] > u["Last"]:
                u["Last"] = s["Time"]
            u["Where"].add("%s / %s" % (s["Browser"], s["Search engine"]))
        R.table("searches_unique", "Unique search terms (with counts)", "Searches",
                [dict(u, Where="; ".join(sorted(u["Where"]))) for u in uniq.values()])
        searched = collections.OrderedDict()
        for u in uniq.values():
            for level, cat, why, rx in RISK:
                if level == "INFO":
                    continue
                m = rx.search(u["Search terms"])
                if m:
                    searched.setdefault(cat, []).append('"%s" (%s)' % (u["Search terms"],
                                                                     u["Last"]))
        for cat, terms in searched.items():
            R.flag("REVIEW", "Searched for: " + cat,
                   "%d search(es) for this kind of tool: %s. Fine if you were researching it "
                   "(for example to check your phone)." % (len(terms), "; ".join(terms[:6])))

        doms = {}
        for h in hist:
            host = host_of(h["URL"])
            if not host:
                continue
            d = doms.setdefault(host, {"Site": host, "Visits": 0, "First": h["Time"],
                                       "Last": h["Time"], "Browsers": set()})
            d["Visits"] += 1
            if h["Time"] and (not d["First"] or h["Time"] < d["First"]):
                d["First"] = h["Time"]
            if h["Time"] > d["Last"]:
                d["Last"] = h["Time"]
            d["Browsers"].add(h["Browser"])
        R.table("sites", "Sites visited (one line per site)", "Browsers",
                sorted([dict(d, Browsers="; ".join(sorted(d["Browsers"])))
                        for d in doms.values()], key=lambda d: -d["Visits"]))
        for host, d in doms.items():
            cat, _ = domain_category(host)
            if cat:
                R.flag("REVIEW", cat, "%s was visited %d time(s) (first %s, last %s) in %s. "
                       "Someone may have looked up or downloaded this kind of tool."
                       % (host, d["Visits"], d["First"], d["Last"],
                          ", ".join(sorted(d["Browsers"]))))

        dls = R.table("downloads", "Downloads (newest first)", "Browsers", self.downloads)
        for d in dls:
            name = d.get("Saved as", "")
            low = name.lower()
            if low.endswith(".mobileconfig"):
                R.flag("HIGH", "Phone profile download",
                       "A configuration profile was downloaded on %s: %s (from %s). Profiles "
                       "can give someone control of an iPhone's settings or traffic."
                       % (d["Time"], name, d.get("From URL", "")))
            elif low.endswith((".ipa", ".apk")):
                R.flag("REVIEW", "Phone app download",
                       "A phone app file was downloaded on %s: %s (from %s). Apps installed "
                       "this way skip the App Store / Play Store checks."
                       % (d["Time"], name, d.get("From URL", "")))
            if d.get("Warning") and d["Warning"] not in ("Scanning", "Deep scanned"):
                R.flag("REVIEW", "Risky download",
                       "%s: %s (%s, from %s)" % (d["Time"], name, d["Warning"],
                                                 d.get("From URL", "")))
        R.table("bookmarks", "Bookmarks", "Browsers", self.bookmarks)
        R.table("extensions", "Browser extensions and add-ons", "Browsers", self.extensions,
                scan=True)
        R.table("browser_settings", "Browser accounts and settings", "Browsers", self.settings)
        R.table("saved_logins", "Sites with saved logins (no passwords)", "Browsers",
                self.logins)
        R.table("form_history", "Form and autofill entries", "Browsers", self.forms)
        R.table("search_engines", "Search engines set up in browsers", "Browsers", self.engines)
        R.table("browser_policies", "Policies forced on browsers / device", "Browsers",
                self.policies)


def resolve_msg(name, man, mdir):
    if not (isinstance(name, str) and name.startswith("__MSG_") and mdir):
        return name
    key = name[6:-2].lower()
    for loc in (man.get("default_locale"), "en", "en_US"):
        if not loc:
            continue
        msgs = load_json(mdir / "_locales" / loc / "messages.json") or {}
        for k, v in msgs.items():
            if k.lower() == key and isinstance(v, dict):
                return v.get("message", name)
    return name


# --------------------------------------------------------------------------
# Windows
# --------------------------------------------------------------------------


def collect_windows(R):
    S, N, F, P, A, PH = ("Software", "Network", "Firewall", "Security settings",
                         "Accounts", "Phones and devices")
    R.cmd("systeminfo", "System information", S, ["systeminfo"])

    R.ps("programs", "Installed programs", S,
         "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
         "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
         "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | "
         "Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher,"
         "InstallDate,InstallLocation", scan=True)

    appx = R.ps("store_apps", "Store / packaged apps", S,
                "Get-AppxPackage | Select-Object Name,Publisher,Version,InstallLocation,"
                "@{n='SignatureKind';e={[string]$_.SignatureKind}},"
                "@{n='IsDevelopmentMode';e={$_.IsDevelopmentMode}}", scan=True)
    for a in appx:
        if a.get("SignatureKind") in ("Developer", "None") or a.get("IsDevelopmentMode") == "True":
            R.flag("REVIEW", "Developer / sideloaded app",
                   "App '%s' (%s) was installed outside the Store in developer/sideload mode."
                   % (a.get("Name"), a.get("Publisher")))
        if a.get("Name") in ("Microsoft.YourPhone", "Microsoft.CrossDevice"):
            R.flag("INFO", "Phone link", "%s is installed: it can connect this computer to a "
                   "phone (messages, photos, calls)." % a.get("Name"))

    procs = R.ps("processes", "Running programs", S,
                 "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,"
                 "ExecutablePath,CommandLine,@{n='Started';e={if($_.CreationDate)"
                 "{$_.CreationDate.ToString('s')}}}", scan=True)
    for p in procs:
        path = p.get("ExecutablePath", "")
        if re.search(r"\\(temp|users\\public|\$recycle\.bin)\\", path, re.I):
            R.flag("REVIEW", "Program in unusual place",
                   "Running program '%s' is in %s." % (p.get("Name"), path))

    svcs = R.ps("services", "Services", S,
                "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,"
                "PathName,StartName", scan=True)
    for s in svcs:
        if USER_WRITABLE.search(s.get("PathName", "")) or SCRIPT_LAUNCHER.search(
                s.get("PathName", "")):
            R.flag("REVIEW", "Service in unusual place",
                   "Service '%s' runs %s" % (s.get("DisplayName"), s.get("PathName")))

    tasks = R.ps("tasks", "Scheduled tasks", S,
                 "Get-ScheduledTask | ForEach-Object { [pscustomobject]@{Path=$_.TaskPath;"
                 "Name=$_.TaskName;State=[string]$_.State;Author=$_.Author;"
                 "Actions=(($_.Actions | ForEach-Object { ([string]$_.Execute + ' ' + "
                 "[string]$_.Arguments).Trim() }) -join ' | ')} }", scan=True)
    for t in tasks:
        act = t.get("Actions", "")
        if SCRIPT_LAUNCHER.search(act):
            R.flag("HIGH", "Hidden script launcher",
                   "Scheduled task %s%s runs a hidden/encoded script: %s"
                   % (t.get("Path"), t.get("Name"), act))
        elif USER_WRITABLE.search(act) and not t.get("Path", "").startswith("\\Microsoft\\"):
            R.flag("REVIEW", "Scheduled task", "Scheduled task %s%s runs %s"
                   % (t.get("Path"), t.get("Name"), act))

    starts = R.ps("startup", "Startup programs", S,
                  "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User",
                  scan=True)
    for s in starts:
        if SCRIPT_LAUNCHER.search(s.get("Command", "")):
            R.flag("HIGH", "Hidden script launcher", "Startup item '%s' runs %s"
                   % (s.get("Name"), s.get("Command")))
        elif re.search(r"\\(temp|users\\public)\\|\.(vbs|js|bat|cmd|ps1)\b",
                       s.get("Command", ""), re.I):
            R.flag("REVIEW", "Startup item", "Startup item '%s' runs %s"
                   % (s.get("Name"), s.get("Command")))

    # Firewall
    for p in R.ps("fw_profiles", "Firewall on/off by network type", F,
                  "Get-NetFirewallProfile | Select-Object Name,"
                  "@{n='Enabled';e={[string]$_.Enabled}},"
                  "@{n='DefaultInboundAction';e={[string]$_.DefaultInboundAction}},"
                  "@{n='DefaultOutboundAction';e={[string]$_.DefaultOutboundAction}}"):
        if p.get("Enabled") == "False":
            R.flag("HIGH", "Firewall", "Windows Firewall is OFF for %s networks." % p.get("Name"))
        if p.get("DefaultInboundAction") == "Allow":
            R.flag("HIGH", "Firewall", "Windows Firewall ALLOWS all incoming connections on "
                   "%s networks by default." % p.get("Name"))
    R.cmd("fw_text", "Firewall summary (netsh)", F, ["netsh", "advfirewall", "show", "allprofiles"])
    rules = R.ps("fw_rules", "Firewall rules", F,
                 "$a=@{}; Get-NetFirewallApplicationFilter | ForEach-Object {$a[$_.InstanceID]="
                 "$_.Program}; $p=@{}; Get-NetFirewallPortFilter | ForEach-Object "
                 "{$p[$_.InstanceID]=([string]$_.Protocol+' '+[string]$_.LocalPort)}; "
                 "Get-NetFirewallRule | ForEach-Object {[pscustomobject]@{Name=$_.DisplayName;"
                 "Enabled=[string]$_.Enabled;Direction=[string]$_.Direction;"
                 "Action=[string]$_.Action;Profile=[string]$_.Profile;Program=$a[$_.Name];"
                 "Ports=$p[$_.Name];Group=$_.DisplayGroup;Store=[string]$_.PolicyStoreSourceType}}",
                 scan=True, timeout=600)
    for r in rules:
        if (r.get("Enabled") == "True" and r.get("Direction") == "Inbound"
                and r.get("Action") == "Allow" and USER_WRITABLE.search(r.get("Program", ""))):
            R.flag("REVIEW", "Firewall", "Firewall lets '%s' accept incoming connections: %s. "
                   "Fine for apps like Zoom, Teams or Spotify; check anything else."
                   % (r.get("Name"), r.get("Program")))

    # Network
    conns = R.ps("connections", "Live network connections (TCP)", N,
                 "$n=@{}; Get-Process | ForEach-Object { $n[$_.Id]=$(if($_.Path){$_.Path}else"
                 "{$_.ProcessName}) }; Get-NetTCPConnection | Select-Object LocalAddress,"
                 "LocalPort,RemoteAddress,RemotePort,@{n='State';e={[string]$_.State}},"
                 "OwningProcess,@{n='Program';e={$n[[int]$_.OwningProcess]}}", scan=True)
    flag_listening(R, [(r.get("LocalPort"), r.get("Program"), r.get("LocalAddress"))
                       for r in conns if r.get("State") == "Listen"])
    R.ps("udp", "Open network ports (UDP)", N,
         "$n=@{}; Get-Process | ForEach-Object { $n[$_.Id]=$(if($_.Path){$_.Path}else"
         "{$_.ProcessName}) }; Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,"
         "OwningProcess,@{n='Program';e={$n[[int]$_.OwningProcess]}}", scan=True)
    dns = R.ps("dns_cache", "Recently looked-up domains (DNS cache)", N,
               "Get-DnsClientCache | Select-Object Entry,Data,@{n='Type';e={[string]$_.Type}}")
    flag_domains(R, [d.get("Entry") for d in dns], "This computer recently looked up")
    R.ps("neighbors", "Devices on your network (ARP / neighbor table)", N,
         "Get-NetNeighbor -AddressFamily IPv4 | Where-Object { [string]$_.State -ne "
         "'Unreachable' } | Select-Object IPAddress,LinkLayerAddress,"
         "@{n='State';e={[string]$_.State}},InterfaceAlias")
    R.ps("adapters", "Network adapters (including hidden / VPN)", N,
         "Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,"
         "@{n='Status';e={[string]$_.Status}},MacAddress", scan=True)
    R.ps("vpn", "VPN connections", N,
         "@(Get-VpnConnection) + @(Get-VpnConnection -AllUserConnection) | Select-Object Name,"
         "ServerAddress,@{n='Status';e={[string]$_.ConnectionStatus}},"
         "@{n='Type';e={[string]$_.TunnelType}}")
    R.cmd("ipconfig", "IP configuration", N, ["ipconfig", "/all"])
    R.cmd("routes", "Routing table", N, ["route", "print"])
    R.cmd("wifi", "Saved Wi-Fi networks (names only)", N, ["netsh", "wlan", "show", "profiles"])
    winhttp = R.cmd("winhttp_proxy", "System proxy (WinHTTP)", N,
                    ["netsh", "winhttp", "show", "proxy"]) or ""
    if re.search(r"Proxy Server\(s\)\s*:\s*\S", winhttp):
        R.flag("REVIEW", "Proxy", "Windows (WinHTTP) sends traffic through a proxy:\n"
               + short(winhttp))
    for p in R.ps("ie_proxy", "Proxy settings (current user)", N,
                  "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\"
                  "Internet Settings' | Select-Object ProxyEnable,ProxyServer,AutoConfigURL,"
                  "ProxyOverride"):
        if p.get("ProxyEnable") == "1" or p.get("AutoConfigURL"):
            R.flag("REVIEW", "Proxy", "Windows sends web traffic through a proxy: %s %s"
                   % (p.get("ProxyServer", ""), p.get("AutoConfigURL", "")))
    for s in R.ps("shares", "Folders shared on the network", N,
                  "Get-SmbShare | Select-Object Name,Path,Description"):
        if not str(s.get("Name", "")).endswith("$"):
            R.flag("REVIEW", "Shared folder", "Folder shared on the network: %s -> %s"
                   % (s.get("Name"), s.get("Path")))
    hosts_file(R, Path(os.environ.get("SystemRoot", r"C:\Windows"))
               / "System32/drivers/etc/hosts")

    # Security settings
    for d in R.ps("defender", "Microsoft Defender status", P,
                  "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
                  "RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,"
                  "IsTamperProtected,@{n='SignaturesUpdated';e={"
                  "$_.AntivirusSignatureLastUpdated.ToString('s')}}"):
        if d.get("RealTimeProtectionEnabled") == "False":
            R.flag("REVIEW", "Antivirus", "Microsoft Defender real-time protection is OFF. "
                   "Fine only if another antivirus is installed and running.")
        if d.get("IsTamperProtected") == "False":
            R.flag("REVIEW", "Antivirus", "Defender Tamper Protection is OFF, so programs can "
                   "turn the antivirus off.")
    for d in R.ps("defender_exclusions", "Antivirus exclusions (things Defender ignores)", P,
                  "Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,"
                  "ExclusionExtension,ExclusionIpAddress"):
        for kind, val in d.items():
            for v in [x.strip() for x in str(val).split(";") if x.strip()]:
                if v.startswith("N/A"):
                    R.note("Antivirus exclusions are hidden: run as Administrator to see them.")
                    break
                R.flag("REVIEW", "Antivirus exclusion",
                       "Defender is told to ignore %s: %s. Malware adds exclusions to hide."
                       % (kind.replace("Exclusion", "").lower(), v))
    seen = set()
    for t in R.ps("defender_threats", "Threats Defender has found", P,
                  "Get-MpThreat | Select-Object ThreatID,ThreatName,SeverityID,IsActive,"
                  "@{n='Resources';e={$_.Resources -join '; '}}"):
        if t.get("ThreatName") not in seen:
            seen.add(t.get("ThreatName"))
            R.flag("REVIEW", "Antivirus detection", "Defender found %s (active: %s) %s"
                   % (t.get("ThreatName"), t.get("IsActive"), t.get("Resources", "")))
    R.ps("defender_detections", "Defender detection history", P,
         "Get-MpThreatDetection | Select-Object @{n='Time';e={$_.InitialDetectionTime."
         "ToString('s')}},ThreatID,ProcessName,ActionSuccess,"
         "@{n='Resources';e={$_.Resources -join '; '}}")
    R.ps("certs", "Trusted root certificates", P,
         "Get-ChildItem Cert:\\CurrentUser\\Root,Cert:\\LocalMachine\\Root | Select-Object "
         "@{n='Store';e={$_.PSParentPath -replace '.*::',''}},Subject,Issuer,"
         "@{n='Valid from';e={$_.NotBefore.ToString('s')}},"
         "@{n='Valid to';e={$_.NotAfter.ToString('s')}},Thumbprint", scan=True)

    pol_rows = []
    for hive in ("HKLM", "HKCU"):
        out = R.cmd("policies_" + hive, "Group policies (%s)" % hive, P,
                    ["reg", "query", hive + r"\SOFTWARE\Policies", "/s"])
        if out:
            pol_rows += parse_reg(out)
    pol_rows = R.table("policies", "Policies set on this computer", P, pol_rows, scan=True)
    flag_windows_policies(R, pol_rows)

    for r in R.ps("rdp", "Remote Desktop setting", P,
                  "Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server'"
                  " | Select-Object fDenyTSConnections"):
        if r.get("fDenyTSConnections") == "0":
            R.flag("REVIEW", "Remote login", "Remote Desktop is turned ON: other computers "
                   "can log in to this one.")
    for s in R.ps("remote_services", "Remote access services", P,
                  "Get-Service TermService,RemoteRegistry,WinRM,sshd,SessionEnv,RemoteAccess "
                  "| Select-Object Name,DisplayName,@{n='Status';e={[string]$_.Status}},"
                  "@{n='StartType';e={[string]$_.StartType}}"):
        if s.get("Status") == "Running" and s.get("Name") in ("RemoteRegistry", "sshd", "WinRM"):
            R.flag("REVIEW", "Remote login", "%s is running: it lets other computers %s."
                   % (s.get("DisplayName"), {"RemoteRegistry": "read and change this "
                                             "computer's registry",
                                             "sshd": "log in with SSH",
                                             "WinRM": "run commands remotely"}[s["Name"]]))
    logins = R.ps("rdp_logins", "Remote Desktop sign-ins", A,
                  "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-"
                  "LocalSessionManager/Operational';Id=21,22,24,25} -MaxEvents 500 | "
                  "Select-Object @{n='Time';e={$_.TimeCreated.ToString('s')}},Id,"
                  "@{n='Message';e={$_.Message -replace '\\s+',' '}}")
    remote = {}
    for e in logins:
        m = re.search(r"Source Network Address:\s*(\S+)", e.get("Message", ""))
        u = re.search(r"User:\s*(\S+)", e.get("Message", ""))
        if m and m.group(1).upper() not in ("LOCAL", "-", "::1", "127.0.0.1"):
            k = (m.group(1), u.group(1) if u else "?")
            r = remote.setdefault(k, [0, e.get("Time", "")])
            r[0] += 1
            r[1] = max(r[1], e.get("Time", ""))
    for (addr, user), (n, last) in remote.items():
        R.flag("HIGH", "Remote login", "Remote Desktop session(s) from %s as %s: %d event(s), "
               "last %s." % (addr, user, n, last))

    R.ps("users", "User accounts on this computer", A,
         "Get-LocalUser | Select-Object Name,Enabled,Description,"
         "@{n='LastLogon';e={if($_.LastLogon){$_.LastLogon.ToString('s')}}},"
         "@{n='PasswordLastSet';e={if($_.PasswordLastSet){$_.PasswordLastSet.ToString('s')}}}")
    admins = R.ps("admins", "Administrator accounts", A,
                  "Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object Name,"
                  "@{n='Type';e={[string]$_.ObjectClass}},"
                  "@{n='Source';e={[string]$_.PrincipalSource}}")
    if admins:
        R.flag("INFO", "Accounts", "Administrator accounts: "
               + ", ".join(a.get("Name", "") for a in admins))
    ssh_keys(R, [Path(os.environ.get("ProgramData", r"C:\ProgramData"))
                 / "ssh/administrators_authorized_keys"])

    # Phones and devices
    devs = R.ps("devices", "USB, Bluetooth and portable devices (past and present)", PH,
                "Get-PnpDevice | Where-Object { $_.InstanceId -match "
                "'^(USB|USBSTOR|SWD\\\\WPDBUSENUM|BTHENUM|BTHLE|WPD)' } | Select-Object "
                "FriendlyName,@{n='Class';e={[string]$_.Class}},"
                "@{n='Status';e={[string]$_.Status}},Present,InstanceId", scan=True)
    seen = set()
    for d in devs:
        m = re.search(r"VID_([0-9A-F]{4})", d.get("InstanceId", ""), re.I)
        maker = PHONE_VENDORS.get(m.group(1).upper()) if m else None
        if not maker and re.search(r"iphone|ipad|android|galaxy|pixel|phone",
                                   d.get("FriendlyName", ""), re.I):
            maker = "phone"
        d["Phone maker"] = maker or ""
        if maker and d.get("FriendlyName") not in seen:
            seen.add(d.get("FriendlyName"))
            R.flag("INFO", "Phone connected", "%s device has been connected: %s (%s)"
                   % (maker, d.get("FriendlyName"), "connected now" if
                      d.get("Present") == "True" else "seen before"))
    lockdown(R, Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Apple/Lockdown")


def flag_windows_policies(R, rows):
    browsers = {r"\Microsoft\Edge": "Microsoft Edge", r"\Google\Chrome": "Chrome",
                r"\Mozilla\Firefox": "Firefox", "BraveSoftware": "Brave"}
    found = collections.defaultdict(set)
    for r in rows:
        key, name, val = r.get("Key", ""), r.get("Name", ""), r.get("Value", "")
        for frag, br in browsers.items():
            if frag.lower() in key.lower():
                found[br].add(key.split("\\")[-1] if name.isdigit() else name)
        if "windows defender" in key.lower():
            if name in ("DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring",
                        "DisableBehaviorMonitoring", "DisableIOAVProtection",
                        "DisableOnAccessProtection") and val.lower() in ("0x1", "1"):
                R.flag("HIGH", "Antivirus", "A policy turns part of Defender off: %s\\%s = %s"
                       % (key, name, val))
            if "\\exclusions\\" in key.lower():
                R.flag("REVIEW", "Antivirus exclusion", "A policy tells Defender to ignore: %s"
                       % name)
    for br, names in found.items():
        R.flag("REVIEW", "Browser or device policy",
               "%s is managed by policy (%d setting(s), including: %s). On a personal "
               "computer nothing should be forcing browser settings."
               % (br, len(names), ", ".join(sorted(names)[:10])))


# --------------------------------------------------------------------------
# macOS
# --------------------------------------------------------------------------


def collect_mac(R):
    S, N, F, P, A, PH = ("Software", "Network", "Firewall", "Security settings",
                         "Accounts", "Phones and devices")
    R.cmd("sw_vers", "macOS version", S, ["sw_vers"])
    out, err = run(["system_profiler", "-json", "SPApplicationsDataType"], 600)
    if out:
        try:
            apps = json.loads(out).get("SPApplicationsDataType", [])
        except ValueError:
            apps = []
        rows = R.table("apps", "Installed apps", S,
                       [{"Name": a.get("_name"), "Version": a.get("version"),
                         "Path": a.get("path"), "From": a.get("obtained_from"),
                         "Signed by": a.get("signed_by"), "Modified": a.get("lastModified")}
                        for a in apps], scan=True)
        for a in rows:
            if a.get("From") == "unknown" and not a.get("Path", "").startswith("/System/"):
                R.flag("REVIEW", "Unsigned app", "App '%s' at %s is not signed by an identified "
                       "developer." % (a.get("Name"), a.get("Path")))
    else:
        R.note("Installed apps: %s" % err)
    hist = read_plist(Path("/Library/Receipts/InstallHistory.plist")) or []
    R.table("install_history", "Install history", S,
            [{"Date": str(h.get("date", "")), "Name": h.get("displayName"),
              "Version": h.get("displayVersion"), "Installed by": h.get("processName")}
             for h in hist], scan=True)
    brew = shutil.which("brew") or next((b for b in ("/opt/homebrew/bin/brew",
                                                       "/usr/local/bin/brew") if exists(Path(b))),
                                        None)
    if brew and os.geteuid() != 0:
        out, _ = run([brew, "list", "--versions"])
        if out:
            R.table("brew", "Homebrew packages", S,
                    [{"Package": ln.split(" ")[0], "Version": " ".join(ln.split(" ")[1:])}
                     for ln in out.splitlines() if ln.strip()], scan=True)
    procs_ps(R)

    rows = []
    dirs = [Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")]
    dirs += [h / "Library/LaunchAgents" for h in user_homes()]
    for d in dirs:
        for f in files(d, "*.plist"):
            pl = read_plist(f) or {}
            prog = pl.get("Program") or " ".join(map(str, pl.get("ProgramArguments") or []))
            rows.append({"File": str(f), "Label": pl.get("Label"), "Runs": prog,
                         "At login": pl.get("RunAtLoad"), "Keep alive": pl.get("KeepAlive"),
                         "Disabled": pl.get("Disabled")})
    for r in R.table("launch_items", "Background items (LaunchAgents / LaunchDaemons)", S,
                     rows, scan=True):
        if re.search(r"^(/private)?/(tmp|var/tmp)/|/Users/Shared/|/\.[^/]+/", r.get("Runs", "")):
            R.flag("REVIEW", "Background item", "%s runs a program from a hidden or temporary "
                   "folder: %s" % (r.get("File"), r.get("Runs")))
    out, _ = run(["osascript", "-e", 'tell application "System Events" to get the name of '
                  'every login item'])
    if out:
        R.table("login_items", "Login items", S,
                [{"Name": n.strip()} for n in out.split(",") if n.strip()], scan=True)
    if os.geteuid() == 0:
        R.cmd("btm", "Background task management (all login/background items)", S,
              ["sfltool", "dumpbtm"])

    # Profiles / MDM
    enr = R.cmd("mdm", "Device management enrollment", P,
                ["profiles", "status", "-type", "enrollment"]) or ""
    if re.search(r"(MDM enrollment|Enrolled via DEP):\s*Yes", enr, re.I):
        R.flag("REVIEW", "Device management (MDM / RMM)",
               "This Mac is enrolled in device management (MDM): " + short(enr))
    prof = R.cmd("profiles", "Configuration profiles", P,
                 ["profiles", "list", "-all"] if os.geteuid() == 0 else ["profiles", "list"]) or ""
    n = len(re.findall(r"profileIdentifier", prof))
    if n:
        R.flag("REVIEW", "Configuration profile", "%d configuration profile(s) are installed. "
               "Profiles can control settings, VPN, certificates and traffic. Check System "
               "Settings > General > Device Management." % n)

    # Firewall
    fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    st = R.cmd("fw_state", "Application firewall state", F, [fw, "--getglobalstate"]) or ""
    R.cmd("fw_stealth", "Stealth mode", F, [fw, "--getstealthmode"])
    R.cmd("fw_apps", "Apps allowed through the firewall", F, [fw, "--listapps"])
    if "disabled" in st.lower():
        R.flag("INFO", "Firewall", "The macOS firewall is off (the default on Macs). Turn it on "
               "in System Settings > Network > Firewall.")
    R.cmd("pf", "Packet filter rules", F, ["pfctl", "-sr"])

    # Network
    out, err = run(["lsof", "-nP", "-i"])
    if out:
        rows = []
        for ln in out.splitlines()[1:]:
            parts = ln.split(None, 8)
            if len(parts) >= 9:
                rows.append({"Program": parts[0], "PID": parts[1], "User": parts[2],
                             "Protocol": parts[7], "Connection": parts[8]})
        R.table("connections", "Live network connections", N, rows, scan=True)
    else:
        R.note("Live network connections: %s" % err)
    out, _ = run(["netstat", "-an", "-p", "tcp"])
    if out:
        listen = []
        for ln in out.splitlines():
            if "LISTEN" in ln:
                parts = ln.split()
                if len(parts) >= 4:
                    port = parts[3].rsplit(".", 1)[-1]
                    listen.append((port, "", parts[3]))
        flag_listening(R, listen)
    R.cmd("routes", "Routing table", N, ["netstat", "-rn"])
    R.cmd("arp", "Devices on your network (ARP table)", N, ["arp", "-a"])
    px = R.cmd("proxy", "Proxy settings", N, ["scutil", "--proxy"]) or ""
    if re.search(r"(HTTPEnable|HTTPSEnable|ProxyAutoConfigEnable|SOCKSEnable)\s*:\s*1", px):
        R.flag("REVIEW", "Proxy", "macOS sends traffic through a proxy:\n" + short(px, 300))
    R.cmd("dns", "DNS settings", N, ["scutil", "--dns"])
    R.cmd("services", "Network services (Wi-Fi, VPN, ...)", N,
          ["networksetup", "-listallnetworkservices"])
    R.cmd("vpn", "VPN configurations", N, ["scutil", "--nc", "list"])
    R.cmd("wifi", "Preferred Wi-Fi networks", N,
          ["networksetup", "-listpreferredwirelessnetworks", "en0"])
    hosts_file(R, Path("/etc/hosts"))
    R.cmd("sharing", "Sharing services", N, ["sharing", "-l"])

    # Security
    for dom, args in (("admin", ["-d"]), ("user", [])):
        out = R.cmd("trust_" + dom, "Custom certificate trust (%s)" % dom, P,
                    ["security", "dump-trust-settings"] + args) or ""
        n = len(re.findall(r"^Cert \d+:", out, re.M))
        if n:
            R.flag("REVIEW", "Custom trusted certificate",
                   "%d certificate(s) were manually marked as trusted (%s). A trusted "
                   "certificate lets its owner read encrypted traffic: %s"
                   % (n, dom, short(" ".join(re.findall(r"^Cert \d+: (.*)$", out, re.M)))))
    rows = []
    for kc in ["/Library/Keychains/System.keychain"] + [
            str(h / "Library/Keychains/login.keychain-db") for h in user_homes()]:
        out, _ = run(["security", "find-certificate", "-a", kc])
        for lab in re.findall(r'"labl"<blob>="([^"]*)"', out or ""):
            rows.append({"Keychain": kc, "Certificate": lab})
    R.table("certs", "Certificates in keychains", P, rows, scan=True)
    tcc = []
    for db in [Path("/Library/Application Support/com.apple.TCC/TCC.db")] + [
            h / "Library/Application Support/com.apple.TCC/TCC.db" for h in user_homes()]:
        if not exists(db):
            continue
        conn = R.db(db)
        if not conn:
            continue
        for r in R.q(conn, "SELECT service, client, auth_value AS allowed, last_modified "
                           "FROM access",
                     "SELECT service, client, allowed, last_modified FROM access"):
            tcc.append({"Database": str(db), "Permission": str(r["service"]).replace(
                "kTCCService", ""), "App": r["client"], "Allowed": r["allowed"],
                "Changed": from_unix(r["last_modified"])})
        conn.close()
    if not tcc:
        R.note("Privacy permissions (screen recording, accessibility, ...): give Terminal "
               "'Full Disk Access' in System Settings > Privacy & Security to read them.")
    for t in R.table("privacy_permissions", "Privacy permissions given to apps", P, tcc,
                     scan=True):
        if (t["Permission"] in ("ScreenCapture", "Accessibility", "ListenEvent", "PostEvent",
                                "Microphone", "Camera", "SystemPolicyAllFiles")
                and str(t["Allowed"]) in ("2", "1") and not t["App"].startswith("com.apple.")):
            R.flag("INFO" if t["Permission"] in ("Microphone", "Camera") else "REVIEW",
                   "App permission", "'%s' is allowed: %s. Spyware needs Screen Recording, "
                   "Accessibility or Input Monitoring to watch you."
                   % (t["App"], t["Permission"]))

    users = run(["dscl", ".", "list", "/Users"])[0] or ""
    R.table("users", "User accounts", A,
            [{"Name": u} for u in users.split() if not u.startswith("_")])
    R.cmd("admins", "Administrator accounts", A,
          ["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    R.cmd("last", "Recent logins", A, ["last", "-50"])
    ssh_keys(R, [])

    # Phones
    out, _ = run(["system_profiler", "-json", "SPUSBDataType"])
    usb = []

    def walk(items):
        for it in items or []:
            usb.append({"Name": it.get("_name"), "Maker": it.get("manufacturer"),
                        "Vendor ID": it.get("vendor_id"), "Product ID": it.get("product_id")})
            walk(it.get("_items"))
    try:
        walk(json.loads(out or "{}").get("SPUSBDataType"))
    except ValueError:
        pass
    R.table("usb", "USB devices connected now", PH, usb, scan=True)
    R.cmd("bluetooth", "Bluetooth devices", PH, ["system_profiler", "SPBluetoothDataType"])
    lockdown(R, Path("/var/db/lockdown"))


# --------------------------------------------------------------------------
# Linux
# --------------------------------------------------------------------------


def collect_linux(R):
    S, N, F, P, A, PH = ("Software", "Network", "Firewall", "Security settings",
                         "Accounts", "Phones and devices")
    R.text("os", "Operating system", S, read_text(Path("/etc/os-release")))
    R.cmd("uname", "Kernel", S, ["uname", "-a"])
    if shutil.which("dpkg-query"):
        out, _ = run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"])
        R.table("packages", "Installed packages", S,
                [dict(zip(("Package", "Version"), ln.split("\t", 1)))
                 for ln in (out or "").splitlines() if ln], scan=True)
    elif shutil.which("rpm"):
        out, _ = run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\t%{INSTALLTIME:date}\n"])
        R.table("packages", "Installed packages", S,
                [dict(zip(("Package", "Version", "Installed"), ln.split("\t")))
                 for ln in (out or "").splitlines() if ln], scan=True)
    for tool, key, title in (("snap", "snap", "Snap apps"), ("flatpak", "flatpak", "Flatpak apps")):
        if shutil.which(tool):
            out, _ = run([tool, "list"])
            R.table(key, title, S, [{"App": ln} for ln in (out or "").splitlines()[1:] if ln],
                    scan=True)
    procs_ps(R)
    out, _ = run(["systemctl", "list-units", "--type=service", "--all", "--no-pager",
                  "--plain", "--no-legend"])
    R.table("services", "Services", S,
            [dict(zip(("Unit", "Load", "Active", "State", "Description"), ln.split(None, 4)))
             for ln in (out or "").splitlines() if ln.strip()], scan=True)
    R.cmd("timers", "Timers", S, ["systemctl", "list-timers", "--all", "--no-pager"])
    R.cmd("crontab", "Your crontab", S, ["crontab", "-l"])
    cron = []
    for f in [Path("/etc/crontab")] + files(Path("/etc/cron.d")):
        cron.append("# %s\n%s" % (f, read_text(f) or ""))
    R.text("cron", "System cron jobs", S, "\n".join(cron))
    auto = []
    for h in user_homes():
        for f in files(h / ".config/autostart", "*.desktop"):
            ex = re.search(r"^Exec=(.*)$", read_text(f) or "", re.M)
            auto.append({"File": str(f), "Runs": ex.group(1) if ex else ""})
    R.table("startup", "Startup programs", S, auto, scan=True)

    ufw = R.cmd("ufw", "ufw firewall", F, ["ufw", "status", "verbose"]) or ""
    if "inactive" in ufw:
        R.flag("INFO", "Firewall", "The ufw firewall is inactive.")
    R.cmd("nft", "nftables rules", F, ["nft", "list", "ruleset"])
    R.cmd("iptables", "iptables rules", F, ["iptables", "-S"])

    out, err = run(["ss", "-tunap"])
    rows = []
    for ln in (out or "").splitlines()[1:]:
        p = ln.split(None, 6)
        if len(p) >= 6:
            rows.append({"Protocol": p[0], "State": p[1], "Local": p[4], "Remote": p[5],
                         "Program": p[6] if len(p) > 6 else ""})
    rows = R.table("connections", "Live network connections", N, rows, scan=True)
    if out is None:
        R.note("Live network connections: %s" % err)
    flag_listening(R, [(r["Local"].rsplit(":", 1)[-1], r["Program"], r["Local"])
                       for r in rows if r["State"] == "LISTEN"])
    R.cmd("ip_addr", "Network interfaces", N, ["ip", "addr"])
    R.cmd("ip_route", "Routing table", N, ["ip", "route"])
    R.cmd("neighbors", "Devices on your network", N, ["ip", "neigh"])
    R.text("resolv", "DNS settings", N, read_text(Path("/etc/resolv.conf")))
    prox = {k: v for k, v in os.environ.items() if k.lower().endswith("_proxy")}
    if prox:
        R.text("proxy", "Proxy environment variables", N,
               "\n".join("%s=%s" % kv for kv in prox.items()))
        R.flag("REVIEW", "Proxy", "Proxy environment variables are set: %s" % prox)
    hosts_file(R, Path("/etc/hosts"))

    extra = files(Path("/usr/local/share/ca-certificates"), "**/*")
    R.table("certs", "Certificates added by hand", P,
            [{"File": str(f)} for f in extra], scan=True)
    for f in extra:
        R.flag("REVIEW", "Custom trusted certificate", "A certificate was added to the trusted "
               "list by hand: %s. It lets its owner read encrypted traffic." % f)

    users = []
    for ln in (read_text(Path("/etc/passwd")) or "").splitlines():
        p = ln.split(":")
        if len(p) >= 7 and (p[2] == "0" or _num(p[2]) >= 1000) and not re.search(
                r"(nologin|false)$", p[6]):
            users.append({"Name": p[0], "UID": p[2], "Home": p[5], "Shell": p[6]})
    R.table("users", "User accounts", A, users)
    R.cmd("admins", "Administrator groups", A, ["getent", "group", "sudo", "wheel", "admin"])
    R.cmd("last", "Recent logins", A, ["last", "-50"])
    ssh_keys(R, [])

    out, _ = run(["lsusb"])
    rows = []
    for ln in (out or "").splitlines():
        m = re.search(r"ID ([0-9a-f]{4}):([0-9a-f]{4})\s*(.*)", ln, re.I)
        if m:
            maker = PHONE_VENDORS.get(m.group(1).upper(), "")
            rows.append({"Device": m.group(3), "Vendor ID": m.group(1),
                         "Product ID": m.group(2), "Phone maker": maker})
            if maker:
                R.flag("INFO", "Phone connected", "%s device is connected: %s"
                       % (maker, m.group(3)))
    R.table("usb", "USB devices connected now", PH, rows, scan=True)
    R.cmd("bluetooth", "Bluetooth devices", PH, ["bluetoothctl", "devices"])
    lockdown(R, Path("/var/lib/lockdown"))


# --------------------------------------------------------------------------
# Shared pieces
# --------------------------------------------------------------------------


def procs_ps(R):
    out, err = run(["ps", "-axo", "pid=,ppid=,user=,command="] if MAC
                   else ["ps", "-eo", "pid=,ppid=,user=,args="])
    rows = []
    for ln in (out or "").splitlines():
        p = ln.split(None, 3)
        if len(p) == 4:
            rows.append({"PID": p[0], "Parent": p[1], "User": p[2], "Command": p[3]})
    R.table("processes", "Running programs", "Software", rows, scan=True)
    if out is None:
        R.note("Running programs: %s" % err)
    for r in rows:
        if re.search(r"^(/private)?/(tmp|var/tmp|dev/shm)/|/Users/Shared/", r["Command"]):
            R.flag("REVIEW", "Program in unusual place", "Program running from a temporary or "
                   "shared folder: %s" % r["Command"])


def flag_listening(R, items):
    seen = set()
    for port, prog, addr in items:
        port = _num(port)
        if port in REMOTE_PORTS and port not in seen:
            local_only = re.match(r"^(127\.|::1|\[::1\]|localhost)", str(addr or ""))
            if local_only:
                continue
            seen.add(port)
            R.flag("REVIEW", "Remote login", "%s is accepting connections from other devices "
                   "(port %d%s)." % (REMOTE_PORTS[port], port,
                                     ", program %s" % prog if prog else ""))


def flag_domains(R, hosts, verb):
    seen = set()
    for h in hosts:
        cat, d = domain_category(h)
        if cat and d not in seen:
            seen.add(d)
            R.flag("REVIEW", cat, "%s %s." % (verb, h))


def hosts_file(R, path):
    t = read_text(path)
    if t is None:
        return
    rows = []
    for ln in t.splitlines():
        ln = ln.split("#", 1)[0].strip()
        if not ln:
            continue
        p = ln.split()
        rows.append({"Address": p[0], "Names": " ".join(p[1:])})
    rows = R.table("hosts", "Hosts file entries (%s)" % path, "Network", rows)
    odd = [r for r in rows if not re.search(r"^(localhost|ip6-|broadcasthost|"
                                            r"host\.docker\.internal|gateway\.docker\.internal|"
                                            + re.escape(socket.gethostname()) + ")",
                                            r["Names"], re.I)]
    if odd:
        R.flag("REVIEW", "Hosts file", "The hosts file redirects %d name(s): %s. Malware uses "
               "this to send you to fake sites or block security updates."
               % (len(odd), "; ".join("%s -> %s" % (r["Names"], r["Address"]) for r in odd[:8])))


def ssh_keys(R, extra):
    rows = []
    paths = [h / ".ssh/authorized_keys" for h in user_homes()] + extra
    for p in paths:
        for ln in (read_text(p) or "").splitlines():
            if ln.strip() and not ln.startswith("#"):
                parts = ln.split()
                rows.append({"File": str(p), "Key type": parts[0] if parts else "",
                             "Comment (who it belongs to)": " ".join(parts[2:])})
    rows = R.table("ssh_keys", "SSH keys that can log in to this computer", "Accounts", rows)
    if rows:
        R.flag("REVIEW", "Remote login", "%d SSH key(s) can log in to this computer without a "
               "password: %s" % (len(rows), "; ".join(
                   r["Comment (who it belongs to)"] or r["File"] for r in rows[:8])))


def lockdown(R, path):
    """Pairing records: phones/tablets that tapped 'Trust This Computer'."""
    rows = []
    for f in files(path, "*.plist"):
        if f.name == "SystemConfiguration.plist":
            continue
        try:
            mt = fmt_time(dt.datetime.fromtimestamp(f.stat().st_mtime, UTC))
        except OSError:
            mt = ""
        rows.append({"Device ID": f.stem, "Paired / last updated": mt, "File": str(f)})
    if not rows and exists(path):
        R.note("Paired phones (%s): run as Administrator/sudo to list them." % path)
    rows = R.table("paired_phones", "Phones and tablets paired with this computer",
                   "Phones and devices", rows)
    if rows:
        R.flag("INFO", "Phone connected", "%d Apple device(s) trust this computer (they tapped "
               "'Trust'). This computer can back them up and read them while unlocked. "
               "Device IDs: %s" % (len(rows), ", ".join(r["Device ID"][:12] for r in rows)))


def iphone_backups(R):
    rows = []
    for h in user_homes():
        roots = [h / "Library/Application Support/MobileSync/Backup",
                 h / "Apple/MobileSync/Backup",
                 h / "AppData/Roaming/Apple Computer/MobileSync/Backup"]
        for sd in subdirs(h / "iphone-scan"):
            roots.append(sd / "raw-backup")
        for root in roots:
            for b in subdirs(root):
                info = read_plist(b / "Info.plist") or {}
                if not info and not exists(b / "Manifest.plist"):
                    continue
                man = read_plist(b / "Manifest.plist") or {}
                rows.append({"Device ID": info.get("Unique Identifier") or info.get(
                                 "Target Identifier") or b.name,
                             "Device name": info.get("Device Name", ""),
                             "Model": info.get("Product Type", ""),
                             "iOS": info.get("Product Version", ""),
                             "Last backup": str(info.get("Last Backup Date", "")),
                             "Encrypted": man.get("IsEncrypted", ""),
                             "Folder": str(b)})
    R.table("iphone_backups", "iPhone / iPad backups on this computer", "Phones and devices",
            rows)


def app_privacy_report(R, path):
    """iPhone: Settings > Privacy & Security > App Privacy Report > Save App Activity."""
    t = read_text(Path(path))
    if t is None:
        R.note("Could not read App Privacy Report: %s" % path)
        return
    recs = []
    for ln in t.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            recs.append(json.loads(ln))
        except ValueError:
            recs = []
            break
    if not recs:
        try:
            data = json.loads(t)
            for v in (data.values() if isinstance(data, dict) else [data]):
                recs += v if isinstance(v, list) else [v]
        except ValueError:
            R.note("App Privacy Report is not in the expected format: %s" % path)
            return
    net, acc = {}, {}
    for r in recs:
        if not isinstance(r, dict):
            continue
        if r.get("type") == "networkActivity" or "domain" in r:
            k = (r.get("bundleID", ""), r.get("domain", ""))
            n = net.setdefault(k, {"App": k[0], "Domain": k[1],
                                   "Owner": r.get("domainOwner", ""), "Hits": 0,
                                   "First": r.get("firstTimeStamp", r.get("timeStamp", "")),
                                   "Last": r.get("timeStamp", ""),
                                   "Started by": r.get("initiatedType", ""),
                                   "Website": r.get("context", "")})
            n["Hits"] += _num(r.get("hits", 1))
            n["Last"] = max(n["Last"], r.get("timeStamp", ""))
        elif r.get("type") == "access" or "accessor" in r:
            app = deep(r, "accessor", "identifier") or ""
            k = (app, r.get("category", ""))
            a = acc.setdefault(k, {"App": app, "What": k[1], "Times": 0,
                                   "First": r.get("timeStamp", ""), "Last": r.get("timeStamp", "")})
            ts = r.get("timeStamp", "")
            if r.get("kind") in ("intervalBegin", None):
                a["Times"] += 1
            if ts and (not a["First"] or ts < a["First"]):
                a["First"] = ts
            a["Last"] = max(a["Last"], ts)
    sec = "iPhone (from the phone)"
    nrows = R.table("iphone_domains", "Every domain each iPhone app contacted "
                    "(App Privacy Report)", sec,
                    sorted(net.values(), key=lambda x: -x["Hits"]), scan=True)
    R.table("iphone_access", "iPhone apps that used camera, microphone, location, contacts, "
            "photos...", sec, sorted(acc.values(), key=lambda x: (x["App"], x["What"])),
            scan=True)
    seen = set()
    for n in nrows:
        cat, d = domain_category(n["Domain"])
        if cat and (n["App"], d) not in seen:
            seen.add((n["App"], d))
            R.flag("HIGH", cat, "On the iPhone, app %s contacted %s (%s times, last %s)."
                   % (n["App"] or "(unknown)", n["Domain"], n["Hits"], n["Last"]))


def mvt_results(R, path):
    p = Path(path)
    alerts = load_json(p / "alerts.json") if p.is_dir() else load_json(p)
    if alerts is None:
        R.note("No alerts.json found in %s" % path)
        return
    rows = R.table("mvt_alerts", "iPhone spyware scan alerts (MVT)", "iPhone (from the phone)",
                   [{"Level": a.get("level"), "Module": a.get("module"),
                     "Message": a.get("message"), "Time": a.get("event_time", "")}
                    for a in alerts if isinstance(a, dict)])
    for a in rows:
        if a["Level"] in ("CRITICAL", "HIGH"):
            R.flag("HIGH", "iPhone spyware indicator", "%s: %s" % (a["Module"], a["Message"]))
    if p.is_dir():
        for f in files(p, "*_detected.json"):
            R.flag("HIGH", "iPhone spyware indicator", "MVT detections file: %s" % f)


# --------------------------------------------------------------------------
# Developer programs that connect to phones
# --------------------------------------------------------------------------

ACCESSIBILITY_EXES = {"sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe",
                      "displayswitch.exe", "atbroker.exe"}


def read_mobileprovision(p):
    """A .mobileprovision file is a signed plist; pull the plist out."""
    try:
        data = p.read_bytes()
    except OSError:
        return None
    s, e = data.find(b"<?xml"), data.find(b"</plist>")
    if s < 0 or e < 0:
        return None
    try:
        return plistlib.loads(data[s:e + 8])
    except Exception:
        return None


def phone_dev_traces(R):
    """Traces of developer tools that install apps on, debug, or manage phones."""
    sec = "Phones and devices"
    my_ids = {}
    for t in ("iphone_backups", "paired_phones"):
        for r in R.tables.get(t, {}).get("rows", []):
            did = r.get("Device ID", "")
            if did:
                my_ids[did.upper()] = r.get("Device name") or did

    # Android: an adb key means this computer was allowed to debug an Android phone.
    for h in user_homes():
        for f in files(h / ".android", "adbkey*"):
            try:
                made = fmt_time(dt.datetime.fromtimestamp(f.stat().st_mtime, UTC))
            except OSError:
                made = ""
            R.table("adb_keys", "Android debugging (adb) keys", sec,
                    [{"User": h.name, "File": str(f), "Created / changed": made}])
    adb_rows = R.tables.get("adb_keys", {}).get("rows", [])
    if adb_rows:
        R.flag("REVIEW", "Phone tools: sideloading, jailbreak, data extraction",
               "This computer has Android debugging (adb) keys (%s). It has been used to "
               "connect to an Android phone in developer/USB-debugging mode, which can install "
               "apps and copy data. Fine if you did that yourself."
               % ", ".join(r["File"] for r in adb_rows[:4]))
    if shutil.which("adb"):
        out = R.cmd("adb_devices", "Android phones connected for debugging now", sec,
                    ["adb", "devices", "-l"], timeout=30) or ""
        n = len([ln for ln in out.splitlines()[1:] if ln.strip()])
        if n:
            R.flag("REVIEW", "Phone connected", "%d Android phone(s) are connected in USB "
                   "debugging mode right now: %s" % (n, short(out)))

    # Xcode: folders named after the iOS version of every iPhone connected for development.
    rows = []
    for h in user_homes():
        for kind in ("iOS", "watchOS", "tvOS", "visionOS"):
            for d in subdirs(h / "Library/Developer/Xcode" / ("%s DeviceSupport" % kind)):
                try:
                    when = fmt_time(dt.datetime.fromtimestamp(d.stat().st_mtime, UTC))
                except OSError:
                    when = ""
                rows.append({"User": h.name, "Device type": kind, "Model / OS version": d.name,
                             "First connected": when})
    rows = R.table("xcode_devices", "Devices connected to Xcode for development", sec, rows)
    if rows:
        R.flag("REVIEW", "Phone tools: sideloading, jailbreak, data extraction",
               "Xcode (Apple's developer program) has been connected to %d device(s) for "
               "development: %s. Developer-connected iPhones can have apps installed and "
               "debugged from this computer." % (len(rows), "; ".join(
                   r["Model / OS version"] for r in rows[:6])))
    if MAC and exists(Path("/Applications/Xcode.app")):
        R.cmd("devicectl", "Devices paired with Xcode", sec,
              ["xcrun", "devicectl", "list", "devices"], timeout=60)

    # Provisioning profiles: which phones a developer account can install apps on.
    rows = []
    for h in user_homes():
        for d in (h / "Library/MobileDevice/Provisioning Profiles",
                  h / "Library/Developer/Xcode/UserData/Provisioning Profiles",
                  h / "AppData/Roaming/AltServer", h / "AppData/Local/Sideloadly"):
            for f in files(d, "**/*.mobileprovision"):
                pl = read_mobileprovision(f)
                if not pl:
                    continue
                devs = [str(x) for x in pl.get("ProvisionedDevices") or []]
                ents = pl.get("Entitlements") or {}
                rows.append({"User": h.name, "Name": pl.get("Name", ""),
                             "App": pl.get("AppIDName", "") or ents.get(
                                 "application-identifier", ""),
                             "Developer team": "%s (%s)" % (pl.get("TeamName", ""),
                                                            "; ".join(pl.get("TeamIdentifier")
                                                                      or [])),
                             "Created": str(pl.get("CreationDate", "")),
                             "Expires": str(pl.get("ExpirationDate", "")),
                             "All devices (enterprise)": pl.get("ProvisionsAllDevices", False),
                             "Devices": "; ".join(devs), "UUID": pl.get("UUID", ""),
                             "File": str(f)})
    rows = R.table("provisioning", "Developer provisioning profiles (which phones apps can "
                   "be installed on)", sec, rows, scan=True)
    for r in rows:
        mine = [my_ids[d.upper()] for d in r["Devices"].split("; ") if d.upper() in my_ids]
        if mine:
            R.flag("HIGH", "Phone tools: sideloading, jailbreak, data extraction",
                   "Developer profile '%s' (team %s) lets this computer install apps on YOUR "
                   "device(s): %s. If you are not a developer, someone may have installed "
                   "an app on your phone outside the App Store."
                   % (r["Name"], r["Developer team"], ", ".join(mine)))
        elif r["All devices (enterprise)"] == "True":
            R.flag("REVIEW", "Phone tools: sideloading, jailbreak, data extraction",
                   "Enterprise developer profile '%s' (team %s) can install apps on ANY iPhone "
                   "that trusts it." % (r["Name"], r["Developer team"]))
        else:
            R.flag("REVIEW", "Phone tools: sideloading, jailbreak, data extraction",
                   "Developer profile '%s' (team %s) can install apps on %d device(s)."
                   % (r["Name"], r["Developer team"], len([x for x in r["Devices"].split("; ")
                                                           if x])))

    # Apple Configurator: can supervise (fully manage) iPhones.
    for h in user_homes():
        gc = h / "Library/Group Containers/K36BKF7T3D.group.com.apple.configurator"
        if exists(gc):
            R.flag("REVIEW", "Device management (MDM / RMM)",
                   "Apple Configurator has been used by %s. It can supervise iPhones, which "
                   "gives this computer full management of them (%s)." % (h.name, gc))


# --------------------------------------------------------------------------
# Command history (what was typed in terminals)
# --------------------------------------------------------------------------

HISTORY_FILES = [
    (".bash_history", "bash"), (".zsh_history", "zsh"), (".sh_history", "sh"),
    (".local/share/fish/fish_history", "fish"),
    (".local/share/powershell/PSReadLine/ConsoleHost_history.txt", "PowerShell"),
    ("AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
     "PowerShell"),
]

COMMAND_RULES = [
    ("HIGH", "Commands that hide tracks",
     r"wevtutil(\.exe)?\s+cl\b|clear-eventlog|remove-eventlog|\bhistory\s+-c\b|"
     r"unset\s+histfile|rm\s+[^;|&]*_history|vssadmin(\.exe)?\s+delete\s+shadows|"
     r"fsutil\s+usn\s+deletejournal|clear-history"),
    ("HIGH", "Commands that turn security off",
     r"set-mppreference\s+[^;|&]*-disable|(add|set)-mppreference\s+[^;|&]*-exclusion|"
     r"netsh\s+(adv)?firewall\s+set\s+[^;|&]*state\s+off|"
     r"set-netfirewallprofile\s+[^;|&]*-enabled\s+(false|0)|spctl\s+--master-disable|"
     r"csrutil\s+disable|\bufw\s+disable|setenforce\s+0|tccutil\s+reset"),
    ("REVIEW", "Commands that download and run code",
     r"(curl|wget)\s[^|;]*\|\s*(sudo\s+)?(ba|z)?sh\b|\biex\s*[(\$]|invoke-expression|"
     r"downloadstring|-encodedcommand|powershell[^;|&]*\s-enc?\s|frombase64string"),
    ("REVIEW", "Phone / developer tool commands",
     r"\badb\s+(install|shell|pull|push|backup|tcpip|connect|devices|sideload)|"
     r"ideviceinstaller|idevicebackup2|idevicepair|ideviceinfo|mvt-ios|mvt-android|"
     r"\bfrida\b|\bobjection\b|xcrun\s+(devicectl|simctl)|ios-deploy|\bcfgutil\b|"
     r"sideloadly|altserver|\bscrcpy\b"),
    ("REVIEW", "Commands that set up remote access or auto-start",
     r"schtasks(\.exe)?\s+/create|register-scheduledtask|\bsc(\.exe)?\s+create|new-service|"
     r"reg(\.exe)?\s+add\s+\S*\\run\b|crontab\s+-[e ]|launchctl\s+(load|bootstrap)|"
     r"systemctl\s+enable|ssh-copy-id|authorized_keys|new-netfirewallrule|"
     r"netsh\s+advfirewall\s+firewall\s+add|enable-psremoting|fdenytsconnections|"
     r"\bngrok\b|\bnc(at)?\s+[^;|&]*-l"),
]
COMMAND_RULES = [(lvl, label, re.compile(rx, re.I)) for lvl, label, rx in COMMAND_RULES]


def shell_history(R):
    rows = []
    for h in user_homes():
        for rel, shell in HISTORY_FILES:
            t = read_text(h / rel)
            if not t:
                continue
            when = ""
            for n, ln in enumerate(t.splitlines(), 1):
                cmd = ln
                if shell == "zsh":
                    m = re.match(r"^: (\d+):\d+;(.*)$", ln)
                    if m:
                        when, cmd = from_unix(m.group(1)), m.group(2)
                elif shell == "fish":
                    if ln.startswith("- cmd: "):
                        cmd = ln[7:]
                    elif ln.strip().startswith("when:") and rows:
                        rows[-1]["Time"] = from_unix(ln.split(":", 1)[1].strip())
                        continue
                    else:
                        continue
                if cmd.strip():
                    rows.append({"User": h.name, "Shell": shell, "Line": n,
                                 "Time": when if shell == "zsh" else "", "Command": cmd})
    rows = R.table("shell_history", "Commands typed in terminals (bash, zsh, PowerShell...)",
                   "Accounts", rows)
    hits = collections.OrderedDict()
    for r in rows:
        for lvl, label, rx in COMMAND_RULES:
            if rx.search(r["Command"]):
                hits.setdefault((lvl, label, r["User"], r["Shell"]), []).append(r["Command"])
    for (lvl, label, user, shell), cmds in hits.items():
        R.flag(lvl, label, "%s typed %d such command(s) in %s. Fine if you ran them yourself "
               "(for example the iPhone scan). Examples: %s"
               % (user, len(cmds), shell, " || ".join(short(c, 90) for c in cmds[:3])))


def browser_debug_flags(R):
    """Browsers started in remote-control / developer mode (used by password stealers)."""
    rx = re.compile(r"(msedge|chrome|brave|opera|vivaldi|chromium|firefox)[^|]*?"
                    r"(--remote-debugging-port|--remote-debugging-pipe|--load-extension|"
                    r"--remote-allow-origins|-remote-debugging|--start-debugger-server)", re.I)
    seen = set()
    for key in ("processes", "shortcuts"):
        for r in R.tables.get(key, {}).get("rows", []):
            text = " ".join(str(v) for v in r.values())
            m = rx.search(text)
            if m and (m.group(1).lower(), m.group(2).lower()) not in seen:
                seen.add((m.group(1).lower(), m.group(2).lower()))
                if "extension" in m.group(2).lower():
                    what = ("This loads an extension straight from a folder, skipping the "
                            "store's checks. Malicious extensions are installed this way")
                else:
                    what = ("This lets another program control the browser and read its "
                            "pages and cookies. Password stealers do this")
                R.flag("HIGH", "Browser remote control",
                       "%s is set to start with %s (%s). %s. Fine only for developer tools "
                       "you run (Playwright, Selenium...). %s"
                       % (m.group(1), m.group(2), R.tables[key]["title"], what,
                          short(text, 200)))


# --------------------------------------------------------------------------
# Extra persistence / remote-management checks
# --------------------------------------------------------------------------


def windows_extras(R):
    S, P, N = "Software", "Security settings", "Network"
    for r in R.ps("dev_mode", "Windows Developer Mode", P,
                  "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
                  "AppModelUnlock' | Select-Object AllowDevelopmentWithoutDevLicense,"
                  "AllowAllTrustedApps"):
        if r.get("AllowDevelopmentWithoutDevLicense") == "1":
            R.flag("REVIEW", "Developer tools", "Windows Developer Mode is ON: apps can be "
                   "installed from any source without the Store's checks.")
    for r in R.ps("ifeo", "Program hijacks (Image File Execution Options / SilentProcessExit)", P,
                  "$k='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion';"
                  "Get-ChildItem \"$k\\Image File Execution Options\",'HKLM:\\SOFTWARE\\"
                  "WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution "
                  "Options' | ForEach-Object { $p=Get-ItemProperty $_.PSPath; if($p.Debugger)"
                  "{[pscustomobject]@{Program=$_.PSChildName;RunsInstead=$p.Debugger;"
                  "Kind='Debugger'}} }; Get-ChildItem \"$k\\SilentProcessExit\" | "
                  "ForEach-Object { $p=Get-ItemProperty $_.PSPath; if($p.MonitorProcess)"
                  "{[pscustomobject]@{Program=$_.PSChildName;RunsInstead=$p.MonitorProcess;"
                  "Kind='SilentProcessExit'}} }", scan=True):
        prog = r.get("Program", "").lower()
        if prog in ACCESSIBILITY_EXES:
            R.flag("HIGH", "Login-screen backdoor",
                   "%s (an accessibility tool you can open at the sign-in screen) is set to "
                   "run %s instead. This is a known backdoor that opens a system command "
                   "prompt without a password." % (r.get("Program"), r.get("RunsInstead")))
        else:
            R.flag("REVIEW", "Program hijack", "When %s starts, Windows runs %s (%s). Fine for "
                   "tools like Process Explorer replacing Task Manager."
                   % (r.get("Program"), r.get("RunsInstead"), r.get("Kind")))
    for r in R.ps("wmi", "Hidden WMI triggers (event consumers)", P,
                  "Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | "
                  "Select-Object @{n='Type';e={$_.CimClass.CimClassName}},Name,"
                  "CommandLineTemplate,ExecutablePath,ScriptText", scan=True):
        if r.get("Type") in ("CommandLineEventConsumer", "ActiveScriptEventConsumer"):
            R.flag("HIGH", "Hidden WMI trigger",
                   "A hidden WMI trigger '%s' runs %s. Malware uses this to restart itself; a "
                   "few management tools use it too." % (r.get("Name"), short(
                       r.get("CommandLineTemplate") or r.get("ExecutablePath")
                       or r.get("ScriptText"), 200)))
    for r in R.ps("winlogon", "Sign-in settings (Winlogon)", P,
                  "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
                  "Winlogon' | Select-Object Shell,Userinit,AutoAdminLogon,DefaultUserName"):
        shell = r.get("Shell", "").strip().lower()
        uinit = r.get("Userinit", "").strip().lower().rstrip(",")
        if shell and shell not in ("explorer.exe", "c:\\windows\\explorer.exe"):
            R.flag("HIGH", "Sign-in hijack", "Windows starts '%s' instead of the normal desktop "
                   "(explorer.exe) at sign-in." % r.get("Shell"))
        if uinit and uinit not in ("c:\\windows\\system32\\userinit.exe", "userinit.exe"):
            R.flag("HIGH", "Sign-in hijack", "Windows runs extra programs at every sign-in: %s"
                   % r.get("Userinit"))
        if r.get("AutoAdminLogon") == "1":
            R.flag("REVIEW", "Accounts", "Windows signs in automatically as '%s' without a "
                   "password." % r.get("DefaultUserName"))
    R.ps("rdp_outgoing", "Computers this one connected to with Remote Desktop", N,
         "Get-ChildItem 'HKCU:\\Software\\Microsoft\\Terminal Server Client\\Servers' | "
         "ForEach-Object { [pscustomobject]@{Computer=$_.PSChildName;"
         "User=(Get-ItemProperty $_.PSPath).UsernameHint} }")
    wsl = R.ps("wsl", "Linux systems inside Windows (WSL)", S,
               "Get-ChildItem 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss' | "
               "ForEach-Object { $p=Get-ItemProperty $_.PSPath; if($p.DistributionName)"
               "{[pscustomobject]@{Name=$p.DistributionName;Folder=$p.BasePath}} }")
    if wsl:
        R.flag("INFO", "Developer tools", "Linux is installed inside Windows (WSL: %s). Its "
               "programs and history are separate; run this scan inside it too to cover it."
               % ", ".join(w.get("Name", "") for w in wsl))
    for r in R.ps("shortcuts", "Desktop / Start menu / taskbar shortcuts", S,
                  "$sh=New-Object -ComObject WScript.Shell; Get-ChildItem -Path "
                  "\"$env:USERPROFILE\\Desktop\",\"$env:PUBLIC\\Desktop\","
                  "\"$env:APPDATA\\Microsoft\\Windows\\Start Menu\","
                  "\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\","
                  "\"$env:APPDATA\\Microsoft\\Internet Explorer\\Quick Launch\" -Filter *.lnk "
                  "-Recurse | ForEach-Object { $l=$sh.CreateShortcut($_.FullName); "
                  "[pscustomobject]@{Shortcut=$_.FullName;Target=$l.TargetPath;"
                  "Arguments=$l.Arguments} }", scan=True):
        if (re.search(r"msedge|chrome|firefox|brave|opera|vivaldi", r.get("Target", ""), re.I)
                and re.search(r"https?://|\.(js|vbs|bat|ps1)\b", r.get("Arguments", ""), re.I)):
            R.flag("REVIEW", "Browser hijack", "Shortcut %s opens the browser with extra "
                   "arguments: %s" % (r.get("Shortcut"), r.get("Arguments")))


def mac_extras(R):
    S, P = "Software", "Security settings"
    out = R.cmd("sysext", "System extensions (network filters, security, drivers)", P,
                ["systemextensionsctl", "list"]) or ""
    rows, cat = [], ""
    for ln in out.splitlines():
        if ln.startswith("---"):
            cat = ln.strip("- ").replace("com.apple.system_extension.", "")
        elif "\t" in ln and "." in ln:
            rows.append({"Type": cat, "Extension": re.sub(r"\s+", " ", ln).strip()})
    for r in R.table("sysext_rows", "System extensions (one per line)", P, rows, scan=True):
        if (r["Type"] in ("network_extension", "endpoint_security")
                and "activated enabled" in r["Extension"]
                and not re.search(r"\bcom\.apple\.", r["Extension"])):
            R.flag("REVIEW", "System extension", "%s can %s: %s. Fine for VPNs and antivirus "
                   "you installed." % ("A network extension" if r["Type"] ==
                                       "network_extension" else "A security extension",
                                       "see or filter all network traffic" if r["Type"] ==
                                       "network_extension" else "watch everything programs do",
                                       r["Extension"]))
    out, _ = run(["kmutil", "showloaded", "--list-only"], 120)
    R.table("kexts", "Third-party kernel extensions", P,
            [{"Extension": ln.strip()} for ln in (out or "").splitlines()
             if ln.strip() and "com.apple." not in ln and not ln.lstrip().startswith(
                 ("Index", "No variant"))], scan=True)
    R.cmd("crontab", "Your crontab", S, ["crontab", "-l"])
    for p in (Path("/Library/Preferences/com.apple.RemoteManagement.plist"),
              Path("/Library/Preferences/com.apple.RemoteDesktop.plist")):
        if exists(p):
            R.flag("REVIEW", "Remote login", "Apple Remote Desktop / Remote Management has been "
                   "set up on this Mac (%s). It lets someone observe and control the screen."
                   % p.name)
    R.cmd("periodic", "Extra periodic scripts", S, ["ls", "-la", "/usr/local/etc/periodic"])


def linux_extras(R):
    S, P = "Software", "Security settings"
    pre = read_text(Path("/etc/ld.so.preload"))
    if pre and pre.strip():
        R.text("ld_preload", "/etc/ld.so.preload", P, pre)
        R.flag("HIGH", "Hidden library", "/etc/ld.so.preload loads %s into every program. "
               "Rootkits use this to hide." % short(pre))
    rows = []
    for h in user_homes():
        for f in files(h / ".config/systemd/user", "*.service"):
            ex = re.search(r"^ExecStart=(.*)$", read_text(f) or "", re.M)
            rows.append({"File": str(f), "Runs": ex.group(1) if ex else ""})
    R.table("startup", "Startup programs", S, rows, scan=True)


# --------------------------------------------------------------------------
# Compare with the previous scan
# --------------------------------------------------------------------------

COMPARE_KEYS = {
    "programs": ("DisplayName", "Publisher"), "store_apps": ("Name",),
    "services": ("Name", "PathName", "Unit"), "tasks": ("Path", "Name", "Actions"),
    "startup": ("Name", "Command", "File", "Runs"), "fw_rules": ("Name", "Program", "Direction",
                                                                 "Action"),
    "certs": ("Thumbprint", "Certificate", "File"), "extensions": ("Browser", "Profile", "ID"),
    "apps": ("Name", "Path"), "packages": ("Package",), "brew": ("Package",),
    "launch_items": ("File", "Runs"), "login_items": ("Name",),
    "paired_phones": ("Device ID",), "provisioning": ("UUID",), "devices": ("InstanceId",),
    "usb": ("Name", "Device", "Vendor ID", "Product ID"), "users": ("Name",),
    "admins": ("Name",), "ssh_keys": ("File", "Key type", "Comment (who it belongs to)"),
    "policies": ("Key", "Name", "Value"), "browser_policies": ("Source", "Name", "Value"),
    "privacy_permissions": ("Permission", "App"), "hosts": ("Address", "Names"),
    "shares": ("Name", "Path"), "ifeo": ("Program", "RunsInstead"), "wmi": ("Name", "Type"),
    "sysext_rows": ("Extension",), "kexts": ("Extension",), "adb_keys": ("File",),
    "xcode_devices": ("Model / OS version",), "iphone_backups": ("Device ID",),
    "saved_logins": ("Browser", "Site", "Username"),
}
COMPARE_ALERT = {"programs", "store_apps", "services", "tasks", "startup", "fw_rules", "certs",
                 "extensions", "apps", "launch_items", "login_items", "paired_phones",
                 "provisioning", "admins", "ssh_keys", "policies", "browser_policies",
                 "privacy_permissions", "hosts", "shares", "ifeo", "wmi", "sysext_rows",
                 "kexts", "adb_keys", "xcode_devices", "users"}


def find_previous_scan(out):
    parent = out.parent
    prev = [d for d in subdirs(parent) if d.name.startswith("scan-") and d != out
            and d.name < out.name and exists(d / "data")]
    return prev[-1] if prev else None


def describe(r, cols):
    names = [c for c in ("Name", "DisplayName", "Comment (who it belongs to)") if c not in cols]
    return " | ".join(r.get(c, "") for c in names + list(cols) if r.get(c))


def compare_with(R, prev):
    rows = []
    for key, cols in COMPARE_KEYS.items():
        t = R.tables.get(key)
        old_file = prev / "data" / (key + ".csv")
        if not t or not exists(old_file):
            continue
        try:
            with open(old_file, encoding="utf-8-sig", newline="") as f:
                old = list(csv.DictReader(f))
        except (OSError, csv.Error):
            continue

        def ident(r):
            return tuple((r.get(c) or "").strip().lower() for c in cols if c in r)
        old_ids = {ident(r): r for r in old}
        new_ids = {ident(r): r for r in t["rows"]}
        added = [new_ids[k] for k in new_ids if k not in old_ids and any(k)]
        removed = [old_ids[k] for k in old_ids if k not in new_ids and any(k)]
        for change, items in (("NEW", added), ("GONE", removed)):
            for r in items:
                rows.append({"Change": change, "Where": t["title"], "Item": describe(r, cols)})
        if added and key in COMPARE_ALERT:
            R.flag("REVIEW", "New since last scan",
                   "%d new in %s since %s: %s" % (len(added), t["title"], prev.name,
                                                  "; ".join(short(describe(r, cols), 100)
                                                            for r in added[:5])))
    R.table("changes", "Changes since the previous scan (%s)" % prev.name, "Changes", rows)
    return len(rows)


def risk_scan(R):
    hits = {}
    for t in R.tables.values():
        if not t["scan"]:
            continue
        for row in t["rows"]:
            text = " | ".join(str(v) for v in row.values() if v)
            for level, cat, why, rx in RISK:
                for m in rx.finditer(text):
                    k = (cat, m.group(1).lower())
                    h = hits.setdefault(k, {"level": level, "why": why, "tables": [],
                                            "example": text})
                    if t["title"] not in h["tables"]:
                        h["tables"].append(t["title"])
    for (cat, name), h in sorted(hits.items()):
        R.flag(h["level"], cat, "'%s' found in: %s. %s. Example: %s"
               % (name, ", ".join(h["tables"]), h["why"], short(h["example"], 200)))


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

SECTION_ORDER = ["Changes", "Browsers", "Searches", "Firewall", "Network", "Software",
                 "Security settings", "Accounts", "Phones and devices", "iPhone (from the phone)"]

CSS = """
body{font:14px/1.45 -apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#1d1d1f;background:#f6f6f7}
header{background:#1d1d1f;color:#fff;padding:18px 24px}header h1{margin:0 0 4px;font-size:22px}
main{padding:16px 24px;max-width:1600px}h2{margin:28px 0 8px;font-size:18px;border-bottom:1px solid #ddd;padding-bottom:4px}
details{background:#fff;border:1px solid #e2e2e5;border-radius:8px;margin:8px 0;padding:6px 12px}
summary{cursor:pointer;font-weight:600;padding:4px 0}.n{color:#777;font-weight:400}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0}
th,td{border:1px solid #e5e5e5;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word;max-width:520px}
th{background:#f0f0f2;position:sticky;top:0}pre{white-space:pre-wrap;font-size:12px;margin:8px 0}
.HIGH{background:#fde2e1}.REVIEW{background:#fff4d6}.INFO{background:#e8f1fd}
.lvl{font-weight:700;white-space:nowrap}#f{width:100%;max-width:520px;padding:8px;font-size:14px;margin:8px 0;border:1px solid #ccc;border-radius:6px}
.box{background:#fff;border:1px solid #e2e2e5;border-radius:8px;padding:10px 14px;margin:10px 0}
"""

JS = """
const f=document.getElementById('f');let tm;f.addEventListener('input',()=>{clearTimeout(tm);tm=setTimeout(()=>{
const q=f.value.toLowerCase();document.querySelectorAll('tbody tr').forEach(tr=>{tr.style.display=!q||tr.textContent.toLowerCase().includes(q)?'':'none'});
if(q)document.querySelectorAll('details').forEach(d=>d.open=true)},250)});
"""


def esc(s):
    return html.escape(str(s))


def columns(rows):
    cols = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return cols


def write_outputs(R, meta):
    out = R.out
    (out / "data").mkdir(parents=True, exist_ok=True)
    (out / "raw").mkdir(parents=True, exist_ok=True)
    files_written = {}
    for key, t in R.tables.items():
        if not t["rows"]:
            continue
        p = out / "data" / (key + ".csv")
        with open(p, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=columns(t["rows"]), extrasaction="ignore")
            w.writeheader()
            w.writerows(t["rows"])
        files_written[key] = "data/" + p.name
    for key, t in R.texts.items():
        if t["text"]:
            (out / "raw" / (key + ".txt")).write_text(t["text"], encoding="utf-8")
            files_written["t:" + key] = "raw/%s.txt" % key

    flags = sorted(R.flags, key=lambda x: (SEV_ORDER[x[0]], x[1]))
    counts = collections.Counter(f[0] for f in flags)

    # summary.txt
    L = ["COMPUTER SCAN SUMMARY", "=" * 60]
    for k, v in meta.items():
        L.append("%-22s %s" % (k + ":", v))
    if R.excludes:
        n = sum(R.excluded.values())
        L.append("%-22s %d item(s) containing %s were left out, as asked" % (
            "Left out:", n, " / ".join('"%s"' % e for e in R.excludes)))
    L += ["", "FINDINGS  (HIGH %d, REVIEW %d, INFO %d)" % (counts["HIGH"], counts["REVIEW"],
                                                            counts["INFO"]), "-" * 60]
    if not flags:
        L.append("Nothing was flagged.")
    for lvl in ("HIGH", "REVIEW", "INFO"):
        group = [f for f in flags if f[0] == lvl]
        if group:
            L.append("")
            L.append({"HIGH": "HIGH: look at these first",
                      "REVIEW": "REVIEW: check that you recognize these",
                      "INFO": "INFO: good to know"}[lvl])
            for _, cat, msg in group:
                L.append("  - [%s] %s" % (cat, msg))
    L += ["", "WHAT WAS COLLECTED", "-" * 60]
    for sec in SECTION_ORDER:
        items = [(k, t) for k, t in R.tables.items() if t["section"] == sec and t["rows"]]
        items += [("t:" + k, t) for k, t in R.texts.items() if t["section"] == sec and t["text"]]
        if not items:
            continue
        L.append(sec)
        for k, t in items:
            size = "%d rows" % len(t["rows"]) if "rows" in t else "text"
            L.append("  %-62s %-11s %s" % (short(t["title"], 62), size, files_written.get(k, "")))
    if R.notes:
        L += ["", "COULD NOT READ  (close browsers; run as Administrator / sudo; on a Mac give "
              "Terminal Full Disk Access)", "-" * 60]
        L += ["  - " + n for n in dict.fromkeys(R.notes)]
    L += ["", "Open report.html in a web browser to see everything in one place, with a "
          "search box.", "Nothing was uploaded. Keep this folder private: it contains your "
          "browsing history."]
    (out / "summary.txt").write_text("\n".join(L) + "\n", encoding="utf-8")

    # report.html
    H = ["<!DOCTYPE html><html><head><meta charset='utf-8'><title>Computer scan %s</title>"
         "<style>%s</style></head><body><header><h1>Computer scan</h1><div>%s</div></header>"
         "<main>" % (esc(meta.get("Scanned", "")), CSS,
                     " · ".join("%s: %s" % (esc(k), esc(v)) for k, v in meta.items()))]
    H.append("<input id='f' placeholder='Search everything (history, programs, rules...)'>")
    if R.excludes and R.excluded:
        H.append("<div class='box'>Left out because they contain %s: %s</div>" % (
            " / ".join("&ldquo;%s&rdquo;" % esc(e) for e in R.excludes),
            ", ".join("%s (%d)" % (esc(k), v) for k, v in R.excluded.items())))
    H.append("<h2>Findings <span class='n'>HIGH %d · REVIEW %d · INFO %d</span></h2>"
             % (counts["HIGH"], counts["REVIEW"], counts["INFO"]))
    if flags:
        H.append("<table><thead><tr><th>Level</th><th>What</th><th>Details</th></tr></thead><tbody>")
        for lvl, cat, msg in flags:
            H.append("<tr class='%s'><td class='lvl'>%s</td><td>%s</td><td>%s</td></tr>"
                     % (lvl, lvl, esc(cat), esc(msg)))
        H.append("</tbody></table>")
    else:
        H.append("<p>Nothing was flagged.</p>")
    for sec in SECTION_ORDER:
        tabs = [t for t in R.tables.values() if t["section"] == sec and t["rows"]]
        txts = [t for t in R.texts.values() if t["section"] == sec and t["text"]]
        if not tabs and not txts:
            continue
        H.append("<h2>%s</h2>" % esc(sec))
        for t in tabs:
            rows = t["rows"]
            cols = columns(rows)
            more = ""
            if R.html_rows and len(rows) > R.html_rows:
                more = (" (first %d shown here; all of them are in the data folder)"
                        % R.html_rows)
                rows = rows[:R.html_rows]
            H.append("<details><summary>%s <span class='n'>%d%s</span></summary><table><thead>"
                     "<tr>%s</tr></thead><tbody>" % (esc(t["title"]), len(t["rows"]), esc(more),
                                                     "".join("<th>%s</th>" % esc(c) for c in cols)))
            for r in rows:
                H.append("<tr>%s</tr>" % "".join("<td>%s</td>" % esc(r.get(c, "")) for c in cols))
            H.append("</tbody></table></details>")
        for t in txts:
            H.append("<details><summary>%s</summary><pre>%s</pre></details>"
                     % (esc(t["title"]), esc(t["text"])))
    if R.notes:
        H.append("<h2>Could not read</h2><ul>%s</ul>" % "".join(
            "<li>%s</li>" % esc(n) for n in dict.fromkeys(R.notes)))
    H.append("</main><script>%s</script></body></html>" % JS)
    (out / "report.html").write_text("\n".join(H), encoding="utf-8")
    return counts


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def main(argv=None):
    ap = argparse.ArgumentParser(description="Gather everything on your own computer that "
                                 "can show spying or hidden access, into one report.")
    ap.add_argument("--out", help="output folder (default: ~/computer-scan/scan-<date>)")
    ap.add_argument("--exclude", action="append", metavar="WORD",
                    help="leave out anything containing WORD (default: commander)")
    ap.add_argument("--no-exclude", action="store_true", help="do not leave anything out")
    ap.add_argument("--app-privacy-report", metavar="FILE",
                    help="iPhone App Privacy Report (.ndjson) to include")
    ap.add_argument("--mvt-results", metavar="DIR",
                    help="results folder from ../iphone-scan to include")
    ap.add_argument("--compare", metavar="DIR",
                    help="compare with this earlier scan folder (default: the latest earlier "
                    "scan next to this one)")
    ap.add_argument("--no-compare", action="store_true",
                    help="do not compare with the previous scan")
    ap.add_argument("--html-rows", type=int, default=25000,
                    help="max rows per table in report.html (0 = all; CSVs always have all)")
    ap.add_argument("--skip-browsers", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--skip-system", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    excludes = [] if a.no_exclude else (a.exclude or ["commander"])
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(a.out) if a.out else invoking_home() / "computer-scan" / ("scan-" + stamp)
    out.mkdir(parents=True, exist_ok=True)
    if not WINDOWS:
        os.chmod(str(out), 0o700)

    R = Report(out, excludes, a.html_rows)
    admin = is_admin()
    meta = collections.OrderedDict([
        ("Scanned", dt.datetime.now().strftime("%Y-%m-%d %H:%M")),
        ("Computer", socket.gethostname()),
        ("System", "%s %s" % (platform.system(), platform.release())),
        ("Run as admin", "yes" if admin else "no (some items could not be read)"),
    ])

    def step(msg):
        print("[*] " + msg, flush=True)

    try:
        if not a.skip_browsers:
            step("Browsers: history, searches, downloads, extensions, settings...")
            Browsers(R).collect()
        if not a.skip_system:
            step("Firewall, network, programs, security settings, phones (this can take a "
                 "few minutes)...")
            if WINDOWS:
                collect_windows(R)
                windows_extras(R)
            elif MAC:
                collect_mac(R)
                mac_extras(R)
            elif LINUX:
                collect_linux(R)
                linux_extras(R)
            iphone_backups(R)
            step("Developer programs that connect to phones, and terminal command history...")
            phone_dev_traces(R)
            shell_history(R)
            browser_debug_flags(R)
        if a.app_privacy_report:
            step("iPhone App Privacy Report...")
            app_privacy_report(R, a.app_privacy_report)
        if a.mvt_results:
            step("iPhone spyware scan results...")
            mvt_results(R, a.mvt_results)
        step("Looking for remote access, spyware, interception and phone tools...")
        risk_scan(R)
        prev = None
        if a.compare:
            prev = Path(a.compare)
        elif not a.no_compare:
            prev = find_previous_scan(out)
        if prev and exists(prev / "data"):
            n = compare_with(R, prev)
            meta["Compared with"] = "%s (%d change(s))" % (prev.name, n)
        counts = write_outputs(R, meta)
    finally:
        R.cleanup()

    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and not WINDOWS:
        for root, dirs, fs in os.walk(str(out)):
            for n in [root] + [os.path.join(root, x) for x in dirs + fs]:
                try:
                    os.chown(n, int(uid), int(gid))
                except OSError:
                    pass

    print()
    print("Done. HIGH: %d   REVIEW: %d   INFO: %d" % (counts["HIGH"], counts["REVIEW"],
                                                     counts["INFO"]))
    if R.excludes:
        print("Left out %d item(s) containing %s." % (
            sum(R.excluded.values()), " / ".join('"%s"' % e for e in R.excludes)))
    print("Summary: %s" % (out / "summary.txt"))
    print("Everything in one page: %s" % (out / "report.html"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
