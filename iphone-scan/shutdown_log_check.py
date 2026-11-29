#!/usr/bin/env python3
"""
shutdown_log_check.py - look for spyware traces in an iPhone shutdown.log.

Every time an iPhone reboots, iOS writes the processes that were slow to
quit into shutdown.log (inside a sysdiagnose archive, at
system_logs.logarchive/Extra/shutdown.log). Kaspersky's GReAT team showed in
2024 that Pegasus, Reign and Predator infections leave entries here for
processes running from places real apps never live, such as
/private/var/db/ and /private/var/tmp/.

This is a heuristic: a SUSPICIOUS line is a lead for an expert, not proof.

Usage: python3 shutdown_log_check.py path/to/shutdown.log
"""

import datetime as dt
import re
import sys

# Places where legitimate iOS and App Store code runs from.
NORMAL_PREFIXES = (
    "/Applications/",
    "/System/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/Developer/",
    "/private/var/containers/Bundle/Application/",
    "/var/containers/Bundle/Application/",
    "/private/preboot/",
)

# Places named in public spyware research as hosting malicious processes.
SUSPICIOUS_PREFIXES = (
    "/private/var/db/",
    "/var/db/",
    "/private/var/tmp/",
    "/var/tmp/",
    "/private/var/root/",
    "/tmp/",
)

CLIENT_RE = re.compile(r"remaining client pid:\s*(\d+)\s*\((.*)\)")
SIGTERM_RE = re.compile(r"SIGTERM:\s*\[(\d+)\]")


def classify(path: str) -> str:
    if path.startswith(SUSPICIOUS_PREFIXES):
        return "SUSPICIOUS"
    if path.startswith(NORMAL_PREFIXES):
        return "ok"
    return "REVIEW"


def main(log_path: str) -> int:
    with open(log_path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()

    findings = []  # (level, path, pid, reboot_time)
    pending = []
    reboots = 0
    for line in lines:
        m = CLIENT_RE.search(line)
        if m:
            pending.append((m.group(2).strip(), m.group(1)))
            continue
        m = SIGTERM_RE.search(line)
        if m:
            reboots += 1
            when = dt.datetime.fromtimestamp(int(m.group(1)), dt.timezone.utc)
            for path, pid in pending:
                level = classify(path)
                if level != "ok":
                    findings.append((level, path, pid, when))
            pending = []
    # Entries after the last SIGTERM line have no timestamp yet.
    for path, pid in pending:
        level = classify(path)
        if level != "ok":
            findings.append((level, path, pid, None))

    print(f"shutdown.log: {reboots} reboots recorded")
    if not findings:
        print("  No processes from unusual locations. Nothing to flag.")
        return 0

    seen = set()
    for level, path, pid, when in sorted(
        findings, key=lambda x: (x[0] != "SUSPICIOUS", x[1])
    ):
        if (level, path) in seen:
            continue
        seen.add((level, path))
        stamp = when.strftime("%Y-%m-%d %H:%M UTC") if when else "unknown time"
        print(f"  [{level}] {path}  (pid {pid}, reboot at {stamp})")

    if any(f[0] == "SUSPICIOUS" for f in findings):
        print(
            "\n  SUSPICIOUS entries match locations used by known spyware. "
            "Keep the sysdiagnose file and ask an expert to review it."
        )
    else:
        print("\n  REVIEW entries are unusual but often harmless. Check the names.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
