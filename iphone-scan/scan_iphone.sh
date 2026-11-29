#!/usr/bin/env bash
#
# scan_iphone.sh - deep scan of your own iPhone for spyware and hidden
# compromise, using MVT (Mobile Verification Toolkit, by Amnesty
# International's Security Lab), the same free, open-source tool that
# researchers use to find Pegasus, Predator and similar spyware.
#
# What it does:
#   1. Installs/updates MVT in a private Python virtual environment.
#   2. Downloads the latest public spyware indicators (IOCs).
#   3. Makes an ENCRYPTED full backup of the iPhone over USB (encrypted
#      backups hold far more forensic data than unencrypted ones), or uses
#      a backup you already made with Finder / iTunes / iMazing.
#   4. Decrypts the backup locally and scans it with every MVT module.
#   5. Optionally checks a sysdiagnose archive's shutdown.log for traces
#      of processes running from unusual locations (a known spyware sign).
#   6. Prints a plain-language summary of the alerts.
#
# Nothing is uploaded anywhere. Everything stays on this computer.
#
# Usage:
#   ./scan_iphone.sh                         # backup over USB, then scan
#   ./scan_iphone.sh --backup PATH           # scan an existing backup folder
#   ./scan_iphone.sh --sysdiagnose FILE      # also check a sysdiagnose .tar.gz
#   ./scan_iphone.sh --workdir DIR           # where to keep backups/results
#   ./scan_iphone.sh --keep-decrypted        # do not offer to delete the
#                                            # decrypted backup at the end
#
# Requirements: macOS or Linux, python3 (3.10+), and for making a new
# backup over USB: libimobiledevice (idevicebackup2, ideviceinfo).
#   macOS:  brew install libimobiledevice
#   Debian/Ubuntu: sudo apt install libimobiledevice-utils usbmuxd
# On Windows, use WSL with the backup made in iTunes/Apple Devices, or use
# iMazing's built-in spyware scan (see README.md).

set -euo pipefail

WORKDIR="${HOME}/iphone-scan"
BACKUP_PATH=""
SYSDIAGNOSE=""
KEEP_DECRYPTED=0

usage() { sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backup)        BACKUP_PATH="${2:?--backup needs a path}"; shift 2 ;;
    --sysdiagnose)   SYSDIAGNOSE="${2:?--sysdiagnose needs a file}"; shift 2 ;;
    --workdir)       WORKDIR="${2:?--workdir needs a path}"; shift 2 ;;
    --keep-decrypted) KEEP_DECRYPTED=1; shift ;;
    -h|--help)       usage 0 ;;
    *) echo "Unknown option: $1" >&2; usage 1 ;;
  esac
done

bold()  { printf '\033[1m%s\033[0m\n' "$*"; }
info()  { printf '\033[36m[*]\033[0m %s\n' "$*"; }
warn()  { printf '\033[33m[!]\033[0m %s\n' "$*"; }
fail()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

STAMP="$(date +%Y%m%d-%H%M%S)"
VENV="${WORKDIR}/venv"
RUN_DIR="${WORKDIR}/scan-${STAMP}"
RESULTS="${RUN_DIR}/results"
DECRYPTED="${RUN_DIR}/decrypted-backup"

umask 077
mkdir -p "${RUN_DIR}" "${RESULTS}"
chmod 700 "${WORKDIR}" "${RUN_DIR}"

# ---------------------------------------------------------------- 1. MVT
command -v python3 >/dev/null || fail "python3 is required."
python3 - <<'PY' || fail "Python 3.10 or newer is required."
import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)
PY

bold "Step 1/5  Installing / updating MVT"
if [[ ! -x "${VENV}/bin/python" ]]; then
  python3 -m venv "${VENV}"
fi
"${VENV}/bin/python" -m pip install --quiet --upgrade pip
"${VENV}/bin/python" -m pip install --quiet --upgrade mvt
MVT="${VENV}/bin/mvt-ios"
info "$("${MVT}" --disable-update-check version 2>/dev/null | grep -Eo 'Version: [0-9.]+' | head -1)"

# ---------------------------------------------------------------- 2. IOCs
bold "Step 2/5  Downloading the latest spyware indicators"
"${MVT}" --disable-update-check download-iocs >/dev/null 2>&1 \
  || warn "Could not download indicators (offline?). Scan will use any already downloaded."
IOC_DIR="$("${VENV}/bin/python" -c 'from mvt.common.indicators import MVT_INDICATORS_FOLDER as d; print(d)' 2>/dev/null || true)"
if [[ -n "${IOC_DIR}" && -d "${IOC_DIR}" ]]; then
  info "$(find "${IOC_DIR}" -name '*.stix2' | wc -l | tr -d ' ') indicator files ready (Pegasus, Predator, and other campaigns)."
fi

# ---------------------------------------------------------------- 3. Backup
bold "Step 3/5  Getting an encrypted backup of the iPhone"
is_encrypted() {
  "${VENV}/bin/python" - "$1" <<'PY'
import plistlib, sys, pathlib
p = pathlib.Path(sys.argv[1]) / "Manifest.plist"
try:
    with open(p, "rb") as f:
        sys.exit(0 if plistlib.load(f).get("IsEncrypted") else 1)
except Exception:
    sys.exit(2)
PY
}

if [[ -z "${BACKUP_PATH}" ]]; then
  for t in idevicebackup2 ideviceinfo; do
    command -v "$t" >/dev/null || fail "'$t' not found. Install libimobiledevice, or make a backup in Finder/iTunes and rerun with --backup PATH."
  done
  info "Connect the iPhone with a cable, unlock it, and tap 'Trust' if asked."
  UDID="$(ideviceinfo -k UniqueDeviceID 2>/dev/null || true)"
  [[ -n "${UDID}" ]] || fail "No iPhone detected. Unlock it, tap 'Trust This Computer', and try again."
  info "Found: $(ideviceinfo -k ProductType 2>/dev/null) running iOS $(ideviceinfo -k ProductVersion 2>/dev/null)"

  ENC_STATE="$(ideviceinfo -q com.apple.mobile.backup -k WillEncrypt 2>/dev/null || true)"
  if [[ "${ENC_STATE}" != "true" ]]; then
    warn "Backup encryption is OFF. Turning it on gives MVT much more data to check."
    warn "Choose a backup password you will remember. Without it the backup cannot be read."
    idevicebackup2 -u "${UDID}" -i encryption on \
      || fail "Could not enable backup encryption."
    info "The iPhone may ask for its passcode to confirm. Enter it on the phone."
  else
    info "Backup encryption is already on (you will need that password)."
  fi

  RAW="${RUN_DIR}/raw-backup"
  mkdir -p "${RAW}"
  info "Backing up. This can take a long time on phones with lots of photos. Keep it unlocked and plugged in."
  idevicebackup2 -u "${UDID}" backup --full "${RAW}" \
    || fail "Backup failed. Unlock the phone and try again."
  BACKUP_PATH="${RAW}/${UDID}"
fi

[[ -f "${BACKUP_PATH}/Manifest.plist" || -f "${BACKUP_PATH}/Manifest.db" ]] \
  || fail "'${BACKUP_PATH}' does not look like an iPhone backup folder (no Manifest.plist)."

# ---------------------------------------------------------------- 4. Scan
bold "Step 4/5  Decrypting and scanning"
SCAN_TARGET="${BACKUP_PATH}"
set +e; is_encrypted "${BACKUP_PATH}"; ENC=$?; set -e
if [[ ${ENC} -eq 0 ]]; then
  printf 'Enter the backup password (not shown): '
  IFS= read -rs MVT_IOS_BACKUP_PASSWORD; echo
  export MVT_IOS_BACKUP_PASSWORD
  "${MVT}" --disable-update-check decrypt-backup -d "${DECRYPTED}" "${BACKUP_PATH}" \
    || fail "Decryption failed. Check the password."
  unset MVT_IOS_BACKUP_PASSWORD
  SCAN_TARGET="${DECRYPTED}"
else
  warn "This backup is NOT encrypted, so some evidence (e.g. Safari history, Health,"
  warn "keychain-protected data) is missing. For the strongest scan, make an encrypted backup."
fi

"${MVT}" --disable-update-check check-backup -o "${RESULTS}" "${SCAN_TARGET}" \
  2>&1 | tee "${RUN_DIR}/scan-output.txt" || true

# --------------------------------------------------------- 5. sysdiagnose
SHUTDOWN_REPORT=""
if [[ -n "${SYSDIAGNOSE}" ]]; then
  bold "Step 5/5  Checking sysdiagnose shutdown.log"
  [[ -f "${SYSDIAGNOSE}" ]] || fail "sysdiagnose file not found: ${SYSDIAGNOSE}"
  SD_DIR="${RUN_DIR}/sysdiagnose"
  mkdir -p "${SD_DIR}"
  # GNU tar needs --wildcards; macOS (bsdtar) matches globs by default.
  tar -xzf "${SYSDIAGNOSE}" -C "${SD_DIR}" --wildcards '*shutdown.log' 2>/dev/null \
    || tar -xzf "${SYSDIAGNOSE}" -C "${SD_DIR}" '*shutdown.log' 2>/dev/null \
    || tar -xzf "${SYSDIAGNOSE}" -C "${SD_DIR}" 2>/dev/null || true
  SHUTDOWN_LOG="$(find "${SD_DIR}" -name shutdown.log -type f | head -1)"
  if [[ -n "${SHUTDOWN_LOG}" ]]; then
    SHUTDOWN_REPORT="${RESULTS}/shutdown_log_findings.txt"
    "${VENV}/bin/python" "$(dirname "$0")/shutdown_log_check.py" "${SHUTDOWN_LOG}" \
      | tee "${SHUTDOWN_REPORT}"
  else
    warn "No shutdown.log found in that archive."
  fi
else
  bold "Step 5/5  (skipped) sysdiagnose check. Rerun with --sysdiagnose FILE to add it."
fi

# --------------------------------------------------------------- Summary
echo
bold "================  SUMMARY  ================"
"${VENV}/bin/python" - "${RESULTS}" <<'PY'
import json, sys, pathlib, collections
res = pathlib.Path(sys.argv[1])
alerts_file = res / "alerts.json"
alerts = json.loads(alerts_file.read_text()) if alerts_file.exists() else []
counts = collections.Counter(a.get("level", "?") for a in alerts)
for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
    print(f"  {lvl:<14}{counts.get(lvl, 0)}")
serious = [a for a in alerts if a.get("level") in ("CRITICAL", "HIGH")]
if serious:
    print("\n  !! Possible spyware traces were found:")
    for a in serious[:25]:
        print(f"   - [{a['level']}] {a.get('module')}: {a.get('message')}")
    if len(serious) > 25:
        print(f"   ... and {len(serious) - 25} more (see alerts.json)")
    print("\n  Do NOT reset the phone yet: that destroys the evidence.")
    print("  Get an expert to confirm (free for at-risk people):")
    print("   - Amnesty Security Lab:  https://securitylab.amnesty.org/get-help/")
    print("   - Access Now Helpline:   https://www.accessnow.org/help/")
else:
    print("\n  No high or critical alerts from known spyware indicators.")
    print("  Note: 'no alerts' is not a guarantee. New spyware may not have")
    print("  public indicators yet. Re-scan after indicator updates.")
for p in sorted(res.glob("*_detected.json")):
    print(f"  detections: {p.name}")
PY
if [[ -n "${SHUTDOWN_REPORT}" ]] && grep -q "SUSPICIOUS" "${SHUTDOWN_REPORT}"; then
  warn "shutdown.log has entries that need expert review (see ${SHUTDOWN_REPORT})."
fi
echo
info "Full results: ${RESULTS}"
info "  alerts.json / alerts_timeline.csv : every alert with time and module"
info "  *_detected.json                   : the exact records that matched spyware indicators"
info "  timeline.csv                      : full device activity timeline"

# --------------------------------------------------------------- Cleanup
if [[ -d "${DECRYPTED}" && ${KEEP_DECRYPTED} -eq 0 ]]; then
  echo
  warn "The decrypted backup at ${DECRYPTED} contains your private data in readable form."
  read -r -p "Delete the decrypted copy now? (results are kept) [Y/n] " ans
  if [[ ! "${ans}" =~ ^[Nn] ]]; then
    rm -rf "${DECRYPTED}"
    info "Decrypted copy deleted. The encrypted backup and results were kept."
  fi
fi
