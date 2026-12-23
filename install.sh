#!/usr/bin/env bash
# vps-keys installer - run once as root on the VPS.
# Installs a systemd timer that rebuilds the managed block of
# /root/.ssh/authorized_keys from the key list held in Camo67/vps-keys.
# Idempotent: running it again just reinstalls the same files.
set -euo pipefail

DEST=/opt/vps-keys
STATE=/var/lib/vps-keys

[ "$(id -u)" = "0" ] || { echo "run this as root" >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }

install -d -m 0755 "$DEST"
install -d -m 0700 "$STATE"

# --- the sync program -------------------------------------------------------
cat > "$DEST/vps_keys_sync.py" <<'VPSKEYS_PY'
#!/usr/bin/env python3
"""vps-keys sync: rebuild the managed block of root's authorized_keys from the
key list held in a GitHub repository's open issues.

Security rules enforced here (see README.md):
  * only issues authored by an allow-listed GitHub login are considered
  * only issues carrying the marker label are considered
  * a body must contain exactly one key line, and nothing before it
  * the key line must be a bare "type base64 [comment]" line; any sshd option
    prefix (command=, from=, no-pty ...) is refused, because options are added
    here, by us, never taken from the store
  * the base64 blob must decode and be the exact size for its key type
  * duplicate keys collapse; keys older than TTL_DAYS are dropped
  * only the marked block is rewritten; everything else in the file is left
    alone, so a human key outside the block always survives
  * if the fetch fails or nothing valid comes back, the file is not touched
"""

import base64
import binascii
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
REPO_OWNER = "Camo67"
REPO_NAME = "vps-keys"
MARKER_LABEL = "ssh-key"
ALLOWED_AUTHORS = {"Camo67"}
TTL_DAYS = 30
MAX_KEYS = 25
AUTHORIZED_KEYS = "/root/.ssh/authorized_keys"
STATE_DIR = "/var/lib/vps-keys"
KEY_OPTIONS = "no-agent-forwarding,no-X11-forwarding"
BEGIN = "# >>> vps-keys managed block (do not edit between these lines) >>>"
END = "# <<< vps-keys managed block <<<"

# Source override for tests: VPS_KEYS_SOURCE=file:/path/to/issues.json
SOURCE = os.environ.get("VPS_KEYS_SOURCE", "").strip()
DRY_RUN = os.environ.get("VPS_KEYS_DRY_RUN") == "1"

# type -> exact decoded blob length in bytes
KEY_TYPES = {
    "ssh-ed25519": 51,
    "ssh-rsa": None,          # variable
    "ecdsa-sha2-nistp256": None,
    "ecdsa-sha2-nistp384": None,
    "ecdsa-sha2-nistp521": None,
    "sk-ssh-ed25519@openssh.com": None,
}
KEY_RE = re.compile(
    r"^(?P<type>" + "|".join(re.escape(t) for t in KEY_TYPES) + r")"
    r"\s+(?P<b64>[A-Za-z0-9+/]{40,1024}={0,3})"
    r"(?:\s+(?P<comment>[^\r\n]{0,100}))?$"
)


def log(msg):
    print(msg, flush=True)


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


# --------------------------------------------------------------------------
# Fetch
# --------------------------------------------------------------------------
def _state_path(name):
    return os.path.join(STATE_DIR, name)


def _read_state(name, default=None):
    try:
        with open(_state_path(name), "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return default


def _write_state(name, value):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp = _state_path(name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(value)
        os.replace(tmp, _state_path(name))
    except OSError as exc:
        log("warn: could not persist state %s: %s" % (name, exc))


def fetch_issues():
    """Return the list of open, marker-labelled issues. Raises on failure."""
    if SOURCE.startswith("file:"):
        with open(SOURCE[5:], "r", encoding="utf-8") as fh:
            return json.load(fh), None

    url = (
        "https://api.github.com/repos/%s/%s/issues"
        "?state=open&labels=%s&per_page=100&sort=created&direction=desc"
        % (REPO_OWNER, REPO_NAME, MARKER_LABEL)
    )
    issues = []
    latest_etag = None
    etag = _read_state("etag")
    for _ in range(5):  # follow up to 5 pages
        req = urllib.request.Request(url)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("User-Agent", "vps-keys-sync/1")
        if etag:
            req.add_header("If-None-Match", etag)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = resp.read()
                new_etag = resp.headers.get("ETag")
                link = resp.headers.get("Link", "")
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                log("store unchanged (304), nothing to do")
                return None, None
            if exc.code in (403, 429):
                log("error: GitHub rate limit or refusal (HTTP %d); leaving file alone" % exc.code)
                raise
            raise
        latest_etag = new_etag
        page = json.loads(body.decode("utf-8"))
        if not isinstance(page, list):
            raise ValueError("unexpected store payload")
        issues.extend(page)
        nxt = re.search(r'<([^>]+)>;\s*rel="next"', link or "")
        if not nxt:
            break
        url = nxt.group(1)
        etag = None
    return issues, latest_etag


# --------------------------------------------------------------------------
# Parse
# --------------------------------------------------------------------------
def parse_issue(issue):
    """Return (agent, keytype, blob, comment) or None. Never trusts the body."""
    if issue.get("pull_request"):
        return None
    author = ((issue.get("user") or {}).get("login") or "")
    if author not in ALLOWED_AUTHORS:
        log("skip #%s: author %r not allowed" % (issue.get("number"), author))
        return None
    labels = {((l or {}).get("name") or "").lower() for l in issue.get("labels") or []}
    if MARKER_LABEL.lower() not in labels:
        log("skip #%s: no %s label" % (issue.get("number"), MARKER_LABEL))
        return None

    body = issue.get("body") or ""
    if len(body) > 4096:
        log("skip #%s: body too large" % issue.get("number"))
        return None

    candidates = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        m = KEY_RE.match(line)
        if m:
            candidates.append(m)
        else:
            # Any other non-empty line means the body is not a bare key; refuse.
            log("skip #%s: body carries a line that is not a bare key" % issue.get("number"))
            return None
    if len(candidates) != 1:
        log("skip #%s: expected exactly one key, found %d" % (issue.get("number"), len(candidates)))
        return None

    m = candidates[0]
    ktype = m.group("type")
    try:
        blob = base64.b64decode(m.group("b64"), validate=True)
    except (binascii.Error, ValueError):
        log("skip #%s: key is not valid base64" % issue.get("number"))
        return None
    expected = KEY_TYPES.get(ktype)
    if expected is not None and len(blob) != expected:
        log("skip #%s: %s blob is %d bytes, expected %d"
            % (issue.get("number"), ktype, len(blob), expected))
        return None
    if not (32 <= len(blob) <= 1024):
        log("skip #%s: implausible key length" % issue.get("number"))
        return None

    title = issue.get("title") or ""
    tm = re.match(r"^\s*key:\s*(\S+)", title, re.I)
    agent = tm.group(1)[:60] if tm else "unknown"

    return {
        "number": issue.get("number"),
        "agent": agent,
        "type": ktype,
        "b64": m.group("b64"),
        "blob": blob,
        "created": issue.get("created_at") or "",
    }


def select(parsed):
    """Drop expired keys, keep newest per agent, dedupe by fingerprint, cap."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=TTL_DAYS)

    def when(entry):
        try:
            return datetime.strptime(entry["created"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    fresh = []
    for entry in parsed:
        ts = when(entry)
        if ts is None:
            log("skip #%s: no usable timestamp" % entry["number"])
            continue
        if ts < cutoff:
            log("skip #%s: older than %d days" % (entry["number"], TTL_DAYS))
            continue
        entry["ts"] = ts
        fresh.append(entry)

    newest_per_agent = {}
    for entry in fresh:
        current = newest_per_agent.get(entry["agent"])
        if current is None or entry["ts"] > current["ts"]:
            newest_per_agent[entry["agent"]] = entry

    seen, chosen = set(), []
    for entry in sorted(newest_per_agent.values(), key=lambda e: e["ts"], reverse=True):
        fp = fingerprint(entry["blob"])
        if fp in seen:
            continue
        seen.add(fp)
        chosen.append(entry)
        if len(chosen) >= MAX_KEYS:
            log("warn: key cap %d reached, dropping the rest" % MAX_KEYS)
            break
    return chosen


# --------------------------------------------------------------------------
# Render
# --------------------------------------------------------------------------
def render_block(entries):
    if not entries:
        return []
    lines = [BEGIN]
    for entry in entries:
        fp = fingerprint(entry["blob"])
        comment = "vps-keys:%s:%s" % (re.sub(r"[^A-Za-z0-9._-]", "-", entry["agent"]), fp[7:19])
        lines.append("%s %s %s %s" % (KEY_OPTIONS, entry["type"], entry["b64"], comment))
    lines.append(END)
    return lines


def replace_block(existing_lines, block_lines):
    """Swap only the managed block; keep every other line exactly as it was."""
    out, inside, replaced = [], False, False
    for line in existing_lines:
        stripped = line.strip()
        if stripped == BEGIN:
            if not replaced:
                out.extend(block_lines)
                replaced = True
            inside = True
            continue
        if stripped == END:
            inside = False
            continue
        if not inside:
            out.append(line)
    if not replaced:
        if out and out[-1].strip():
            out.append("")
        out.extend(block_lines)
    # collapse trailing blank lines
    while out and not out[-1].strip():
        out.pop()
    return out


def main():
    try:
        issues, store_etag = fetch_issues()
    except Exception as exc:  # noqa: BLE001 - any fetch failure means "leave it alone"
        log("error: could not read the store: %s" % exc)
        return 1
    if issues is None:
        return 0

    parsed = [p for p in (parse_issue(i) for i in issues) if p]
    chosen = select(parsed)

    if not chosen:
        log("store readable and holds no valid keys; removing the managed block")

    block = render_block(chosen)

    try:
        with open(AUTHORIZED_KEYS, "r", encoding="utf-8") as fh:
            existing = fh.read().splitlines()
    except FileNotFoundError:
        existing = []

    updated = replace_block(existing, block)
    payload = "\n".join(updated) + "\n"

    if DRY_RUN:
        print(payload)
        return 0

    directory = os.path.dirname(AUTHORIZED_KEYS)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".authorized_keys.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.chmod(tmp, 0o600)
        os.replace(tmp, AUTHORIZED_KEYS)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.chmod(AUTHORIZED_KEYS, 0o600)

    # last-good copy, for a human to restore by hand if ever needed
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(os.path.join(STATE_DIR, "authorized_keys.lastgood"), "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.chmod(os.path.join(STATE_DIR, "authorized_keys.lastgood"), 0o600)
    except OSError as exc:
        log("warn: could not write last-good copy: %s" % exc)

    if store_etag:
        _write_state("etag", store_etag)

    log("applied %d key(s):" % len(chosen))
    for entry in chosen:
        log("  %-24s %s  (#%s)" % (entry["agent"], fingerprint(entry["blob"])[:24], entry["number"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
VPSKEYS_PY
chmod 0755 "$DEST/vps_keys_sync.py"

# --- systemd ----------------------------------------------------------------
cat > /etc/systemd/system/vps-keys.service <<'VPSKEYS_UNIT'
[Unit]
Description=Rebuild the managed authorized_keys block from the vps-keys store
Documentation=https://github.com/Camo67/vps-keys
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/opt/vps-keys/vps_keys_sync.py
User=root
Group=root
# keep it cheap and quiet
Nice=10
TimeoutStartSec=60
VPSKEYS_UNIT

cat > /etc/systemd/system/vps-keys.timer <<'VPSKEYS_TIMER'
[Unit]
Description=Refresh allowed SSH keys every 5 minutes

[Timer]
OnBootSec=30s
OnUnitActiveSec=5min
AccuracySec=30s
Persistent=true
Unit=vps-keys.service

[Install]
WantedBy=timers.target
VPSKEYS_TIMER

systemctl daemon-reload
systemctl enable --now vps-keys.timer >/dev/null 2>&1 || true

# --- first run, in the foreground so we can report what happened ------------
echo
echo "== first sync =="
if systemctl start vps-keys.service; then :; fi
sleep 1
journalctl -u vps-keys.service -n 25 --no-pager -o cat 2>/dev/null || true

echo
echo "== state =="
systemctl is-active vps-keys.timer | sed 's/^/timer: /'
echo -n "managed keys now in root's file: "
awk '/^# >>> vps-keys managed block/{f=1;next} /^# <<< vps-keys managed block/{f=0} f&&NF' /root/.ssh/authorized_keys 2>/dev/null | wc -l
echo -n "unmanaged lines kept: "
awk '/^# >>> vps-keys managed block/{f=1} /^# <<< vps-keys managed block/{f=0;next} !f&&NF' /root/.ssh/authorized_keys 2>/dev/null | wc -l
echo
echo "Add a key:    open an issue titled 'key: <agent-name>' with label ssh-key, body = the .pub line"
echo "Kill a key:   close that issue (or wait for the 30 day expiry)"
echo "Stop it all:  systemctl disable --now vps-keys.timer"
echo "Watch it:     journalctl -u vps-keys.service -f"
echo "Store:        https://github.com/Camo67/vps-keys/issues?q=label%3Assh-key+is%3Aopen"
