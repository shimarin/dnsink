#!/usr/bin/env python3
"""Download blocklists and build a dnsink rule database.

The HaGeZi "plain domain" (wildcard) lists map one-to-one onto dnsink rules:
a bare ``block example.com`` covers the domain and all its subdomains, just
like the list entries. This script fetches the configured lists from the
HaGeZi DNSBunker mirror plus extra hosts-format sources (e.g. warui.intaa.net
for Japanese ad networks), converts them to dnsink rule syntax, validates
every entry against the same constraints dnsink enforces while building, and
compiles the result into the GDBM database with ``dnsink --build``.

Hosts-format entries name specific hostnames, so they are imported as
exact-match rules (``block =domain``) instead of bare rules, which would
additionally cover every subdomain — more than the source list promises.

The database is replaced atomically and a running dnsink picks it up on
SIGHUP, so updating is safe at any time: after a successful build the
script reloads dnsink when the service is running (--no-reload to skip).
If anything looks wrong — empty download, too few entries, invalid content —
the script aborts and leaves the previous database untouched.

HaGeZi lists are licensed under GPL-3.0:
https://github.com/hagezi/dns-blocklists
"""
from __future__ import annotations

import argparse
import atexit
import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HAGEZI_BASE = "https://hagezi-mirror.dnsbunker.org/wildcard/"
# (file, action) pairs fetched from HAGEZI_BASE. Any matching "allow" wins
# over "block" in dnsink, so order does not matter; the referral allowlist
# comes last for readability of the generated rules file.
HAGEZI_LISTS = (
    ("pro-onlydomains.txt", "block"),
    ("tif-onlydomains.txt", "block"),
    ("whitelist-referral-onlydomains.txt", "allow"),
)
# Extra sources in hosts format ("0.0.0.0 domain"), imported as exact-match
# rules. warui.intaa.net covers Japanese ad networks HaGeZi misses.
EXTRA_SOURCES = (
    ("https://warui.intaa.net/adhosts/hosts.txt", "block"),
)
# Conventional user-override rules file, picked up automatically when it
# exists so bare/cron.daily runs (no CLI args) still honour local overrides.
# Named for the updater (not "dnsink") because dnsink itself never reads a
# text rules file at runtime; only update-hagezi.py consumes this and folds
# it into the compiled database. Holds normal rule lines, e.g. "allow
# xxxx.com" to un-block over-reach.
DEFAULT_OVERRIDES_RULES = "/etc/dnsink/update-hagezi-overrides.rules"
USER_AGENT = "dnsink-blocklist-updater/1.0"
MAX_DOWNLOAD = 64 * 1024 * 1024  # largest list is ~17 MB; cap guards against runaway responses
RETRY_STATUS = {408, 429, 500, 502, 503, 504}
META_RE = re.compile(r"^#\s*(Version|Number of entries|Last modified)\s*:\s*(.+?)\s*$")


class Error(Exception):
    """Fatal, user-facing problem; aborts without touching the database."""


def setup_logging(tag: str = "dnsink-update") -> None:
    """Send output to the journal when launched outside a terminal or systemd.

    Interactive runs (TTY) and systemd units (output already journalled,
    detected via JOURNAL_STREAM) keep their natural output. Cron and similar
    launchers get their streams piped through systemd-cat so the log lands in
    the journal instead of nowhere. Without systemd-cat the output is left
    untouched rather than failing.
    """
    if os.environ.get("JOURNAL_STREAM"):
        return  # started by systemd; output already goes to the journal
    if sys.stdout.isatty() and sys.stderr.isatty():
        return  # interactive run
    try:
        proc = subprocess.Popen(["systemd-cat", "-t", tag],
                                stdin=subprocess.PIPE, encoding="utf-8",
                                bufsize=1, close_fds=True)
    except OSError:
        return
    atexit.register(proc.stdin.flush)
    sys.stdout = sys.stderr = proc.stdin


def find_dnsink(name: str) -> str | None:
    """Locate the dnsink executable; cron's minimal PATH misses /usr/local/bin."""
    if os.sep in name:
        return name if os.access(name, os.X_OK) else None
    found = shutil.which(name)
    if found:
        return found
    candidate = os.path.join("/usr/local/bin", name)
    return candidate if os.access(candidate, os.X_OK) else None


def reload_dnsink() -> None:
    """SIGHUP a running dnsink so it reopens the database; skip if not running."""
    try:
        active = subprocess.run(["systemctl", "is-active", "--quiet", "dnsink"])
        if active.returncode != 0:
            print("dnsink service is not running; skipping reload")
            return
        r = subprocess.run(["systemctl", "reload", "dnsink"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           text=True)
    except OSError as e:
        print(f"warning: cannot run systemctl: {e}", file=sys.stderr)
        return
    if r.returncode:
        print(f"warning: could not reload dnsink: {(r.stderr or '').strip()}",
              file=sys.stderr)
    else:
        print("reloaded dnsink")


def fetch(url: str, timeout: float) -> bytes:
    """Download url with a few retries; raise Error on permanent failure."""
    last: object = None
    for attempt in range(1, 4):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(MAX_DOWNLOAD + 1)
                if len(data) > MAX_DOWNLOAD:
                    raise Error(f"{url}: response exceeds {MAX_DOWNLOAD} bytes")
                return data
        except urllib.error.HTTPError as e:
            last = e
            if e.code not in RETRY_STATUS:
                raise Error(f"{url}: HTTP {e.code}") from e
        except (urllib.error.URLError, OSError) as e:
            last = e
        if attempt < 3:
            time.sleep(2 * attempt)
    raise Error(f"{url}: download failed after 3 attempts: {last}")


def valid_domain(name: str) -> bool:
    """Mirror Rules::validate() from rules.cpp, plus a dot requirement.

    dnsink itself accepts single-label names; blocklists never contain them
    and blocking a bare TLD would be catastrophic, so reject them here.
    """
    if name.endswith("."):
        name = name[:-1]
    name = name.lower()
    if not name or len(name) > 253 or "." not in name:
        return False
    length = 0
    for c in name:
        if c == ".":
            if length == 0:
                return False
            length = 0
        elif length >= 63 or not (("a" <= c <= "z") or ("0" <= c <= "9") or c in "-_"):
            return False
        else:
            length += 1
    return length > 0


def parse_list(raw: bytes, name: str):
    """Split a downloaded list into (domains, header metadata, rejected lines)."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as e:
        raise Error(f"{name}: non-ASCII content: {e}") from e
    domains: list[str] = []
    meta: dict[str, str] = {}
    bad: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        m = META_RE.match(line)
        if m:
            meta[m.group(1)] = m.group(2)
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if valid_domain(line):
            domains.append(line.lower())
        else:
            bad.append((lineno, line))
    return domains, meta, bad


def parse_hosts(raw: bytes, name: str):
    """Parse a hosts-format list ("IP hostname...") into (domains, {}, bad).

    Every hostname after a valid IP prefix is a candidate entry; anything
    that fails validation is reported as bad instead of aborting the run.
    """
    try:
        text = raw.decode("utf-8", errors="replace")
    except UnicodeDecodeError as e:  # pragma: no cover - replace never raises
        raise Error(f"{name}: undecodable content: {e}") from e
    domains: list[str] = []
    bad: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        try:
            ipaddress.ip_address(fields[0])
        except ValueError:
            bad.append((lineno, line))
            continue
        for host in fields[1:]:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                pass
            else:
                bad.append((lineno, host))  # IP literal, not a DNS name
                continue
            if valid_domain(host):
                domains.append(host.lower())
            else:
                bad.append((lineno, host))
    return domains, {}, bad


def load_local(path: str) -> list[str]:
    """Read a user rules file, validating strictly; return rule lines."""
    rules: list[str] = []
    try:
        f = open(path, encoding="ascii")
    except OSError as e:
        raise Error(f"cannot read {path}: {e}") from e
    with f:
        for lineno, line in enumerate(f, 1):
            s = line.split("#", 1)[0].strip()
            if not s:
                continue
            parts = s.split()
            if len(parts) != 2 or parts[0] not in ("block", "allow"):
                raise Error(f"{path}:{lineno}: expected 'block|allow DOMAIN', got: {s!r}")
            name = parts[1]
            exact = name.startswith("=")
            if exact:
                name = name[1:]
            if not valid_domain(name):
                raise Error(f"{path}:{lineno}: invalid domain: {parts[1]!r}")
            rules.append(f"{parts[0]} {'=' if exact else ''}{name}")
    return rules


def atomic_write(path: str, data: bytes, mode: int = 0o644) -> None:
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-" + os.path.basename(path))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    setup_logging()
    ap = argparse.ArgumentParser(
        description="Download blocklists (HaGeZi + extra hosts sources) "
                    "and build the dnsink database.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument("--db", default="/var/lib/dnsink/rules.db",
                    help="GDBM database to build")
    ap.add_argument("--rules", default=None,
                    help="generated rule text (default: hagezi-rules.txt next to --db)")
    ap.add_argument("--dnsink", default="dnsink", help="dnsink executable")
    ap.add_argument("--base-url", default=HAGEZI_BASE,
                    help="mirror base URL for the HaGeZi wildcard lists")
    ap.add_argument("--local", default=None,
                    help="extra rule file appended after the downloaded lists "
                         f"(default: {DEFAULT_OVERRIDES_RULES} when it exists)")
    ap.add_argument("--timeout", type=float, default=60.0,
                    help="per-request timeout in seconds")
    ap.add_argument("--min-entries", type=int, default=10000,
                    help="abort if fewer rules than this (guards against empty downloads)")
    ap.add_argument("--force", action="store_true",
                    help="rebuild even when the rules are unchanged")
    ap.add_argument("--dry-run", action="store_true",
                    help="download and validate, but write nothing")
    ap.add_argument("--reload", action=argparse.BooleanOptionalAction, default=True,
                    help="reload dnsink after a successful build, if the service "
                         "is running (use --no-reload to skip)")
    args = ap.parse_args(argv)

    rules_path = args.rules or os.path.join(os.path.dirname(args.db) or ".",
                                            "hagezi-rules.txt")
    state_path = rules_path + ".sha256"
    dnsink = find_dnsink(args.dnsink)
    if not dnsink:
        raise Error(f"cannot find dnsink executable: {args.dnsink!r}")

    started = time.monotonic()
    local_path = args.local
    if local_path is None and os.path.isfile(DEFAULT_OVERRIDES_RULES):
        local_path = DEFAULT_OVERRIDES_RULES  # conventional default for bare/cron runs
    local_rules = load_local(local_path) if local_path else []
    entries: list[tuple[str, str]] = []
    sources: list[str] = []
    # (url, label, action, format). Hosts-format entries become exact-match
    # rules ("block =domain"): hosts files name specific hostnames, and bare
    # dnsink rules would additionally cover every subdomain.
    jobs = [(args.base_url.rstrip("/") + "/" + name, name, action, "domains")
            for name, action in HAGEZI_LISTS]
    jobs += [(url, url, action, "hosts") for url, action in EXTRA_SOURCES]
    for url, label, action, fmt in jobs:
        raw = fetch(url, args.timeout)
        domains, meta, bad = (parse_hosts if fmt == "hosts" else parse_list)(raw, label)
        if not domains:
            print(f"warning: {label} contains no entries", file=sys.stderr)
        for lineno, line in bad[:5]:
            print(f"warning: {label}:{lineno}: skipping invalid entry {line!r}",
                  file=sys.stderr)
        if len(bad) > 5:
            print(f"warning: {label}: {len(bad)} invalid entries skipped in total",
                  file=sys.stderr)
        expected = meta.get("Number of entries")
        try:
            if expected is not None and int(expected) != len(domains):
                print(f"warning: {label}: header claims {expected} entries, parsed {len(domains)}",
                      file=sys.stderr)
        except ValueError:
            pass
        version = meta.get("Version")
        vtag = f" v{version}" if version else ""
        prefix = "=" if fmt == "hosts" else ""
        sources.append(f"# {action} {url}{vtag} ({len(domains)} entries)")
        entries.extend((action, prefix + d) for d in domains)
        print(f"{label}: {len(domains)} {action} rules{vtag}")

    if len(entries) < args.min_entries:
        raise Error(f"only {len(entries)} rules parsed; refusing to build "
                    f"(--min-entries {args.min_entries})")

    lines = ["# Generated by scripts/update-hagezi.py - do not edit.",
             "# Source lists are listed below; see each project for licensing."]
    lines.extend(sources)
    lines.extend(f"{action} {domain}" for action, domain in entries)
    if local_path:
        lines.append(f"# Local rules from {local_path}")
        lines.extend(local_rules)
        print(f"{local_path}: {len(local_rules)} local rules appended")
    data = ("\n".join(lines) + "\n").encode("ascii")
    digest = hashlib.sha256(data).hexdigest()

    previous = None
    try:
        with open(state_path, encoding="ascii") as f:
            previous = f.read().strip()
    except OSError:
        pass
    if previous == digest and not args.force:
        print("rules unchanged; nothing to do")
        return 0
    if args.dry_run:
        print(f"dry run: would write {len(entries)} rules to {rules_path}")
        return 0

    try:
        atomic_write(rules_path, data)
    except OSError as e:
        raise Error(f"cannot write {rules_path}: {e}") from e
    print(f"built {rules_path} ({len(data) / 1e6:.1f} MB)")
    rc = subprocess.run([dnsink, "--build", rules_path, "--db", args.db]).returncode
    if rc:
        raise Error(f"dnsink --build failed with exit code {rc}; "
                    f"previous database left untouched")
    # Only record the hash after a successful build, so a failed build is
    # retried on the next run instead of being skipped as "unchanged".
    try:
        atomic_write(state_path, (digest + "\n").encode("ascii"))
    except OSError as e:
        raise Error(f"cannot write {state_path}: {e}") from e
    size = os.path.getsize(args.db)
    print(f"built {args.db} ({size / 1e6:.1f} MB) in {time.monotonic() - started:.1f} s")
    if args.reload:
        reload_dnsink()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Error as e:
        print(f"dnsink-update: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)