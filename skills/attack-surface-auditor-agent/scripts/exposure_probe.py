#!/usr/bin/env python3
"""Read-only public exposure probe for hosts you own.

Asks each in-scope host for a list of paths that should never be public and compares each answer with a
made-up control path. Dry run by default: nothing is sent without --send and --i-own-these-hosts.

  python3 exposure_probe.py --scope scope.txt                      # print the plan only
  python3 exposure_probe.py --scope scope.txt --send --i-own-these-hosts --out evidence.jsonl

Rules built in: hosts must be in the scope file; HEAD first (one capped GET if a server refuses HEAD); a GET capped
at 2 KB only after a 200, compared by hash and first line with the control page; a bot challenge stops the host; redirects are never followed; at least one second between requests; secret-shaped strings are
masked to four characters. Standard library only.

What it does not see: a path that is not on the list, a page behind a login or a redirect (it is never followed, so probe
the target host too) and another port. A host that stops answering is reported with the path where it stopped.
Exit codes: 0 every path was checked and none is exposed, 1 something is exposed, 2 refused, 3 nothing exposed so far but
some paths could not be checked or need a look by hand (LOOKS-SOFT-404).
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import secrets
import sys
import time
import urllib.parse

DEFAULT_PATHS = [
    "/.env", "/.env.local", "/.env.production", "/.git/HEAD", "/.git/config", "/.DS_Store",
    "/package.json", "/composer.json", "/docker-compose.yml", "/.npmrc", "/wp-config.php.bak",
    "/config.php.bak", "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql", "/.htpasswd",
    "/server-status", "/AGENTS.md", "/README.md", "/.vscode/settings.json", "/.idea/workspace.xml",
    "/robots.txt", "/security.txt", "/.well-known/security.txt",
]
INFO_PATHS = {"/robots.txt", "/security.txt", "/.well-known/security.txt"}
HEADER_CHECKS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-content-type-options": "nosniff",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}
MAX_GET = 2048
MIN_DELAY = 1.0
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
SECRETISH = re.compile(r"[A-Za-z0-9_\-+/]{20,}")


USERINFO = re.compile(r"//[^/@\s]+@")
KEY_VALUE = re.compile(r"^([^=:]*[=:]\s*)\S.*$")


def mask(text: str) -> str:
    """Hide URL credentials and keep only the first four characters of any long token."""
    text = USERINFO.sub("//****@", text)
    return SECRETISH.sub(lambda m: m.group(0)[:4] + "****", text)


def mask_line(text: str) -> str:
    """For a line read from a file: also hide every value after the first = or :, whatever its length."""
    return KEY_VALUE.sub(lambda m: m.group(1) + "****", mask(text))


def read_lines(path: str) -> list[str]:
    """Lines of a UTF-8 or UTF-16 text file, with or without a mark at the start."""
    with open(path, "rb") as fh:
        raw = fh.read()
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    if "\0" in text:
        raise ValueError(f"{path} is not UTF-8 text")
    return text.splitlines()


def load_scope(path: str) -> set[str]:
    hosts = set()
    for line in read_lines(path):
        h = line.split("#", 1)[0].strip().lower()
        if not h:
            continue
        if not HOST_RE.match(h):
            raise ValueError(f"not a plain host name: {h!r}")
        hosts.add(h)
    if not hosts:
        raise ValueError("the scope file lists no hosts")
    return hosts


def http_fetch(scheme: str, host: str, method: str, path: str, max_bytes: int, timeout: float):
    """One request, no redirects followed. Returns (status, headers, body bytes up to max_bytes)."""
    cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = cls(host, timeout=timeout)
    headers = {"User-Agent": "exposure-probe/0.1 (owner audit)"}
    if method == "GET":
        headers["Range"] = f"bytes=0-{max_bytes - 1}"
    try:
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(max_bytes) if method == "GET" else b""
        found = {}
        for k, v in resp.getheaders():  # a header may come more than once
            found[k.lower()] = f"{found[k.lower()]}, {v}" if k.lower() in found else v
        return resp.status, found, body
    finally:
        conn.close()


STOP_VERDICTS = ("RATE-LIMITED", "CHALLENGED")


def is_challenge(status: int, headers: dict) -> bool:
    """A bot check or overload answer, not a refusal by design. It must stop the host, never count as clean."""
    if "cf-mitigated" in headers:
        return True
    if status == 503:
        return True
    return status == 403 and "retry-after" in headers


def classify(status: int, headers: dict | None = None) -> str:
    headers = headers or {}
    if is_challenge(status, headers):
        return "CHALLENGED"
    if status == 429:
        return "RATE-LIMITED"
    if status in (401, 403):
        return "HIDDEN"
    if status in (404, 410):
        return "ABSENT"
    if 300 <= status < 400:
        return "REDIRECT"
    if status == 200:
        return "EXPOSED"
    return f"OTHER-{status}"


def fingerprint(body: bytes) -> tuple[str, str]:
    """SHA-256 of the first 2 KB and the first non-empty line, used to compare a page with the control page."""
    capped = (body or b"")[:MAX_GET]
    first = capped.decode("utf-8", "replace").strip().splitlines()[:1]
    return hashlib.sha256(capped).hexdigest(), "".join(c if c.isprintable() else "?" for c in first[0].strip()) if first else ""


FAILURES = (OSError, http.client.HTTPException)


def probe_host(host, paths, fetch, sleep, delay, scheme="https", timeout=10.0):
    """The rows of one host. An error in the middle ends the host and keeps every row found before it."""
    rows = []
    place = {"at": "the control path"}
    try:
        return _probe(host, paths, fetch, sleep, delay, scheme, timeout, rows, place)
    except FAILURES as exc:
        why = mask(str(exc) or type(exc).__name__)[:200]
        rows.append({"host": host, "verdict": "ERROR",
                     "note": f"stopped at {place['at']}: {why}. That path and the ones after it were not checked"})
        return rows


def _probe(host, paths, fetch, sleep, delay, scheme, timeout, rows, place):

    def ask(path):
        """HEAD first. A server that refuses HEAD (405 or 501) gets one capped GET instead, still paced."""
        st, hd, _ = fetch(scheme, host, "HEAD", path, 0, timeout)
        if st in (405, 501):
            sleep(delay)
            st, hd, body = fetch(scheme, host, "GET", path, MAX_GET, timeout)
            if st == 206:  # the capped GET sends a Range header; partial content is still a readable page
                st = 200
            return st, hd, body, "GET-FALLBACK"
        return st, hd, None, "HEAD"

    def stop(verdict):
        rows.append({"host": host, "verdict": "STOPPED",
                     "note": f"{verdict.lower()}; stopped this host. List the rest as not checked."})
        return rows

    control_path = "/" + secrets.token_hex(8) + "-not-a-real-page"
    st, hd, body, how = ask(control_path)
    rows.append({"host": host, "path": control_path, "method": how, "status": st, "verdict": "CONTROL"})
    if classify(st, hd) in STOP_VERDICTS:
        return stop(classify(st, hd))
    control = None
    if st == 200:
        if body is None:
            sleep(delay)
            gst, ghd, body = fetch(scheme, host, "GET", control_path, MAX_GET, timeout)
            if classify(gst, ghd) in STOP_VERDICTS:  # a bot check must never become the page others are compared with
                return stop(classify(gst, ghd))
        control = fingerprint(body)
    sleep(delay)
    place["at"] = "/"
    st, hd, _, how = ask("/")
    if classify(st, hd) in STOP_VERDICTS:
        return stop(classify(st, hd))
    missing = [label for key, label in HEADER_CHECKS.items() if key not in hd]
    framing = "x-frame-options" in hd or "frame-ancestors" in hd.get("content-security-policy", "")
    if not framing:
        missing.append("frame protection")
    rows.append({"host": host, "path": "/", "method": how, "status": st, "verdict": "HEADERS",
                 "missing_headers": missing})
    for path in paths:
        sleep(delay)
        place["at"] = path
        st, hd, body, how = ask(path)
        verdict = classify(st, hd)
        row = {"host": host, "path": path, "method": how, "status": st, "size": hd.get("content-length"),
               "verdict": verdict}
        if 300 <= st < 400:
            row["location"] = mask(hd.get("location", ""))[:200]
        if verdict == "EXPOSED":
            if body is None:
                sleep(delay)
                try:
                    gst, ghd, body = fetch(scheme, host, "GET", path, MAX_GET, timeout)
                except FAILURES:
                    row["note"] = "answers 200, its content could not be read"
                    rows.append(row)
                    raise
                row["get_status"] = gst
                if classify(gst, ghd) in STOP_VERDICTS:
                    row["note"] = "answers 200, its content could not be read"
                    rows.append(row)
                    return stop(classify(gst, ghd))
                if classify(gst, ghd) in ("ABSENT", "HIDDEN", "REDIRECT"):  # some servers say 200 to every HEAD
                    row["verdict"] = classify(gst, ghd)
                    rows.append(row)
                    continue
            digest, first = fingerprint(body)
            if control and digest == control[0]:
                verdict = "SOFT-404"
            elif control and first and first == control[1]:
                verdict = "LOOKS-SOFT-404"
            elif path in INFO_PATHS:
                verdict = "INFO"
            row["verdict"] = verdict
            if verdict != "SOFT-404":
                row["first_line"] = mask_line(first)[:160]
        rows.append(row)
        if verdict in STOP_VERDICTS:
            return stop(verdict)
    return rows


def build_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--scope", required=True, help="file with one owned host per line")
    p.add_argument("--host", action="append", help="probe only these hosts (each must be in scope)")
    p.add_argument("--extra", help="file with more paths, one per line (for example real repo-root names)")
    p.add_argument("--send", action="store_true", help="actually send requests (default: dry run)")
    p.add_argument("--i-own-these-hosts", action="store_true", dest="owned",
                   help="confirms you own every host in scope or have written permission to test it")
    p.add_argument("--delay", type=float, default=1.5, help="seconds between requests (minimum 1.0)")
    p.add_argument("--http", action="store_true", help="use plain http instead of https")
    p.add_argument("--out", help="write evidence lines (JSON) to this new file; a file that holds something is never written over")
    return p


# Self-setup: project facts from .crew/ (a flag you type wins, then the saved key, then the built-in default).
CREW_SLUG = "attack-surface-auditor-agent"
CREW_KEYS = {'probe_delay_seconds': ('--delay', None)}


def _read_crew_keys(path):
    """Read `key: value` lines above the first `## ` heading of a .crew/ file. Missing file: no keys."""
    import re as _re
    keys = {}
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return keys
    for line in text.splitlines():
        if line.startswith("## "):
            break
        m = _re.match(r"^\s*(?:[-*]\s+)?([A-Za-z0-9_]+):\s*(.+?)\s*$", line)
        if m:
            keys[m.group(1).lower()] = m.group(2)
    return keys


def _with_crew_profile(argv):
    """Take out --profile PATH (default .crew/profile.md) and fill flags the user did not type from the saved keys."""
    import os as _os
    path, rest, i = _os.path.join(".crew", "profile.md"), [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--profile" and i + 1 < len(argv):
            path, i = argv[i + 1], i + 2
            continue
        if a.startswith("--profile="):
            path, i = a.split("=", 1)[1], i + 1
            continue
        rest.append(a)
        i += 1
    keys = _read_crew_keys(path)
    keys.update(_read_crew_keys(_os.path.join(_os.path.dirname(path) or ".", CREW_SLUG + ".md")))
    for key, (flag, sub) in CREW_KEYS.items():
        if key not in keys or (sub and sub not in rest) or "-h" in rest or "--help" in rest:
            continue
        if any(len(x) > 2 and flag.startswith(x.split("=")[0]) for x in rest):
            continue
        rest += [flag, keys[key]]
    return rest


def main(argv=None, fetch=http_fetch, sleep=time.sleep, out=sys.stdout) -> int:
    argv = _with_crew_profile(sys.argv[1:] if argv is None else list(argv))
    args = build_parser().parse_args(argv)
    try:
        scope = load_scope(args.scope)
    except (OSError, ValueError) as exc:
        print(f"refused: {exc}", file=out)
        return 2
    targets = sorted({h.lower() for h in args.host}) if args.host else sorted(scope)
    outside = [h for h in targets if h not in scope]
    if outside:
        print(f"refused: not in scope: {', '.join(outside)}", file=out)
        return 2
    paths = list(DEFAULT_PATHS)
    try:
        if args.extra:
            more = [re.split(r"\s#\s", ln, maxsplit=1)[0].strip() for ln in read_lines(args.extra) if not ln.strip().startswith("#")]
            more = [ln[2:] if ln.startswith("./") else ln for ln in more if ln]
            if not more:
                raise ValueError(f"{args.extra} lists no path")
            for ln in more:
                if re.match(r"(?i)https?://", ln):
                    raise ValueError(f"{args.extra} holds a whole address. Give the path only, such as /notes.md")
            more = [re.sub(r"%(?![0-9A-Fa-f]{2})", "%25", ln) for ln in more]
            paths += [urllib.parse.quote("/" + ln.lstrip("/"), safe="/%?&=+:@,;~!$'()*") for ln in more]
            paths = list(dict.fromkeys(paths))
        if args.out:
            same = [f for f in (args.scope, args.extra) if f and os.path.realpath(f) == os.path.realpath(args.out)]
            if same:
                raise ValueError(f"--out would overwrite {same[0]}")
            if os.path.isfile(args.out) and os.path.getsize(args.out) or os.path.islink(args.out) and not os.path.exists(args.out):
                raise ValueError(f"{args.out} is there already, maybe with the evidence of an earlier run. Give a new name")
            if args.send and args.owned:
                open(args.out, "a", encoding="utf-8").close()  # find out before the first request, not after the last
    except (OSError, ValueError) as exc:
        print(f"refused: {exc}", file=out)
        return 2
    delay = max(MIN_DELAY, args.delay)
    if not args.send:
        print(f"DRY RUN: {len(targets)} host(s), {len(paths) + 2} HEAD requests each, {delay}s apart.", file=out)
        for h in targets:
            print(f"  {h}: control path, /, then {len(paths)} paths", file=out)
        print("Nothing sent. Add --send --i-own-these-hosts after the owner confirms.", file=out)
        return 0
    if not args.owned:
        print("refused: --send needs --i-own-these-hosts (confirm ownership or written permission first)", file=out)
        return 2
    scheme = "http" if args.http else "https"
    all_rows = []
    for h in targets:
        all_rows += probe_host(h, paths, fetch, sleep, delay, scheme)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            for r in all_rows:
                fh.write(json.dumps(r) + "\n")
    if hasattr(out, "reconfigure"):
        out.reconfigure(errors="replace")  # a letter the terminal does not know must not end the run
    for r in all_rows:
        extra = r.get("first_line") or r.get("location") or ", ".join(r.get("missing_headers", [])) or r.get("note", "")
        print(f"{r.get('verdict', ''):12} {r.get('status', '-')!s:4} {r['host']}{r.get('path', '')}  {extra}", file=out)
    exposed = [r for r in all_rows if r.get("verdict") == "EXPOSED"]
    looks = [r for r in all_rows if r.get("verdict") == "LOOKS-SOFT-404"]
    stopped = [r for r in all_rows if r.get("verdict") in ("STOPPED", "ERROR")]
    print(f"{len(exposed)} EXPOSED row(s). Confirm each by hand before reporting.", file=out)
    if looks:
        print(f"{len(looks)} LOOKS-SOFT-404 row(s): same first line as the fallback page, different body. "
              "Check each by hand; they are not cleared.", file=out)
    for r in stopped:
        print(f"Not checked: {r['host']} ({r.get('note', '')})", file=out)
    asked = [r for r in all_rows if r.get("path") and r["verdict"] not in ("CONTROL", "HEADERS")]
    unclear = [r for r in asked if str(r.get("status", "")).startswith("5") or r["verdict"] in STOP_VERDICTS]
    other = [r for r in asked if r["verdict"].startswith("OTHER-") and r not in unclear]
    moved = [r for r in asked if r["verdict"] == "REDIRECT"]
    walled = {}  # a site that refuses or redirects every path looks the same with and without an open file behind it
    for h in targets:
        said = {r["verdict"] for r in asked if r["host"] == h}
        if said and said <= {"HIDDEN", "REDIRECT"}:
            walled[h] = ("every path redirects, so nothing on it was seen" if said == {"REDIRECT"} else
                         f"every path is refused{' or redirects' if len(said) > 1 else ' with 401 or 403'}. A wall in front of the site answers like that "
                         "too, so this does not show that the files are closed. Ask from a place that the site lets in")
    unseen = [r for r in asked if r["host"] in walled]
    print(f"Checked {len(asked) - len(unclear) - len(other) - len(unseen)} of {len(paths) * len(targets)} path(s) on {len(targets)} host(s).", file=out)
    if unclear:
        print(f"{len(unclear)} path(s) gave a server error or a bot check: no answer, not a clean result.", file=out)
    if other:
        print(f"{len(other)} path(s) gave an answer that is neither a page nor a refusal (OTHER): look at each by hand.", file=out)
    if moved:
        print(f"{len(moved)} path(s) redirect and were not followed: probe the target host too when it is yours.", file=out)
    for h, why in walled.items():
        print(f"Not checked: {h} ({why})", file=out)
    if exposed:
        return 1
    return 3 if stopped or unclear or other or walled or looks else 0


if __name__ == "__main__":
    sys.exit(main())
