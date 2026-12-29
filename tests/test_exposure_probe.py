import io
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "skills/attack-surface-auditor-agent/scripts"))
import exposure_probe as ep  # noqa: E402


class FakeSite:
    """Answers from a dict; anything unknown is a 404. Records every call."""

    def __init__(self, pages, headers=None):
        self.pages, self.headers, self.calls = pages, headers or {}, []

    def __call__(self, scheme, host, method, path, max_bytes, timeout):
        self.calls.append((host, method, path, max_bytes))
        if path == "/":
            return 200, dict(self.headers), b""
        if path in self.pages:
            st, body = self.pages[path]
            return st, {"content-length": str(len(body))}, body[:max_bytes] if method == "GET" else b""
        return 404, {"content-length": "9"}, b""


def scope_file(*hosts):
    fd, p = tempfile.mkstemp(suffix=".txt")
    os.write(fd, ("\n".join(hosts) + "\n").encode())
    os.close(fd)
    return p


def run(argv, fetch):
    buf = io.StringIO()
    code = ep.main(argv, fetch=fetch, sleep=lambda s: None, out=buf)
    return code, buf.getvalue()


def test_dry_run_sends_nothing():
    site = FakeSite({})
    code, text = run(["--scope", scope_file("site.example")], site)
    assert code == 0 and site.calls == [] and "DRY RUN" in text


def test_send_needs_ownership_flag():
    site = FakeSite({})
    code, text = run(["--scope", scope_file("site.example"), "--send"], site)
    assert code == 2 and site.calls == [] and "refused" in text


def test_out_of_scope_host_refused():
    site = FakeSite({})
    code, text = run(["--scope", scope_file("site.example"), "--host", "other.example", "--send",
                      "--i-own-these-hosts"], site)
    assert code == 2 and site.calls == [] and "not in scope" in text


def test_bad_scope_line_refused():
    code, text = run(["--scope", scope_file("http://site.example/path")], FakeSite({}))
    assert code == 2 and "refused" in text


def test_exposed_env_found_and_masked():
    token = "ab" * 15
    site = FakeSite({"/.env": (200, ("API_KEY=" + token + "\nOTHER=1").encode())})
    code, text = run(["--scope", scope_file("site.example"), "--send", "--i-own-these-hosts"], site)
    assert code == 1
    assert "EXPOSED" in text and token not in text and "API_KEY=****" in text
    gets = [c for c in site.calls if c[1] == "GET"]
    assert gets == [("site.example", "GET", "/.env", ep.MAX_GET)]


def test_soft_404_matches_control():
    body = b"<html>welcome</html>"

    def fetch(scheme, host, method, path, max_bytes, timeout):
        return 200, {"content-length": str(len(body))}, body

    rows = ep.probe_host("site.example", ["/.env"], fetch, lambda s: None, 1.0)
    assert [r["verdict"] for r in rows if r["path"] == "/.env"] == ["SOFT-404"]


def test_redirect_not_followed():
    calls = []

    def fetch(scheme, host, method, path, max_bytes, timeout):
        calls.append(path)
        if path == "/.git/HEAD":
            return 301, {"location": "https://elsewhere.example/"}, b""
        return 404, {}, b""

    rows = ep.probe_host("site.example", ["/.git/HEAD"], fetch, lambda s: None, 1.0)
    row = [r for r in rows if r["path"] == "/.git/HEAD"][0]
    assert row["verdict"] == "REDIRECT" and "elsewhere.example" in row["location"]
    assert "elsewhere.example" not in " ".join(calls)


def test_missing_headers_reported():
    rows = ep.probe_host("site.example", [], FakeSite({}, {"x-content-type-options": "nosniff"}), lambda s: None, 1.0)
    missing = [r for r in rows if r["verdict"] == "HEADERS"][0]["missing_headers"]
    assert "HSTS" in missing and "frame protection" in missing and "nosniff" not in missing


def test_delay_has_floor():
    waits = []
    site = FakeSite({})
    ep.main(["--scope", scope_file("site.example"), "--send", "--i-own-these-hosts", "--delay", "0"],
            fetch=site, sleep=waits.append, out=io.StringIO())
    assert waits and min(waits) >= ep.MIN_DELAY


def test_rate_limit_stops_host():
    def fetch(scheme, host, method, path, max_bytes, timeout):
        return (429, {}, b"") if path == "/.env" else (404, {}, b"")

    rows = ep.probe_host("site.example", ["/.env", "/.git/HEAD"], fetch, lambda s: None, 1.0)
    assert rows[-1]["verdict"] == "STOPPED" and not any(r.get("path") == "/.git/HEAD" for r in rows)


def test_short_values_and_url_credentials_hidden():
    short = "hunter" + "2abc"
    assert short not in ep.mask_line("DB_PASSWORD=" + short)
    cred = "deploy:" + "shortpw"
    line = ep.mask_line("url = https://" + cred + "@git.example/repo")
    assert "shortpw" not in line and "deploy" not in line
    assert "shortpw" not in ep.mask("https://" + cred + "@host.example/")
    site = FakeSite({"/.env": (200, ("SECRET=" + short + "\n").encode())})
    code, text = run(["--scope", scope_file("site.example"), "--send", "--i-own-these-hosts"], site)
    assert code == 1 and short not in text

SPA = b"<!doctype html>\n<html><body><div id=app></div></body></html>"


def test_soft_404_without_content_length_does_not_hide_a_leak():
    def fetch(scheme, host, method, path, max_bytes, timeout):
        body = ("API_KEY=" + "x" * 24).encode() if path == "/.env" else SPA
        return 200, {}, body if method == "GET" else b""

    rows = ep.probe_host("site.example", ["/.env", "/db.sql"], fetch, lambda s: None, 1.0)
    got = {r["path"]: r["verdict"] for r in rows if r.get("path") in ("/.env", "/db.sql")}
    assert got == {"/.env": "EXPOSED", "/db.sql": "SOFT-404"}


def test_soft_404_that_echoes_the_path_is_not_exposed():
    def fetch(scheme, host, method, path, max_bytes, timeout):
        body = b"<!doctype html>\n<p>No page at " + path.encode() + b"</p>"
        return 200, {}, body if method == "GET" else b""

    rows = ep.probe_host("site.example", ["/.env", "/.git/HEAD"], fetch, lambda s: None, 1.0)
    verdicts = [r["verdict"] for r in rows if r.get("path") in ("/.env", "/.git/HEAD")]
    assert verdicts == ["LOOKS-SOFT-404", "LOOKS-SOFT-404"]


def test_challenge_header_stops_host_and_is_not_hidden():
    def fetch(scheme, host, method, path, max_bytes, timeout):
        if path == "/.env":
            return 403, {"cf-mitigated": "challenge"}, b""
        return 404, {}, b""

    rows = ep.probe_host("site.example", ["/.env", "/.git/HEAD"], fetch, lambda s: None, 1.0)
    assert [r["verdict"] for r in rows if r.get("path") == "/.env"] == ["CHALLENGED"]
    assert rows[-1]["verdict"] == "STOPPED" and not any(r.get("path") == "/.git/HEAD" for r in rows)


def test_503_and_retry_after_are_challenges():
    assert ep.classify(503, {}) == "CHALLENGED"
    assert ep.classify(403, {"retry-after": "30"}) == "CHALLENGED"
    assert ep.classify(403, {}) == "HIDDEN"


def test_challenge_on_control_stops_before_any_path():
    calls = []

    def fetch(scheme, host, method, path, max_bytes, timeout):
        calls.append(path)
        return 503, {"retry-after": "60"}, b""

    rows = ep.probe_host("site.example", ["/.env"], fetch, lambda s: None, 1.0)
    assert rows[-1]["verdict"] == "STOPPED" and "/.env" not in calls


def test_head_refused_falls_back_to_one_capped_get():
    calls = []

    def fetch(scheme, host, method, path, max_bytes, timeout):
        calls.append((method, path, max_bytes))
        if method == "HEAD":
            return 405, {}, b""
        if path == "/.env":
            return 200, {}, b"DB_PASSWORD=" + b"y" * 12
        return 404, {}, b""

    code_rows = ep.probe_host("site.example", ["/.env"], fetch, lambda s: None, 1.0)
    row = [r for r in code_rows if r.get("path") == "/.env"][0]
    assert row["verdict"] == "EXPOSED" and row["method"] == "GET-FALLBACK"
    assert calls.count(("GET", "/.env", ep.MAX_GET)) == 1 and "y" * 12 not in row["first_line"]

def _head_refused_range_honoured(secret_path):
    def fetch(scheme, host, method, path, max_bytes, timeout):
        if method == "HEAD":
            return 405, {}, b""
        if path == secret_path:
            return 206, {"content-range": "bytes 0-40/900"}, b"API_TOKEN=" + b"z" * 20
        return 206, {"content-range": "bytes 0-60/5000"}, SPA
    return fetch


def test_head_refused_and_206_secret_is_exposed():
    rows = ep.probe_host("site.example", ["/.env"], _head_refused_range_honoured("/.env"), lambda s: None, 1.0)
    row = [r for r in rows if r.get("path") == "/.env"][0]
    assert row["verdict"] == "EXPOSED" and "z" * 20 not in row["first_line"]


def test_head_refused_and_206_fallback_page_is_soft_404():
    rows = ep.probe_host("site.example", ["/db.sql"], _head_refused_range_honoured("/.env"), lambda s: None, 1.0)
    assert [r["verdict"] for r in rows if r.get("path") == "/db.sql"] == ["SOFT-404"]
