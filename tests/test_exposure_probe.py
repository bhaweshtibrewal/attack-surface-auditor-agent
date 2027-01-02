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


# Mistakes found on 2026-12-31: an error in the middle of a host threw away the exposed file that was found before it.
SEND = ["--send", "--i-own-these-hosts"]


def _breaks_at(path, exc, pages=("/.env",), on="HEAD"):
    def fetch(scheme, host, method, p, max_bytes, timeout):
        if p == path and method == on:
            raise exc
        if p in pages:
            return 200, {}, b"KEY=abc" if method == "GET" else b""
        return 404, {}, b""
    return fetch


def test_rows_found_before_an_error_are_kept():
    import http.client
    for exc in (TimeoutError("timed out"), http.client.BadStatusLine("xx"), ConnectionResetError("reset")):
        code, text = run(["--scope", scope_file("example.com")] + SEND, _breaks_at("/db.sql", exc))
        assert code == 1 and "1 EXPOSED row(s)" in text and "stopped at /db.sql" in text, text


def test_a_get_that_fails_after_a_200_is_still_exposed():
    code, text = run(["--scope", scope_file("example.com")] + SEND, _breaks_at("/.env", TimeoutError("slow"), on="GET"))
    assert code == 1 and "1 EXPOSED" in text and "could not be read" in text, text


def test_a_host_that_was_not_checked_is_exit_3():
    import http.client

    def dead(*a):
        raise http.client.BadStatusLine("nonsense")
    code, text = run(["--scope", scope_file("example.com")] + SEND, dead)
    assert code == 3 and "Not checked: example.com" in text and "Checked 0 of" in text, text
    code, text = run(["--scope", scope_file("example.com")] + SEND, _breaks_at("/db.sql", TimeoutError("x"), pages=()))
    assert code == 3, text


def test_server_errors_and_all_redirects_are_not_clean():
    for answer in ((500, {}, b""), (301, {"location": "https://www.example.com/"}, b"")):
        code, text = run(["--scope", scope_file("example.com")] + SEND, lambda *a: answer)
        assert code == 3, text


def test_bot_check_on_the_control_get_stops_the_host():
    def fetch(scheme, host, method, path, max_bytes, timeout):
        return (200, {}, b"") if method == "HEAD" else (503, {"retry-after": "9"}, b"wait")
    code, text = run(["--scope", scope_file("example.com")] + SEND, fetch)
    assert code == 3 and "challenged" in text and "SOFT-404" not in text, text


def test_scope_and_extra_files_from_windows_and_a_path_with_a_space():
    seen = []

    def fetch(scheme, host, method, path, max_bytes, timeout):
        seen.append(path)
        return 404, {}, b""
    d = pathlib.Path(tempfile.mkdtemp())
    (d / "s.txt").write_bytes("Example.com\r\n".encode("utf-8-sig"))
    (d / "e.txt").write_bytes("  # note\nold notes.txt\ncaf\u00e9.txt\n".encode("utf-16"))
    code, text = run(["--scope", str(d / "s.txt"), "--extra", str(d / "e.txt")] + SEND, fetch)
    assert code == 0 and "/old%20notes.txt" in seen and "/caf%C3%A9.txt" in seen, text


def test_bad_extra_and_out_are_refused_before_a_request():
    def never(*a):
        raise AssertionError("a request was sent")
    d = pathlib.Path(tempfile.mkdtemp())
    (d / "empty.txt").write_text("# nothing\n")
    scope = scope_file("example.com")
    for more in (["--extra", str(d / "no.txt")], ["--extra", str(d / "empty.txt")], ["--out", scope], ["--out", str(d / "x" / "y.txt")]):
        code, text = run(["--scope", scope] + more + SEND, never)
        assert code == 2 and "refused" in text, (more, text)


# Independent review of 2026-12-31.
def test_a_row_that_is_not_cleared_is_not_exit_0():
    def fetch(scheme, host, method, path, max_bytes, timeout):
        body = b"<!doctype html>\nup 3 days, 12 workers" if path == "/server-status" else b"<!doctype html>\nhome"
        return 200, {}, body if method == "GET" else b""
    code, text = run(["--scope", scope_file("example.com")] + SEND, fetch)
    assert code == 3 and "1 LOOKS-SOFT-404 row(s)" in text, (code, text)


def test_evidence_of_an_earlier_run_is_kept():
    d = pathlib.Path(tempfile.mkdtemp())
    old, new, dead = d / "ev.jsonl", d / "ev2.jsonl", d / "dead.jsonl"
    old.write_text("evidence of run 1\n")
    dead.symlink_to(d / "nowhere")
    base = ["--scope", scope_file("example.com")]
    for p in (old, dead):
        code, text = run(base + SEND + ["--out", str(p)], FakeSite({}))
        assert code == 2 and "Give a new name" in text, text
    assert old.read_text() == "evidence of run 1\n" and not (d / "nowhere").exists()
    new.write_text("")
    assert run(base + SEND + ["--out", str(new)], FakeSite({}))[0] == 0 and "example.com" in new.read_text()


# Mistakes found on 2027-01-02.
def _extra(text):
    fd, p = tempfile.mkstemp(suffix=".txt")
    os.write(fd, text.encode())
    os.close(fd)
    return p


def test_a_short_password_behind_a_long_key_is_hidden():
    line = "# settings of the customer facing shop, its admin panel and the nightly jobs, password=hunter2"
    assert "hunter2" not in ep.mask_line(line) and ep.mask_line(line).startswith("# settings of the customer")
    assert ep.mask_line("DB_PASSWORD = abc") == "DB_PASSWORD = ****" and ep.mask_line("ref: refs/heads/main") == "ref: ****"


def test_200_on_head_and_404_on_get_is_not_exposed():
    for st, verdict in ((404, "ABSENT"), (403, "HIDDEN"), (302, "REDIRECT"), (416, "EXPOSED"), (206, "EXPOSED")):
        def fetch(scheme, host, method, path, max_bytes, timeout):
            if path != "/.env":
                return 404, {}, b""
            return (200, {}, b"") if method == "HEAD" else (st, {}, b"Sorry, nothing here")
        rows = ep.probe_host("site.example", ["/.env"], fetch, lambda s: None, 1.0)
        assert rows[-1]["verdict"] == verdict, (st, rows[-1])


def test_an_answer_it_does_not_know_is_not_clean():
    for st in (400, 421, 418):
        code, text = run(["--scope", scope_file("example.com")] + SEND, lambda *a: (st, {}, b""))
        assert code == 3 and "Checked 0 of" in text and "look at each by hand" in text, text


def test_headers_of_a_site_that_refuses_head():
    def fetch(scheme, host, method, path, max_bytes, timeout):
        return (405, {}, b"") if method == "HEAD" else (200, {"strict-transport-security": "max-age=1"}, b"x")
    rows = ep.probe_host("site.example", [], fetch, lambda s: None, 1.0)
    assert "HSTS" not in rows[-1]["missing_headers"] and rows[-1]["status"] == 200, rows[-1]


def test_a_header_that_is_sent_twice_is_read_in_full():
    import http.client

    class Line:  # a connection that answers with these bytes: the release build allows no network, not even to itself
        def sendall(self, data):
            pass

        def makefile(self, mode):
            return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Security-Policy: frame-ancestors 'none'\r\n"
                              b"Content-Security-Policy: upgrade-insecure-requests\r\nContent-Length: 0\r\n\r\n")

        def close(self):
            pass
    real = http.client.HTTPConnection.connect
    http.client.HTTPConnection.connect = lambda self: setattr(self, "sock", Line())
    try:
        hd = ep.http_fetch("http", "site.example", "HEAD", "/", 0, 5)[1]
    finally:
        http.client.HTTPConnection.connect = real
    assert hd["content-security-policy"] == "frame-ancestors 'none', upgrade-insecure-requests", hd


def test_a_binary_file_does_not_reach_the_terminal_and_keeps_its_evidence():
    site = FakeSite({"/.DS_Store": (200, b"\0\0\1Bud1\x1b[2J\x1b]0;x\7\xff\xe9"), "/README.md": (200, "# Café 你".encode())})
    raw, path = io.BytesIO(), pathlib.Path(tempfile.mkdtemp(), "ev.jsonl")
    out = io.TextIOWrapper(raw, encoding="ascii")
    code = ep.main(["--scope", scope_file("example.com"), "--out", str(path)] + SEND, fetch=site, sleep=lambda s: None, out=out)
    out.flush()
    assert code == 1 and b"Bud1" in raw.getvalue() and not {0, 7, 27} & set(raw.getvalue())
    assert "Caf\\u00e9" in path.read_text()


def test_extra_paths_as_people_write_them():
    seen = []

    def fetch(scheme, host, method, path, max_bytes, timeout):
        seen.append(path)
        return 404, {}, b""
    extra = _extra("./notes.md\nplan.md  # the plan\nREADME.md\nsale 50% off.txt\nC#notes.txt\na%20b.txt\n")
    code, text = run(["--scope", scope_file("example.com"), "--extra", extra] + SEND, fetch)
    assert code == 0 and seen.count("/README.md") == 1 and "Checked 30 of 30" in text, text
    for p in ("/notes.md", "/plan.md", "/sale%2050%25%20off.txt", "/C%23notes.txt", "/a%20b.txt"):
        assert p in seen, (p, seen)
    seen.clear()
    code, text = run(["--scope", scope_file("example.com"), "--extra", _extra("https://example.com/notes.md\n")] + SEND, fetch)
    assert code == 2 and "path only" in text and not seen, text


def test_a_site_that_refuses_every_path_was_not_checked():
    def site(answer):
        return lambda scheme, host, method, path, max_bytes, timeout: (answer(path), {}, b"")
    for answer in (lambda p: 403, lambda p: 401, lambda p: 200 if p == "/" else 403, lambda p: 404 if "not-a-real" in p else 403,
                   lambda p: 403 if p.startswith("/.") else 301):  # the last one: nothing was seen either
        code, text = run(["--scope", scope_file("example.com")] + SEND, site(answer))
        assert code == 3 and "Not checked: example.com" in text and "Checked 0 of 25" in text, text
    code, text = run(["--scope", scope_file("example.com")] + SEND, site(lambda p: 403 if p.startswith("/.") else 404))
    assert code == 0 and "Not checked" not in text and "Checked 25 of 25" in text, text  # hidden files refused, the rest absent


def test_one_refusing_site_does_not_hide_behind_a_clean_one():
    def fetch(scheme, host, method, path, max_bytes, timeout):
        return (403 if host == "b.example.com" else 404), {}, b""
    code, text = run(["--scope", scope_file("a.example.com\nb.example.com")] + SEND, fetch)
    assert code == 3 and "Not checked: b.example.com" in text and "Not checked: a." not in text and "Checked 25 of 50" in text, text
