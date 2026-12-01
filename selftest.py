"""Self-test sederhana: `python selftest.py`

Tidak butuh jaringan. Tujuannya memastikan logika inti (parsing cookie,
normalisasi target, scope guard, laporan) tidak rusak saat kamu mengubah kode.
"""

import os
import shutil
import sys
import tempfile

from reconkit.checks.cookies import parse_set_cookie
from reconkit.models import Finding, Severity
from reconkit.report import Style, _wrap, summarize, write_json, write_markdown, build_payload
from reconkit.scope import ScopeError, enforce_scope, normalize_target


def test_parse_set_cookie():
    cookie = parse_set_cookie("session_id=abc123; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert cookie is not None
    assert cookie["name"] == "session_id"
    assert cookie["attrs"]["secure"] is True
    assert cookie["attrs"]["httponly"] is True
    assert cookie["attrs"]["samesite"] == "Lax"
    assert cookie["attrs"]["path"] == "/"

    # Cookie tanpa atribut tetap terbaca (dan nanti dilaporkan sebagai lemah).
    plain = parse_set_cookie("id=1")
    assert plain is not None and plain["attrs"] == {}

    # Baris rusak tidak boleh bikin crash.
    assert parse_set_cookie("") is None
    assert parse_set_cookie("tanpa-tanda-sama-dengan") is None
    print("ok  parse_set_cookie")


def test_normalize_target():
    assert normalize_target("example.com") == "https://example.com/"
    assert normalize_target("http://a.test/path") == "http://a.test/path"
    assert normalize_target("https://a.test") == "https://a.test/"
    for bad in ("", "ftp://a.test", "+++"):
        try:
            normalize_target(bad)
        except ScopeError:
            continue
        raise AssertionError(f"harusnya ditolak: {bad!r}")
    print("ok  normalize_target")


def test_scope():
    local = enforce_scope("http://127.0.0.1:8000")
    assert local["mode"] == "local"

    # Target publik tanpa izin harus ditolak. 203.0.113.0/24 adalah
    # documentation range, jadi aman dipakai di test (tidak pernah dipindai).
    try:
        enforce_scope("https://93.184.216.34")
    except ScopeError as exc:
        assert "izin" in str(exc) or "publik" in str(exc) or "authorized" in str(exc)
    else:
        raise AssertionError("target publik tanpa izin harus ditolak")

    # Mode authorized (global) membebaskan target publik.
    assert enforce_scope("https://93.184.216.34", have_permission=True)["mode"] == "authorized"

    print("ok  enforce_scope (tanpa koneksi jaringan keluar)")


def test_report():
    findings = [
        Finding("B", "dua", Severity.LOW, "x"),
        Finding("A", "satu", Severity.HIGH, "x"),
        Finding("C", "tiga", Severity.INFO, "x"),
    ]
    findings.sort(key=lambda f: (f.severity.rank, f.id))
    assert [f.id for f in findings] == ["A", "B", "C"]
    assert summarize(findings) == {"high": 1, "medium": 0, "low": 1, "info": 1}

    payload = build_payload(
        "http://127.0.0.1/", {"ips": ["127.0.0.1"], "mode": "local"},
        findings, ["Test"], {}, 1.0, 3,
    )
    folder = tempfile.mkdtemp(prefix="reconkit-selftest-")
    json_path = os.path.join(folder, "report.json")
    md_path = os.path.join(folder, "report.md")
    write_json(json_path, payload)
    write_markdown(md_path, payload)
    assert os.path.getsize(json_path) > 0 and os.path.getsize(md_path) > 0
    shutil.rmtree(folder, ignore_errors=True)
    print("ok  report (json + markdown)")


def test_wrap():
    lines = _wrap("a " * 100, 40)
    assert all(len(line) <= 40 for line in lines)
    assert _wrap("", 40) == [""]
    print("ok  _wrap")


def test_framing():
    from reconkit.checks.framing import evaluate

    finding = evaluate("default-src 'self'", "")
    assert finding is not None and finding.id == "FRM-01"
    assert evaluate("frame-ancestors 'self'", "") is None
    assert evaluate("", "SAMEORIGIN") is None
    assert evaluate("", "allow-from https://x.test").id == "FRM-02"
    assert evaluate("", "bogus").id == "FRM-03"
    print("ok  framing.evaluate")


def test_disclosure():
    from reconkit.checks.disclosure import parse_robots, suspicious_paths

    text = (
        "User-agent: *\n"
        "Disallow: /admin\n"
        "Disallow: /\n"
        "Allow: /public\n"
        "# komentar\n"
        "Sitemap: https://a.test/sitemap.xml\n"
    )
    entries = parse_robots(text)
    assert ("disallow", "/admin") in entries
    assert ("sitemap", "https://a.test/sitemap.xml") in entries
    assert suspicious_paths(entries) == ["/admin"]
    print("ok  disclosure.parse_robots")


def test_error_markers():
    from reconkit.checks.errors import find_markers

    hits = find_markers("Traceback (most recent call last):\n  boom")
    assert hits and hits[0][0] == "Python traceback"
    assert find_markers("halaman normal tanpa error") == []
    print("ok  errors.find_markers")


def test_redirect_helpers():
    from reconkit.checks.redirects import is_external_redirect

    assert is_external_redirect("https://reconkit-open-redirect.example/x", "https://a.test/")
    assert is_external_redirect("//reconkit-open-redirect.example/", "https://a.test/")
    assert not is_external_redirect("/login", "https://a.test/")
    assert not is_external_redirect("https://a.test/home", "https://a.test/")
    print("ok  redirects.is_external_redirect")


def test_same_site():
    from reconkit.scanner import _same_site

    assert _same_site("www.a.test", "a.test")
    assert _same_site("a.test", "a.test")
    assert not _same_site("evil.test", "a.test")
    assert not _same_site("a.test.evil.test", "a.test")
    print("ok  scanner._same_site (redirect tidak keluar scope)")


def test_bot_config():
    from reconkit.bot.config import BotConfig, ConfigError

    cfg = BotConfig.from_env(
        {
            "TELEGRAM_BOT_TOKEN": "1:x",
            "TELEGRAM_ALLOWED_USERS": "42, 43",
            "TELEGRAM_ALLOWED_TARGETS": "example.com, *.lab.test",
        }
    )
    assert cfg.allowed_users == {42, 43}
    assert cfg.can_scan_host("www.example.com")
    assert cfg.can_scan_host("x.lab.test")
    assert cfg.can_scan_host("127.0.0.1")
    assert not cfg.can_scan_host("evil.test")
    assert not cfg.authorized_mode

    # Mode bebas: satu env var membebaskan semua host.
    free = BotConfig.from_env(
        {
            "TELEGRAM_BOT_TOKEN": "1:x",
            "TELEGRAM_ALLOWED_USERS": "42",
            "RECONKIT_AUTHORIZED": "1",
        }
    )
    assert free.authorized_mode
    assert free.can_scan_host("evil.test")
    assert free.can_scan_host("anything.example")

    try:
        BotConfig.from_env({})
    except ConfigError:
        pass
    else:
        raise AssertionError("token kosong harus ditolak")
    print("ok  bot.config (privat + mode bebas)")


def test_access_store():
    from reconkit.bot.access import AccessStore

    folder = tempfile.mkdtemp(prefix="reconkit-access-")
    path = os.path.join(folder, "access.json")
    store = AccessStore.load(path)
    assert store.list_users() == []

    assert store.add_user(123)[0] and store.has_user(123)
    assert not store.add_user(123)[0]  # duplikat

    # Persistensi: instance baru harus membaca isi file.
    reloaded = AccessStore.load(path)
    assert reloaded.has_user(123)
    assert reloaded.remove_user(123)[0]
    assert not AccessStore.load(path).has_user(123)

    # File lama yang masih punya "targets" tidak boleh error.
    with open(path, "w", encoding="utf-8") as handle:
        handle.write('{"users": [7], "targets": ["lama.test"]}')
    legacy = AccessStore.load(path)
    assert legacy.has_user(7)
    assert not hasattr(legacy, "targets")

    shutil.rmtree(folder, ignore_errors=True)
    print("ok  access store (persist + kompatibel file lama)")


if __name__ == "__main__":
    Style(False)
    for test in (
        test_parse_set_cookie,
        test_normalize_target,
        test_scope,
        test_report,
        test_wrap,
        test_framing,
        test_disclosure,
        test_error_markers,
        test_redirect_helpers,
        test_same_site,
        test_bot_config,
        test_access_store,
    ):
        test()
    print("\nSemua self-test lolos.")
    sys.exit(0)
