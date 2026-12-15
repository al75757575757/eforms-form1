"""Hardened fork: owner-only personal folders, the phone page's listen address, and the pinned package lock.
(The update hardening is in test_update.py, test_hardened_*.)"""
import os
import re
import stat
from pathlib import Path

import pytest

from conftest import atf, ui

import phone

ROOT = Path(__file__).resolve().parent.parent
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")


def _mode(p):
    return stat.S_IMODE(p.stat().st_mode)


@posix
def test_personal_folders_become_owner_only(tmp_path):
    tmp_path = tmp_path / "app"  # tmp_path itself is the sandbox (data/, out/, forms/ already there)
    old = os.umask(0o022)
    try:
        for name in ("data", "out/approved", "forms", ".browser-profile/Default"):
            (tmp_path / name).mkdir(parents=True)
        (tmp_path / "data/trust.yaml").write_text("x: 1\n")
        (tmp_path / "out/approved/A1.pdf").write_bytes(b"%PDF")
        (tmp_path / "src").mkdir()
        (tmp_path / "src/atf.py").write_text("")
        os.chmod(tmp_path / "data/trust.yaml", 0o644)
        fixed = atf.make_private(tmp_path)
        assert set(fixed) == {"data", "out", "forms", ".browser-profile"}
        for d in ("data", "out", "out/approved", "forms", ".browser-profile"):
            assert _mode(tmp_path / d) == 0o700, d
        assert _mode(tmp_path / "data/trust.yaml") == 0o600
        assert _mode(tmp_path / "out/approved/A1.pdf") == 0o600
        assert _mode(tmp_path / "src/atf.py") & 0o044                          # program files are left alone
        assert atf.make_private(tmp_path) == []                                # already private: nothing to do
        assert os.umask(0o022) == 0o077                                        # new files owner-only from now on
    finally:
        os.umask(old)


@posix
def test_a_linked_folder_is_not_followed(tmp_path):
    tmp_path = tmp_path / "t"
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(parents=True)
    os.chmod(elsewhere, 0o755)
    app = tmp_path / "app"
    app.mkdir()
    (app / "data").symlink_to(elsewhere)
    old = os.umask(0o022)
    try:
        atf.make_private(app)
    finally:
        os.umask(old)
    assert _mode(elsewhere) == 0o755


def test_phone_host_from_settings_or_environment(configured, monkeypatch):
    monkeypatch.delenv("ATF_PHONE_HOST", raising=False)
    assert phone.configured_host() is None
    t = atf.load_trust()
    t["phone_host"] = "100.101.102.103"
    ui._save_settings(t)
    assert phone.configured_host() == "100.101.102.103"
    monkeypatch.setenv("ATF_PHONE_HOST", "127.0.0.1")
    assert phone.configured_host() == "127.0.0.1"                              # the environment wins
    monkeypatch.setenv("ATF_PHONE_HOST", "not-an-ip")
    with pytest.raises(ValueError):
        phone.configured_host()


def test_phone_listens_only_on_the_configured_address(configured, monkeypatch):
    monkeypatch.setenv("ATF_PHONE_HOST", "127.0.0.1")
    server, link = phone.start(port=0)
    try:
        assert server.server_address[0] == "127.0.0.1" and link.startswith("http://127.0.0.1:")
    finally:
        server.shutdown()
        server.server_close()


def test_only_tailnet_or_local_links_count_as_encrypted():
    assert phone.encrypted("http://100.90.1.2:8765/?k=x")
    assert phone.encrypted("http://127.0.0.1:8765/?k=x")
    assert not phone.encrypted("http://192.168.1.20:8765/?k=x")


def test_the_lock_pins_every_package_with_a_hash():
    """requirements.lock (tools/lock.sh) covers everything in requirements.txt, each with == and a SHA-256."""
    lock = (ROOT / "requirements.lock").read_text()
    entries = re.split(r"\n(?=[A-Za-z0-9])", lock.strip())
    names = set()
    for e in entries:
        if e.startswith("#"):
            continue
        m = re.match(r"([A-Za-z0-9_.-]+)==\S+", e)
        assert m, f"not pinned: {e.splitlines()[0]}"
        assert "--hash=sha256:" in e, f"no hash: {m.group(1)}"
        names.add(m.group(1).lower().replace("_", "-"))
    wanted = {line.split("#")[0].strip().lower().replace("_", "-") for line in
              (ROOT / "requirements.txt").read_text().splitlines() if line.split("#")[0].strip()}
    wanted = {re.split(r"[<>=!~;\[ ]", w)[0] for w in wanted}
    assert wanted <= names, f"missing from the lock: {wanted - names}"


# ---------- SSN typed once per batch (memory only) ----------
from conftest import TICKED, add_other_rp, pick, queue  # noqa: E402

FAKE = "123-45-6789"  # the test fixture's made-up SSN


def test_valid_ssn():
    assert atf.valid_ssn("123-45-6789") == atf.valid_ssn(" 123456789 ") == "123456789"
    for bad in ("", "12-345-6789", "123-456789", "000-12-3456", "666-12-3456", "912-34-5678", "123-00-4567",
                "123-45-0000", "12345678", "1234567890", "abc-de-fghi"):
        assert atf.valid_ssn(bad) is None, bad


def test_saved_failure_pages_have_no_ssn():
    atf.set_ssns({"1": "123456789"})
    try:
        out = atf._redact('<input value="123-45-6789"> 123 45 6789 x123456789x 987-65-4321 phone 703-555-0100')
    finally:
        atf.set_ssns({})
    assert "6789" not in out and "4321" not in out and out.count("[SSN]") == 4 and "703-555-0100" in out


PAUSE = [{"action": "pause", "tag": "ssn", "note": "Type your SSN"}]


def _page_with(html):
    from playwright.sync_api import sync_playwright
    pw = sync_playwright().start()
    page = pw.chromium.launch().new_page()
    page.set_content(html)
    return pw, page


def test_ssn_is_filled_into_a_masked_box_and_checked(monkeypatch):
    said, asked = [], []
    monkeypatch.setattr(atf, "emit", lambda kind, text, **d: said.append(text))
    monkeypatch.setattr(atf, "ask", lambda prompt: asked.append(prompt) or "")
    pw, page = _page_with("""<div class=modal><label for=s1>SSN</label><input id=s1 maxlength=11>
        <label for=s2>SSN</label><input id=s2 maxlength=11></div>
        <script>for (const id of ['s1','s2']) document.getElementById(id).addEventListener('input', e => {   // a ###-##-#### mask
          const d = e.target.value.replace(/\\D/g, '').slice(0, 9);
          e.target.value = [d.slice(0, 3), d.slice(3, 5), d.slice(5)].filter(Boolean).join('-'); });</script>""")
    try:
        atf.set_ssns({"1": "123456789", "2": "234567890"})
        page.evaluate("document.getElementById('s2').parentNode.removeChild(document.querySelector('[for=s2]'))")
        page.evaluate("document.getElementById('s2').remove()")
        atf._run_steps(page, PAUSE, {}, False, [])
        assert page.locator("#s1").input_value() == "123-45-6789" and asked == []
        assert any("SSN typed" in t for t in said) and not any("6789" in t for t in said)   # never on screen
        atf._recent_steps[:] = []
    finally:
        atf.set_ssns({})
        pw.stop()


def test_no_single_ssn_box_falls_back_to_typing_it_yourself(monkeypatch):
    said, asked = [], []
    monkeypatch.setattr(atf, "emit", lambda kind, text, **d: said.append(text))
    monkeypatch.setattr(atf, "ask", lambda prompt: asked.append(prompt) or "")
    pw, page = _page_with("<input id=ssnA><input id=ssnB>")                     # two candidates: not guessing
    try:
        atf.set_ssns({"1": "123456789"})
        atf._run_steps(page, PAUSE, {}, False, [])
        assert asked and "Type your SSN" in asked[0] and any("type it yourself" in t for t in said)
        assert page.locator("#ssnA").input_value() == page.locator("#ssnB").input_value() == ""
        page.set_content("<input id=ssn readonly>")                             # a box that won't take it
        asked.clear()
        atf._run_steps(page, PAUSE, {}, False, [])
        assert asked
        atf.set_ssns({})                                                        # nothing entered: the old pause
        page.set_content("<input id=ssn>")
        asked.clear()
        atf._run_steps(page, PAUSE, {"rp_n": "2"}, False, [])
        assert asked and page.locator("#ssn").input_value() == ""
    finally:
        atf.set_ssns({})
        pw.stop()


def test_menu_asks_each_ssn_once_and_forgets_them(configured, answers, screen, monkeypatch):
    queue(("S1", "9"))
    add_other_rp()
    seen = {}

    def fake_file_rows(rows, todo, opts):
        seen["opts_ssns"] = dict(opts.ssns)
        atf.set_ssns(opts.ssns)
        seen["held"] = dict(atf._ssns)

    monkeypatch.setattr(atf, "file_rows", fake_file_rows)
    answers(pick("File 1 queued"), TICKED, True, FAKE, FAKE, "", True, lambda kw: "quit")
    ui.menu()
    out = screen.getvalue()
    assert seen["opts_ssns"] == {"1": "123456789"}                              # the other person: left to type
    assert atf._ssns == {}                                                      # forgotten after the batch
    assert "filled in for 1 of 2; you type the rest on each form" in out and "6789" not in out
    for f in list(atf.DATA.rglob("*")) + list(atf.OUT.rglob("*")):
        if f.is_file() and f.suffix in (".yaml", ".csv", ".json", ".jsonl", ".txt"):
            assert "123456789" not in f.read_text(errors="ignore") and "123-45-6789" not in f.read_text(errors="ignore")


def test_mismatched_second_entry_stops_before_anything_opens(configured, answers, screen, monkeypatch):
    queue(("S1", "9"))
    monkeypatch.setattr(atf, "file_rows", lambda *a: pytest.fail("filed despite a mismatch"))
    answers(pick("File 1 queued"), TICKED, True, FAKE, "123-45-6780", lambda kw: "quit")
    ui.menu()
    assert "They don't match" in screen.getvalue()


def test_ssn_box_found_in_its_row_like_eforms(monkeypatch):
    """eForms' Add/Edit Responsible Person popup, as captured 2026-12-14: rows of <label> (no `for`) + input, and the
    Responsible Persons table's View menu also has a <span>SSN</span> (a column toggle) with inputs after it."""
    said, asked = [], []
    monkeypatch.setattr(atf, "emit", lambda kind, text, **d: said.append(text))
    monkeypatch.setattr(atf, "ask", lambda prompt: asked.append(prompt) or "")
    pw, page = _page_with("""
        <div class="d-inline-block viewBtn dropdown"><button id=viewsBasic>View</button>
          <div class=dropdown-menu style="display:block"><button class=dropdown-item id=SSNViewBtn><span class=value>SSN</span></button></div></div>
        <input id=tableFilter>
        <fieldset>
          <div class="row align-label-right "><div class="col-sm-4"><label>*Citizenship</label></div>
            <div class="col-sm-5"><select id=citizenType><option>U.S.CITIZEN</option></select></div></div>
          <div class="row align-label-right "><div class="col-sm-4"><label>SSN</label></div>
            <div class="col-sm-5"><input type=text class="form-control ng-pristine" maxlength=11>
            <div>Not required. Failure to provide may delay processing</div></div></div>
          <div class="row align-label-right "><div class="col-sm-4"><label>*Zip Code</label></div>
            <div class="col-sm-5"><input id=zipCode></div></div>
        </fieldset>
        <script>const b = document.querySelector('fieldset input[maxlength]');
          b.addEventListener('input', e => { const d = e.target.value.replace(/\\D/g, '').slice(0, 9);
            e.target.value = [d.slice(0, 3), d.slice(3, 5), d.slice(5)].filter(Boolean).join('-'); });</script>""")
    try:
        atf.set_ssns({"1": "123456789"})
        atf._run_steps(page, PAUSE, {}, False, [])
        assert page.locator("fieldset input[maxlength]").input_value() == "123-45-6789" and asked == []
        assert page.locator("#zipCode").input_value() == page.locator("#tableFilter").input_value() == ""
    finally:
        atf.set_ssns({})
        pw.stop()


def test_ssn_waits_for_a_late_box_and_retypes_after_a_rerender(monkeypatch):
    """The popup draws the SSN row late, and a re-render wipes what was typed once: wait, type, check, type again."""
    said, asked = [], []
    monkeypatch.setattr(atf, "emit", lambda kind, text, **d: said.append(text))
    monkeypatch.setattr(atf, "ask", lambda prompt: asked.append(prompt) or "")
    pw, page = _page_with("""<fieldset id=f></fieldset><script>
        setTimeout(() => {
          document.getElementById('f').innerHTML = '<div class="row"><div class="col-sm-4"><label>SSN</label></div>' +
            '<div class="col-sm-5"><input id=box maxlength=11></div></div>';
          let wiped = false;
          document.getElementById('box').addEventListener('input', e => {
            if (!wiped) { wiped = true; setTimeout(() => { e.target.value = ''; }, 400); } });
        }, 1500);</script>""")
    try:
        atf.set_ssns({"1": "123456789"})
        atf._run_steps(page, PAUSE, {}, False, [])
        assert page.locator("#box").input_value() == "123456789" and asked == []
    finally:
        atf.set_ssns({})
        pw.stop()


# ---------- staying logged in between menu tasks ----------
from types import SimpleNamespace  # noqa: E402


@pytest.fixture
def keep(monkeypatch):
    """A real headless page that looks logged in (a Log Out link); records log-outs and closes; allow_keep on."""
    from playwright.sync_api import sync_playwright
    st = {"logouts": 0, "asked": [], "answer": "", "opened": 0}

    def browser():
        st["opened"] += 1
        pw = sync_playwright().start()
        ctx = pw.chromium.launch(headless=True).new_context()
        page = ctx.new_page()
        page.set_content("<a href='#'>Log Out</a>")
        st["page"] = page
        return pw, ctx, page
    monkeypatch.setattr(atf, "_logout", lambda page: st.__setitem__("logouts", st["logouts"] + 1))
    monkeypatch.setattr(atf, "_go_home", lambda page, reload=False: None)
    monkeypatch.setattr(atf, "ask", lambda prompt: st["asked"].append(prompt) or st["answer"])
    monkeypatch.setattr(atf, "emit", lambda kind, text, **d: None)
    real = atf._browser

    def through_keep():  # the real _browser's reuse path, a fake fresh browser
        if atf._session is not None:
            return real()
        atf._reused = False
        return browser()
    monkeypatch.setattr(atf, "_browser", through_keep)
    atf.allow_keep(True)
    yield st
    atf.end_session()
    atf.allow_keep(False)


def test_a_task_can_leave_eforms_logged_in_for_the_next(keep):
    pw, ctx, page = atf._browser()
    atf._shutdown(page, ctx, pw)                                               # Enter = yes, stay
    assert keep["logouts"] == 0 and atf._session and "stay logged in" in keep["asked"][-1]
    pw2, ctx2, page2 = atf._browser()
    assert page2 is page and atf._reused and keep["opened"] == 1
    keep["asked"].clear()
    assert atf._wait_for_login(page2, "Log in…") is page2 and keep["asked"] == []   # no log-in prompt
    keep["answer"] = "n"
    atf._shutdown(page2, ctx2, pw2)                                            # no: log out and close
    assert keep["logouts"] == 1 and atf._session is None


def test_quit_logs_out_a_kept_session(keep):
    pw, ctx, page = atf._browser()
    atf._shutdown(page, ctx, pw)
    assert atf._session and keep["logouts"] == 0
    atf.end_session()
    assert keep["logouts"] == 1 and atf._session is None and page.is_closed()


def test_ctrl_c_and_crashes_always_log_out(keep):
    for boom in (KeyboardInterrupt, RuntimeError):
        pw, ctx, page = atf._browser()
        try:
            raise boom()
        except BaseException:
            atf._shutdown(page, ctx, pw)
        assert atf._session is None
    assert keep["logouts"] == 2 and keep["asked"] == []


def test_a_reported_failure_can_still_stay_logged_in(keep):
    pw, ctx, page = atf._browser()
    try:
        raise SystemExit(1)                                                    # what _file_one does after a failure
    except SystemExit:
        atf._shutdown(page, ctx, pw)
    assert atf._session and keep["logouts"] == 0


def test_not_logged_in_is_never_kept(keep):
    pw, ctx, page = atf._browser()
    page.set_content("<p>ATF login</p>")
    atf._shutdown(page, ctx, pw)
    assert atf._session is None and keep["asked"] == []


def test_a_timed_out_kept_session_asks_to_log_in_again(keep):
    pw, ctx, page = atf._browser()
    atf._shutdown(page, ctx, pw)
    pw, ctx, page = atf._browser()
    page.set_content("<p>session expired</p>")
    seen = []

    def login(prompt):  # the user logs in again in the same window
        seen.append(prompt)
        page.set_content("<a href='#'>Log Out</a>")
        return ""
    atf.ask = login
    assert atf._wait_for_login(page, "Log in…") is page and seen == ["Log in…"]
    atf._shutdown(page, ctx, pw, keep=False)


def test_command_line_never_keeps(keep):
    atf.allow_keep(False)
    pw, ctx, page = atf._browser()
    atf._shutdown(page, ctx, pw)
    assert atf._session is None and keep["logouts"] == 1 and keep["asked"] == []


# ---------- a serial eForms already has: skip it, keep going ----------
def test_duplicate_serial_is_skipped_and_the_batch_goes_on(configured, portal, monkeypatch):
    queue(("S1", "9"), ("S2", "9"), ("S3", "9"))
    portal([("S1", "9"), ("S2", "9"), ("S3", "9")])
    said, done = [], []
    monkeypatch.setattr(atf, "emit", lambda kind, text, **d: said.append(text))
    monkeypatch.setattr(atf, "ask", lambda prompt: "")
    monkeypatch.setattr(atf, "_go_home", lambda page, reload=False: page.evaluate("home()"))
    monkeypatch.setattr(atf, "_save_failure", lambda page: None)
    monkeypatch.setattr(atf, "_find_5320", lambda *a, **k: None)
    monkeypatch.setattr(atf, "_check_5320", lambda *a, **k: [])

    def run_steps(page, steps, ctx_vals, dry, bad, skip_tags=()):
        if ctx_vals["serial_number"] == "S2":
            page.evaluate("document.body.insertAdjacentHTML('beforeend', '<div id=dup>You have entered an existing "
                          "Serial Number with the same Type, Manufacturer, Model, and Caliber.</div>')")
            raise RuntimeError("Timeout 3000ms exceeded")
        page.evaluate("document.getElementById('dup') && document.getElementById('dup').remove()")
        done.append(ctx_vals["serial_number"])
    monkeypatch.setattr(atf, "_run_steps", run_steps)
    monkeypatch.setattr(atf, "_submit", lambda page, item, bad, rows, idx, length, force=False:
                        rows[idx].update(status="filed", application_number="1"))
    rows = atf.load_rows()
    atf.file_rows(rows, [0, 1, 2], SimpleNamespace(dry=False, submit=True, auto_affirm=True, skip_ssn=True,
                                                   capture=False, cleo=False))
    assert done == ["S1", "S3"]
    assert [r["status"] for r in rows] == ["filed", "", "filed"]               # S2 still queued
    assert any("Skipped, serial already used on eForms: S2" in t for t in said)


def test_other_failures_still_stop_the_batch(configured, portal, monkeypatch):
    queue(("S1", "9"), ("S2", "9"))
    portal([("S1", "9"), ("S2", "9")])
    monkeypatch.setattr(atf, "emit", lambda kind, text, **d: None)
    monkeypatch.setattr(atf, "ask", lambda prompt: "")
    monkeypatch.setattr(atf, "_save_failure", lambda page: None)
    monkeypatch.setattr(atf, "_find_5320", lambda *a, **k: None)
    monkeypatch.setattr(atf, "_check_5320", lambda *a, **k: [])
    monkeypatch.setattr(atf, "_run_steps", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("Timeout")))
    with pytest.raises(SystemExit):
        atf.file_rows(atf.load_rows(), [0, 1], SimpleNamespace(dry=False, submit=True, auto_affirm=True, skip_ssn=True,
                                                               capture=False, cleo=False))
