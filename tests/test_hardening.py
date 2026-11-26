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
