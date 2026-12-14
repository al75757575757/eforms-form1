# Hardened fork: what changed and how to run it

This fork of [SK360/eforms-form1](https://github.com/SK360/eforms-form1), branched from **v1.6.3**, keeps the
helper's behaviour and closes gaps that matter because it **drives the browser session you sign Form 1s in under
penalty of perjury**, and its folder holds your fingerprints, photo, trust document and signed 5320.23s.

Scope: the helper on your computer, keeping its inventory in the local CSV. The optional inventory server
(`server/`) is unchanged here. Its notes are at the end, in case you add it later.

## What changed

| Area | Upstream v1.6.3 | This fork |
|---|---|---|
| **Update check** | On by default. Asks GitHub once a day and offers the latest release of SK360/eforms-form1 | **Off** unless `update_check: true`. `update_repo: <you>/eforms-form1` points the check, git fetch and ZIP download at **your fork** |
| **Release integrity** | Tags are annotated but unsigned; whatever is tagged gets installed | `update_verify_tag: true` means a git update only moves to a tag that `git verify-tag` accepts (one **you** signed). A ZIP install can't be checked, so it is refused |
| **Python packages** | `requirements.txt` has no versions, so each install takes the newest from PyPI. That already pulls PyMuPDF 2.x and with it onnxruntime, numpy and networkx | `requirements.lock` pins every package and dependency to one version and its SHA-256. The installers and the updater use `pip --require-hashes`. `tools/lock.sh` regenerates it. `pymupdf<2` keeps PyMuPDF on 1.x: 10 fewer packages, no onnxruntime, and the full suite passes on it |
| **Personal folders** | Default permissions (usually readable by other accounts on Mac/Linux) | At every start: `umask 077`, and `data/ out/ forms/ .browser-profile/ .update-backup/` set to owner-only (0700 for folders, 0600 for files). Symlinks are not followed |
| **Phone page** | Plain HTTP on every interface (0.0.0.0), with the key in the URL | `phone_host` (or `ATF_PHONE_HOST`) binds it to one address, e.g. your **Tailscale IP**, so it travels only inside WireGuard. The menu warns when it's plain Wi-Fi |
| **SSN** | Typed by hand into each form during the run (a pause per responsible person) | **File** asks for each SSN once, masked and entered twice to check, before the browser opens. It's kept in memory for that batch only and typed into each form's SSN box key by key, then read back. If there isn't exactly one SSN box, or the box doesn't keep the number, it falls back to the old pause. Never written to settings, `out/`, logs or backups, and pages saved on a failure have SSNs blanked. Leave a person's entry empty to type theirs by hand |
| **`.claude/settings.json`** | Points to a hook script that isn't in the repo, so opening the folder in Claude Code blocks every tool | Removed |

Tests: `tests/test_hardening.py` plus `test_hardened_*` in `tests/test_update.py`.

## Settings this fork adds (`data/trust.yaml`)

Edit the file by hand. The menu keeps keys it doesn't know.

```yaml
update_check: false            # default; true = check your update_repo once a day
update_repo: YOURUSER/eforms-form1
update_verify_tag: true        # only move to tags you signed
phone_host: 100.x.y.z          # optional: this computer's Tailscale IPv4 (tailscale ip -4)
```

## 1. Pick the filing computer

| | Windows 10 box | Framework (Debian, KDE) |
|---|---|---|
| Live-tested by the author | Yes | **No**: only automated tests so far |
| Disk encryption | BitLocker needs Win10 **Pro** (`manage-bde -status`) | LUKS, if you chose it at install (`lsblk -f` shows `crypto_LUKS`) |
| Owner-only folders | NTFS ACLs (see step 5) | Automatic (this fork) |

Either works. On the Framework, the **Practice run** (step 6) is required before a real filing.

## 2. Fork and get this branch

1. On GitHub, fork `SK360/eforms-form1` to your account.
2. Put it on the filing computer, outside Nextcloud/OneDrive sync paths:
   ```bash
   git clone https://github.com/YOURUSER/eforms-form1.git ~/eforms-form1
   cd ~/eforms-form1
   git checkout -B main v1.6.3            # the released code: upstream main already has unreleased work on top
   git am /path/to/eforms-form1-hardening-v1.6.3.patch
   git push -f origin main
   ```
3. Add the upstream remote, with its tags kept in their own namespace so they never collide with yours:
   ```bash
   git remote add upstream https://github.com/SK360/eforms-form1.git
   git config remote.upstream.tagOpt --no-tags
   git config --add remote.upstream.fetch '+refs/tags/*:refs/tags/upstream/*'
   ```

## 3. Sign your own tags (YubiKey, optional but recommended)

With an SSH key on the YubiKey (`ssh-keygen -t ed25519-sk`):
```bash
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519_sk.pub
echo "$(git config user.email) $(cat ~/.ssh/id_ed25519_sk.pub)" >> ~/.ssh/allowed_signers
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
git tag -f -s v1.6.3 -m "v1.6.3 hardened"     # replaces the unsigned tag the fork inherited
git verify-tag v1.6.3                           # "Good git signature"
git push -f origin v1.6.3
```
Windows: Git for Windows uses the same settings, with OpenSSH 8.9 or newer for `-sk` keys.

## 4. Install

```bash
./install.sh            # Windows: .\install.cmd
```
The installer sees `requirements.lock` and installs with `--require-hashes`: a package whose file doesn't match its
pinned hash is refused. The installer's own uv download was already SHA-256-pinned upstream.

## 5. Lock down the data

- **Linux/Mac:** automatic at every start. To check: `ls -ld data out forms .browser-profile` shows `drwx------`.
- **Windows:** run once in the folder (removes inherited access, keeping yours and SYSTEM's, so backups still work):
  ```
  icacls data out forms .browser-profile /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" "SYSTEM:(OI)(CI)F"
  ```
  (Create the folders first if they don't exist yet: the first run of `.\atf.cmd` makes them.)
- **5320.23 template:** leave the SSN **blank**. Whatever you type there is printed on every copy, in `out/` and in
  your CLEO packets.
- **Backup folder** (Settings > Backups): it copies *everything*, fingerprints and signed forms included, **in plain
  form**. Point it at an encrypted target: a LUKS/BitLocker USB drive, or a Cryptomator/gocryptfs vault, never a
  plain Nextcloud folder.
- **Browser profile:** `.browser-profile` keeps your eForms cookies between runs. The helper logs out at the end of
  each run (and on Ctrl-C). If a run is killed hard, log out of eForms yourself.

## 6. First run

1. `./atf`: the setup wizard (trust, your 5320.23 template, CLEO, files).
2. Settings > **Check my setup**: everything ✔.
3. Add a test suppressor `TEST1`, then Advanced > **Practice run**. It fills a whole Form 1 and shows the read-back
   table, and **never signs**. Then remove `TEST1` and delete the draft in eForms.
4. Your first real batch: **one** suppressor. Check the read-back before entering the emailed code and PIN.

Not covered in v1.6.3: **SBR Form 1s are not filed by the release** (only read back from approvals). Upstream `main`
added SBR/SBS/AOW filing on 2026-11-25, still unreleased. Take it through step 8 once it ships in a release; until
then, file SBRs by hand in eForms.

## 7. Phone page (optional)

Tailscale on the computer and the phone, then `phone_host: <tailscale ip -4>` in `data/trust.yaml`. The page then
answers only on the tailnet, encrypted, and the menu stops warning. Without it, use the page only on a Wi-Fi you
control, and stop it (Enter) when you're done.

## 8. Taking upstream updates (the reviewed path)

Each new upstream release is code that will drive your filing session. Read it before it runs:

```bash
git fetch upstream
git log --oneline v1.6.3..upstream/v1.6.4          # what came in
git diff v1.6.3 upstream/v1.6.4 -- src/ config/ install.sh install.cmd requirements.txt
#   look for: new network calls (urllib, http, requests, socket), new URLs, anything reading
#   data/ forms/ .browser-profile/, changes to the Sign & Submit steps in config/mapping.yaml
git merge upstream/v1.6.4                           # resolve conflicts, keep the hardening
tools/lock.sh                                       # only if requirements.txt changed; read the lock's diff
.venv/bin/python -m pytest -q                       # Windows: .venv\Scripts\python -m pytest -q
git tag -s v1.6.4 -m "v1.6.4 reviewed"
git push origin main v1.6.4
gh release create v1.6.4 --verify-tag --notes "reviewed upstream v1.6.4"
```

Then either `git pull --ff-only && git verify-tag "$(git describe --tags)"` on the filing computer, or turn on
`update_check: true` with `update_repo` and `update_verify_tag` and use the menu's **Update**. It now asks *your*
fork, and only moves to *your* signed tag. Tag names must stay `vX.Y.Z` matching `__version__` in `src/atf.py`: the
updater checks that.

## If you add the inventory server later

These are not implemented here.
- Docker publishes ports past UFW: use `ports: ["<LAN-or-Tailscale-IP>:8765:8765"]`, not `"8765:8765"`.
- Add `read_only: true`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, and `tmpfs: [/tmp]` to the
  service.
- Its 30 daily backups stay inside the same volume: copy them off the box with restic or borg (encrypted).
- `/api/pair` has no per-IP rate limit. The 6-digit code dies after 5 wrong tries, so the worst case is a nuisance.
