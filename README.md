# Passcode Vault

A multi-user encrypted vault where **every person has their own passcode** to the same secret, so a leaked code can be traced to the person it was issued to, and one person can be cut off without affecting anyone else.

Built in one Python file. Inspired by a simple question: if five people can enter the same lab, how do you find out who leaked the code without putting cameras everywhere?

> **Status:** educational / portfolio project. It uses vetted crypto libraries (`argon2-cffi`, `cryptography`) and does not invent any cryptography, but it has not been independently audited. Do not use it to protect anything you cannot afford to lose.

## Features

- **Per-user passcodes, one master key.** LUKS-style key slots: each user's passcode unlocks the same master key.
- **No stored passcode hashes.** A code is correct only if it decrypts that user's slot (AES-256-GCM tag verifies).
- **Tamper-evident, per-user-authenticated audit log.** Every attempt is SHA-256 hash-chained. Successful entries also carry an HMAC that only someone who knew *that specific user's* passcode could have produced — one enrolled user cannot forge log entries attributed to another.
- **Revocation that actually revokes.** `revoke`/`rotate-key` rotate the master key and re-encrypt the vault, so a copy of the old master key (or old `vault.bin`) genuinely stops working — not just a deleted row in a JSON file.
- **Anti-rollback file binding.** `vault.bin` is cryptographically bound to the exact content of `slots.json` and `config.json`. Restoring any of these from an old backup, or editing them outside the app, breaks decryption loudly instead of silently running with stale settings.
- **A built-in recovery user.** `init` auto-generates a high-entropy recovery passcode (shown once) that can clear any lockout, including a permanent one, on the very first user. It survives every later rotation (re-issued automatically, never treated as a user who "must re-enroll").
- **Unified, enforced code policy.** Minimum length, a 10-digit floor for scrambled/mouse codes, a common-weak-code blocklist, and a check against simple runs — enforced in the vault itself, not just the CLI, so there's no way to bypass it by calling the API directly.
- **Scrambled keypad.** Digit positions are re-randomised after every key press, so finger movement, key sounds or hand video do not reveal the code.
- **Mouse-only mode.** The passcode can only be entered by clicking digits in a window; the keyboard is ignored. A vault can enforce this for all its users.
- **iPhone-style lockout.** 3 wrong codes lock a user; each further wrong code locks for longer; the last step is permanent until another enrolled user (or the recovery user) unlocks them.
- **Single file, two dependencies.**

## How it works

```
ENROLL (once per person)
  passcode --Argon2id(+random salt)--> KEK (32 bytes)             log_salt (random, 16 bytes)
  MASTER KEY (random, same for everyone)                          |
        --AES-256-GCM encrypt with KEK--> SLOT {salt, nonce,      |
                                                 wrapped key,  <---'
                                                 log_salt}
        (slot is bound to the user id as AAD, so it cannot be copied under another name)

UNLOCK
  (user, passcode) --> that user's slot --> Argon2id --> KEK --> AES-GCM decrypt
      tag verifies  -> MASTER KEY -> decrypt vault.bin (AAD-bound, see below) -> log "ok" + HMAC
      tag fails     -> fail counter +1 -> log "fail:bad_code" -> maybe lock

VAULT FILE BINDING (anti-rollback)
  vault.bin's AAD = "vault-v2|epoch:N|slots:SHA256(slots.json)|config:SHA256(config.json)"
  -> editing slots.json or config.json OUTSIDE an authenticated operation, or restoring
     either from an old backup, makes the AAD stop matching -> decryption fails loudly
     (raises "vault is tampered", never silently runs with stale settings)

AUDIT LOG
  entry0 --> entry1 --> entry2 --> ...     each entry stores the previous entry's hash
  H = SHA-256(seq, ts, user, event, result, prev)
  successful entries ALSO carry:  mac = HMAC(log_key, H),  log_key = HMAC(passcode, log_salt)
      -> log_key depends on log_salt (carried forward across rotations), NOT on the
         AES-wrap KEK (whose salt legitimately changes every rotation) -- see Fix 1 below
         for why that distinction matters
```

| Job | Algorithm |
|---|---|
| Passcode to key | Argon2id, 3 passes, 256 MiB, 4 lanes, 16-byte random salt (about 0.45 s per attempt measured on this machine) |
| Wrap master key, encrypt vault | AES-256-GCM, fresh random 96-bit nonce each time |
| Check a passcode | The GCM tag. No hash is stored. |
| Log integrity (chain) | SHA-256 hash chain, plus a monotonic `seq` |
| Log authenticity (per entry) | HMAC-SHA256, keyed by `HMAC(passcode, log_salt)` — independent of the AES-wrap salt |
| Scramble randomness | `secrets` (OS CSPRNG) |

Unknown usernames cost the same CPU/memory as real ones, so response time does not reveal which names exist.

## Install

Python 3.11+ (tested on 3.11, 3.12 and 3.13, Linux).

```bash
pip install -r requirements.txt
```

`--mouse` needs `tkinter`. It ships with Python on Windows and macOS. On Debian/Ubuntu: `sudo apt install python3-tk`.

## Quick start

Global flags (`--dir`, `--pad`, `--mouse`, `--lockout`) go **before** the command.

```bash
# Create a vault. You are the first user. Passcodes are typed hidden at the prompt.
# A RECOVERY passcode is printed once -- write it down, it's your only break-glass path.
python passcode_vault.py init me

# Give someone their OWN passcode (you authorise it with yours)
python passcode_vault.py enroll me wife
python passcode_vault.py enroll me chief

# Store and read the secret (write ends with Ctrl-D)
python passcode_vault.py write me
python passcode_vault.py read wife

# Who tried, when, and did it work?
python passcode_vault.py log                    # * marks an authenticated (mac-signed) entry
python passcode_vault.py verify                 # LOG OK / LOG TAMPERED at entry #N (chain only)
python passcode_vault.py verify me              # + proves the entries marked "me" are really yours

# Cut one person off. Every OTHER regular user must also be re-enrolled (see below for why);
# the recovery user is NOT one of them -- it is automatically reissued with a fresh code.
python passcode_vault.py revoke me chief

# Rotate the master key for hygiene, with nobody revoked. Same re-enrollment/reissue rules.
# Run this yourself on a schedule if you want periodic rotation -- there is no in-process one.
python passcode_vault.py rotate-key me

# Change the lockout policy later (refused with fewer than 2 users)
python passcode_vault.py set-lockout me permanent
```

Normal passcodes are any text of 8 or more characters. Use a long passphrase.

### `--anchor`: detecting a deleted tail of the log

The hash chain alone cannot detect someone deleting the newest N entries (there's nothing after them left to notice a broken link). `--anchor` writes the latest `{seq, hash}` to a second file after every log write; `verify` then also checks the log against it:

```bash
python passcode_vault.py --anchor /somewhere/else/anchor.json init me
python passcode_vault.py --anchor /somewhere/else/anchor.json verify
```

This only helps if that second file genuinely lives somewhere the same attacker can't also reach (a different machine, a write-once location, etc.) — an anchor sitting next to `vault_data/` protects nothing.

### Scrambled keypad in the terminal (`--pad`)

```bash
python passcode_vault.py --pad init me
python passcode_vault.py --pad read me
```

The digits 0-9 appear in a random arrangement on a numpad-shaped grid. To enter a digit you press the **numpad key in the same position**, not the digit. The grid reshuffles after every key. Use a real numeric keypad; the grid is laid out like one:

```
 7 8 9      position 0 1 2
 4 5 6      position 3 4 5
 1 2 3      position 6 7 8
 0          position 9
```

### Mouse-only (`--mouse`)

```bash
python passcode_vault.py --mouse init me      # the whole vault becomes mouse-only
python passcode_vault.py enroll me wife       # no flag needed any more
python passcode_vault.py read wife
```

A window with clickable digits opens and the digits reshuffle after every click. The window binds no keyboard events, and nothing in it can be activated with Tab, Space or Enter. Once a vault is mouse-only, `--pad` and plain keyboard entry are ignored for it. Switching back needs a valid passcode: `entry-mode <user> any`.

New pad/mouse passcodes must be **digits only, at least 10 digits, entered twice** (10 digits is about 10^10 guesses; at about 0.45 s each that is over a century of single-core work for an offline attacker).

## Lockout

| Wrong codes in a row | Result (default `escalating`) |
|---|---|
| 1-2 | nothing |
| 3 | locked 1 minute |
| 4 | locked 5 minutes |
| 5 | locked 15 minutes |
| 6 | locked 1 hour |
| 7 | **locked permanently** |

- A correct code resets the count.
- `python passcode_vault.py --lockout permanent init me` makes the 3rd wrong code lock forever at setup time. `set-lockout <user> <policy>` changes it later -- **`permanent` is refused with fewer than 2 enrolled users**, so you can never flip this on and then have no way back in.
- A locked user cannot even open the pad, and the refused attempt is still written to the audit log.
- A permanent lock is cleared only by a **different** enrolled user, or by the recovery user: `python passcode_vault.py unlock-user me wife` / `unlock-user recovery me`. You cannot unlock yourself, and the unlock is logged.
- Lockout is per user and survives restarts (`state.json`).

> **`state.json` is not a security boundary.** Lockout is an **online throttle only** -- it protects the *running program*, not the encrypted files. Anyone with direct file access (copies `slots.json` + `vault.bin`, or edits/deletes `state.json`) is never slowed down by it, and gets zero benefit from it either way: their real obstacle is Argon2id plus your passcode's length, full stop. Don't rely on lockout for anything beyond "stop someone typing guesses at my keyboard."

> **The built-in recovery user is your safety net, not an optional extra.** `init` creates it by default specifically so a permanent lock is never a genuine dead end -- it, not "enrol a second person," is what makes `permanent` safe from the very first user. `--no-recovery` exists for people who understand the trade-off and want to opt out; most people shouldn't.

## Commands

| Command | What it does |
|---|---|
| `init <user> [--no-recovery]` | Create the vault; `<user>` is the first user. `--no-recovery` goes after `init` (it's specific to this command); global flags `--mouse`, `--lockout {escalating,permanent}`, `--anchor PATH` go before it |
| `enroll <admin> <new_user>` | Existing user authorises a new user with their own passcode |
| `revoke <admin> <target>` | Delete a user's slot and rotate the master key. Every other regular user must be re-enrolled; the recovery user is auto-reissued instead (cannot revoke the last user) |
| `rotate-key <admin>` | Rotate the master key with nobody revoked. Same re-enrollment/reissue rules as `revoke` |
| `set-lockout <user> {escalating,permanent}` | Change the lockout policy later (`permanent` refused below 2 users) |
| `read <user>` / `write <user>` | Decrypt and print / replace the stored text |
| `unlock-user <admin> <target>` | Clear someone else's lockout (admin can be a regular user or `recovery`) |
| `entry-mode <user> {any,mouse}` | Require mouse-only entry, or lift it (needs a valid passcode) |
| `log` | Print the audit log (`*` marks a mac-authenticated entry) |
| `verify [user]` | Check the hash chain; with a username, also checks that user's own entries' HMACs (prompts for their passcode) |

Vault data lives in `vault_data/` (change with `--dir`): `slots.json`, `vault.bin`, `audit.log`, `state.json`, `config.json`. **Never commit this directory.** The included `.gitignore` excludes it.

## Security model and limitations

This project went through one round of deliberate red-teaming (self-requested, against a disposable copy, documented here rather than glossed over). Five fixes came out of it; this section explains each one, including two real bugs found only by *running* the fixes end-to-end through the real CLI rather than trusting the unit tests alone.

**What it is good at**

| Threat | Defence |
|---|---|
| Someone steals `slots.json` + `vault.bin` and guesses offline | Argon2id (256 MiB) + long passphrase / 10+ digit codes |
| Someone edits the log to hide who entered, or forges an entry | Hash chain **and** per-user HMAC; `verify [user]` catches both |
| A leaked code needs to be traced | Each person has a unique code, and the log shows which code was used and when |
| One person must be removed, for real | `revoke` rotates the master key and re-encrypts the vault |
| An old backup or hand-edited config file is restored | AAD-bound `vault.bin`: decryption fails loudly instead of silently using stale settings |
| Guessing against the app | Escalating or permanent lockout, with a guaranteed recovery path |
| Keylogger on the PC | `--mouse`: no keystrokes exist |
| Camera or AI reading finger movement | Scrambled keypad: positions are independent of the digits |

### Fix 1 -- the log is now tamper-evident, not just tamper-detectable-sometimes

The hash chain alone only catches reordering or deleting a *middle* entry. It was always honest that pure tail truncation (deleting the newest N entries) is undetectable from the log file alone -- no local check can be, against an attacker who can edit every local file. Two real additions on top of the chain:

- **Per-user HMAC authenticity.** A successful entry carries `mac = HMAC(log_key, entry_hash)`. Verifying it needs that specific user's passcode, so a rewritten entry that still satisfies the hash chain (an attacker who recomputes every `prev`/`hash` after editing one entry) is still caught by `verify <user>`, because the attacker cannot produce a valid mac without the passcode.
- **Why the log key is deliberately NOT the AES-wrap KEK** (a real bug this caught): the obvious design derives the log-signing key from the same KEK used to wrap the master key. That breaks the moment `revoke`/`rotate-key` re-salts the admin's own slot -- which they legitimately must, for proper AES-GCM hygiene. A manual end-to-end CLI run (not just unit tests) surfaced exactly this: after one `rotate-key`, `verify me` reported `AUTHENTICITY FAILED for me at entry #0` even though nothing had actually been tampered with -- a false positive baked into the design. The fix: each slot also stores a `log_salt`, generated once and **carried forward unchanged** across every re-wrap. The log-signing key is `HMAC(passcode, log_salt)` -- cheap (one HMAC, not another Argon2id pass, since its job is authenticity rather than resisting offline brute force) and stable across rotation. A regression test (`test_authenticity_for_a_user_survives_that_users_own_key_rotation`) locks this in.
- **A failed attempt has no mac**, by definition -- there's no secret to authenticate with at the moment of a wrong guess. That's inherent, not an oversight.
- **`--anchor PATH`** stores the latest `{seq, hash}` externally after every write, so truncation becomes detectable -- but only if that path genuinely isn't reachable by the same attacker.

### Fix 2 -- revocation now actually revokes

`revoke`/`rotate-key` generate a brand-new master key, re-encrypt `vault.bin` under it, and re-wrap only the admin's own slot. Every other slot is deleted outright and needs re-enrolling. There's a cryptographic reason there's no gentler option: an attacker (or a just-revoked user) who already holds the *old* master key can compute anything publicly derivable from it regardless of whether their row still exists in `slots.json` -- a "lazy re-keying" scheme that stores some bridge value for absent users to pick up later is equally readable by them. Full, immediate rotation plus forced re-enrollment is the only version of this that's actually sound without an interactive re-keying protocol online with every other user at the moment of rotation.

- **The reserved `recovery` user is the one deliberate exception**, and this is the second real bug a full CLI run caught: `recovery` can never be re-enrolled through `enroll()` (it's a reserved username), so treating it like any other bystander meant a *routine* `rotate-key` silently and permanently destroyed the vault's only break-glass path. Fixed by special-casing it: if a recovery slot exists (and isn't itself the explicit revoke target), `revoke`/`rotate-key` automatically re-wrap it under the new master key with a **freshly generated** recovery passcode, print it once, and invalidate the old one -- exactly like every other slot, except it doesn't need a manual `enroll` to come back. Three regression tests cover this (`test_rotate_key_reissues_recovery_instead_of_orphaning_it`, `test_revoke_also_reissues_recovery`, `test_revoking_recovery_itself_does_not_reissue_it` for the case where an admin deliberately revokes `recovery` as a target to turn the feature off).
- **Still true:** someone who already copied the *old* master key and an old `vault.bin` before a rotation keeps that specific pair usable against itself, forever -- rotation only protects the *current* vault.bin, not historical copies an attacker already exfiltrated.

### Fix 3 -- one code policy, enforced where it can't be bypassed

Length and digit-floor rules used to live partly in the CLI layer (`validate_new_pad_code`), which meant calling the `Vault` API directly could skip them. `_check_code` now enforces all of it at the API layer itself: 8+ characters minimum; an all-digit code must be 10+ digits (roughly 10^10 guesses, decades of single-core work at ~0.45 s/attempt); a blocklist of common weak codes (`password`, `12345678`, `0000000000`, etc.); and a rejection of simple ascending/descending runs and all-same-character codes. Argon2id's memory cost was also raised from 64 MiB to 256 MiB (at 4 lanes), which roughly quadruples the memory an offline attacker needs per guess, at the cost of unlock taking about 0.45 s instead of 0.12 s on this machine.

### Fix 4 -- files are bound together; stale or edited settings can't apply silently

`vault.bin`'s AAD now includes a vault `epoch` counter plus SHA-256 hashes of the current `slots.json` and `config.json`. Any of the following now fails decryption loudly (raising a `VaultError` whose message says the vault is tampered, and logging `fail:vault_tampered`) instead of quietly succeeding with the wrong settings: hand-editing `config.json` or `slots.json` outside an authenticated operation; restoring any of these files from a backup taken before a rotation or a settings change; or splicing in an extra slot. `read()` specifically distinguishes this ("passcode was right, but the files don't match") from an ordinary wrong passcode, so the two failure modes aren't confused with each other.

### Fix 5 -- the self-brick problem and the honest limits

- **Lockout is an online throttle, full stop -- it has zero offline value.** Someone with direct access to `slots.json` + `vault.bin` is never slowed by it, and someone who can edit `state.json` or the system clock can bypass it outright. `state.json` is not a security boundary; Argon2id plus passcode length is the actual defence against offline guessing.
- **`init` creates a recovery user by default** (`--no-recovery` opts out), specifically so a permanent lockout is never a genuine dead end from the moment the vault exists -- this, not "remember to enrol someone else first," is what makes `--lockout permanent` safe to use immediately. `set_lockout(..., "permanent")` is refused outright with fewer than 2 slots, so the invariant holds even for changes made later.
- **Permanent lockout can still be abused by anyone who can run the program**: they can lock a known username on purpose just by guessing wrong 3 times. That's the price of a lock that never expires on its own; the recovery user (or another enrolled user) is the way back.

**Everything from the original design that still applies, unchanged:**

- **The scrambled keypad adds no secret entropy.** It only blocks observers who see your hands but not the screen. An observer who sees the layout **and** your fingers (or a screen recording or screenshot) recovers the code exactly. Use a privacy filter and keep the screen out of camera view. A test in the suite demonstrates this limit on purpose.
- **The log shows which code was used, not who typed it.** If a code is shared, the log blames its owner. Pair it with a physical factor if you need stronger attribution.
- **Python cannot wipe secrets from memory** reliably. Passcodes are plain `str` objects while in use.
- Only tested on Linux. The Windows key-reading path for `--pad` exists but is untested.

## Tests

```bash
python -m unittest -v
```

92 tests cover key slots, revocation and key rotation, tampering (log chain, log authenticity, and the vault/slots/config file binding), the recovery user (creation, reissue across rotation, clearing a permanent lock), the unified code policy, lockout timing (with a fake clock), unlock-user, the shuffle's uniformity, an observer model (finger movement alone vs. movement plus layout), and the real mouse window driven with real click events. The window tests are skipped without tkinter and a display. On headless Linux:

```bash
sudo apt install xvfb python3-tk
xvfb-run -a python3 -m unittest -v
```

## Project layout

```
passcode_vault.py        everything: keypad logic, mouse window, vault core, CLI
test_passcode_vault.py   tests
requirements.txt
.gitignore
```

`passcode_vault.py` is organised in four marked sections: (1) scrambled keypad logic, (2) mouse-only window, (3) vault core, (4) command line.
