# Passcode Vault

A multi-user encrypted vault where **every person has their own passcode** to the same secret, so a leaked code can be traced to the person it was issued to, and one person can be cut off without affecting anyone else.

Built in one Python file. Inspired by a simple question: if five people can enter the same lab, how do you find out who leaked the code without putting cameras everywhere?

> **Status:** educational / portfolio project. It uses vetted crypto libraries (`argon2-cffi`, `cryptography`) and does not invent any cryptography, but it has not been independently audited. Do not use it to protect anything you cannot afford to lose.

## Features

- **Per-user passcodes, one master key.** LUKS-style key slots: each user's passcode unlocks the same master key.
- **No stored passcode hashes.** A code is correct only if it decrypts that user's slot (AES-256-GCM tag verifies).
- **Tamper-evident audit log.** Every attempt, success or failure, is chained with SHA-256. Editing or deleting history is detected by `verify`.
- **Revocation without re-keying others.** Delete one slot and only that person loses access.
- **Scrambled keypad.** Digit positions are re-randomised after every key press, so finger movement, key sounds or hand video do not reveal the code.
- **Mouse-only mode.** The passcode can only be entered by clicking digits in a window; the keyboard is ignored. A vault can enforce this for all its users.
- **iPhone-style lockout.** 3 wrong codes lock a user; each further wrong code locks for longer; the last step is permanent until another enrolled user unlocks them.
- **Single file, two dependencies.**

## How it works

```
ENROLL (once per person)
  passcode --Argon2id(+random salt)--> KEK (32 bytes)
  MASTER KEY (random, same for everyone)
        --AES-256-GCM encrypt with KEK--> SLOT {salt, nonce, wrapped key}
        (slot is bound to the user id as AAD, so it cannot be copied under another name)

UNLOCK
  (user, passcode) --> that user's slot --> Argon2id --> KEK --> AES-GCM decrypt
      tag verifies  -> MASTER KEY -> decrypt vault.bin -> log "ok"
      tag fails     -> fail counter +1 -> log "fail:bad_code" -> maybe lock

AUDIT LOG
  entry0 --> entry1 --> entry2 --> ...     each entry stores the previous entry's hash
  H = SHA-256(ts, user, event, result, prev)
```

| Job | Algorithm |
|---|---|
| Passcode to key | Argon2id, 3 passes, 64 MiB, 2 lanes, 16-byte random salt (about 0.12 s per attempt on a laptop) |
| Wrap master key, encrypt vault | AES-256-GCM, fresh random 96-bit nonce each time |
| Check a passcode | The GCM tag. No hash is stored. |
| Log integrity | SHA-256 hash chain |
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
python passcode_vault.py init me

# Give someone their OWN passcode (you authorise it with yours)
python passcode_vault.py enroll me wife
python passcode_vault.py enroll me chief

# Store and read the secret (write ends with Ctrl-D)
python passcode_vault.py write me
python passcode_vault.py read wife

# Who tried, when, and did it work?
python passcode_vault.py log
python passcode_vault.py verify          # LOG OK / LOG TAMPERED at entry #N

# Cut one person off; everyone else is unaffected
python passcode_vault.py revoke me chief
```

Normal passcodes are any text of 8 or more characters. Use a long passphrase.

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

New pad/mouse passcodes must be **digits only, at least 10 digits, entered twice** (10 digits is about 10^10 guesses; at about 0.12 s each that is decades of single-core work for an offline attacker).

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
- `python passcode_vault.py --lockout permanent init me` makes the 3rd wrong code lock forever. The choice is fixed when the vault is created.
- A locked user cannot even open the pad, and the refused attempt is still written to the audit log.
- A permanent lock is cleared only by a **different** enrolled user: `python passcode_vault.py unlock-user me wife`. You cannot unlock yourself, and the unlock is logged.
- Lockout is per user and survives restarts (`state.json`).

> **Enrol at least two users before relying on a permanent lock.** If the only user is permanently locked, there is no way to recover inside the app.

## Commands

| Command | What it does |
|---|---|
| `init <user>` | Create the vault; `<user>` is the first user. Flags (before `init`): `--mouse`, `--lockout {escalating,permanent}` |
| `enroll <admin> <new_user>` | Existing user authorises a new user with their own passcode |
| `revoke <admin> <target>` | Delete a user's slot (cannot revoke the last user) |
| `read <user>` / `write <user>` | Decrypt and print / replace the stored text |
| `unlock-user <admin> <target>` | Clear someone else's lockout |
| `entry-mode <user> {any,mouse}` | Require mouse-only entry, or lift it (needs a valid passcode) |
| `log` / `verify` | Print the audit log / check the hash chain |

Vault data lives in `vault_data/` (change with `--dir`): `slots.json`, `vault.bin`, `audit.log`, `state.json`, `config.json`. **Never commit this directory.** The included `.gitignore` excludes it.

## Security model and limitations

**What it is good at**

| Threat | Defence |
|---|---|
| Someone steals `slots.json` + `vault.bin` and guesses offline | Argon2id + long passphrase / 10+ digit codes |
| Someone edits the log to hide who entered | Hash chain; `verify` shows the first bad entry |
| A leaked code needs to be traced | Each person has a unique code, and the log shows which code was used and when |
| One person must be removed | `revoke` deletes only their slot |
| Keylogger on the PC | `--mouse`: no keystrokes exist |
| Camera or AI reading finger movement | Scrambled keypad: positions are independent of the digits |
| Guessing against the app | Escalating or permanent lockout |

**What it does not do. Please read this.**

- **The scrambled keypad adds no secret entropy.** It only blocks observers who see your hands but not the screen. An observer who sees the layout **and** your fingers (or a screen recording or screenshot) recovers the code exactly. Use a privacy filter and keep the screen out of camera view. Eye and head movement while you search the grid can also leak digits. A test in the suite demonstrates this limit on purpose.
- **Lockout protects the app, not the files.** Someone who copies `slots.json` and guesses offline never meets the lockout. Anyone who can edit `state.json` or change the PC clock can also bypass it. Real protection against offline guessing is Argon2id plus a long code.
- **The log shows which code was used, not who typed it.** If a code is shared, the log blames its owner. Pair it with a physical factor if you need stronger attribution.
- **A rewritten log is only partly detectable.** An attacker with file access can rebuild the whole chain. Copy the latest hash somewhere off the machine if that matters to you.
- **Revoking a user does not re-key the vault.** Someone who already copied the master key or an old `vault.bin` and slot still has them.
- **Permanent lockout can be abused.** Anyone who can run the program can lock a known username by guessing wrong. That is the price of a lock that never expires.
- **Python cannot wipe secrets from memory** reliably. Passcodes are plain `str` objects while in use.
- Only tested on Linux. The Windows key-reading path for `--pad` exists but is untested.

## Tests

```bash
python -m unittest -v
```

58 tests cover key slots, revocation, tampering, lockout timing (with a fake clock), unlock-user, the shuffle's uniformity, an observer model (finger movement alone vs. movement plus layout), and the real mouse window driven with real click events. The window tests are skipped without tkinter and a display. On headless Linux:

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
