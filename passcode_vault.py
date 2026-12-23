#!/usr/bin/env python3
"""
passcode_vault.py - multi-user passcode vault with key slots, a scrambled mouse-only keypad,
iPhone-style lockout and a tamper-evident audit log. Single file.

  * One random 256-bit MASTER KEY encrypts the vault (AES-256-GCM).
  * Every user has their own passcode. It is stretched with Argon2id into a key-encryption
    key (KEK) that wraps the master key with AES-256-GCM: one "slot" per user (LUKS-style).
    No passcode hash is stored; a code is correct iff the AES-GCM tag on its slot verifies.
  * Every attempt (success or fail) goes into a SHA-256 hash-chained log, so editing or
    deleting history is detectable and a leaked code can be traced to the user it was issued to.
  * Scrambled keypad (--pad in the terminal, --mouse as a clickable window): digit positions are
    reshuffled after every key press, so finger movement does not reveal the code.
  * Lockout like an iPhone: 3 wrong codes lock; each further wrong code escalates
    (1 min, 5 min, 15 min, 1 h) and the last step is permanent until ANOTHER enrolled user
    runs unlock-user.

Usage:   python passcode_vault.py --help        (see README.md)
Tests:   python -m unittest -v
Needs:   pip install argon2-cffi cryptography   (tkinter only for --mouse; Linux: python3-tk)
"""

import argparse
import base64
import getpass
import hashlib
import json
import math
import os
import secrets
import sys
import time
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    import tkinter as tk
except ImportError:  # only needed for --mouse
    tk = None


# =====================================================================================
# 1. SCRAMBLED KEYPAD LOGIC (shared by the terminal pad and the mouse pad)
# =====================================================================================
# Idea: the digits 0-9 are shown in a random arrangement. To enter a digit you press the
# key at that digit's POSITION, not the digit itself. After every key press the digits are
# reshuffled. An observer who only sees finger movement (or hears / films the keys) learns
# positions, which are independent of the code, so the movement says nothing about the code.
#
# What it does NOT do:
#   * It adds no secret entropy. A 10-digit code is still 10^10 possibilities.
#   * It does nothing if the observer can see the screen (layout) AND the fingers together.
#     Positions + layout = digits. Keep the layout readable only by the person at the pad.
#   * Eye / head movement while you search the grid can still leak which digit you want.
#
# Layout geometry matches a numeric keypad, so use a real numpad:
#         7 8 9        position 0 1 2
#         4 5 6        position 3 4 5
#         1 2 3        position 6 7 8
#         0            position 9
# Randomness comes from `secrets` (OS CSPRNG). Never swap it for `random`.

DIGITS = "0123456789"
POSITION_KEYS = "7894561230"      # physical key at position i (numpad geometry)
MIN_PAD_DIGITS = 10               # new pad codes: 10^10 guesses x ~0.12s Argon2 is ~38 core-years
MAX_LEN = 64

_rng = secrets.SystemRandom()


class PadError(Exception):
    pass


def new_layout() -> list:
    """Return a fresh uniformly random permutation of the digits 0-9."""
    digits = list(DIGITS)
    _rng.shuffle(digits)
    return digits


class PadSession:
    """One code entry. Holds the current layout and the digits entered so far."""

    def __init__(self, reshuffle_each_press: bool = True):
        self.reshuffle_each_press = reshuffle_each_press
        self._layout = new_layout()
        self._digits = []

    @property
    def layout(self) -> list:
        return list(self._layout)

    def __len__(self) -> int:
        return len(self._digits)

    def press(self, position: int) -> None:
        """User pressed the key at `position` (0-9). Record the digit shown there."""
        if isinstance(position, bool) or not isinstance(position, int) or not 0 <= position < 10:
            raise ValueError("position must be an integer 0-9")
        self._digits.append(self._layout[position])
        if self.reshuffle_each_press:
            self._layout = new_layout()

    def backspace(self) -> None:
        if self._digits:
            self._digits.pop()
        if self.reshuffle_each_press:
            self._layout = new_layout()

    def finish(self) -> str:
        code = "".join(self._digits)
        self._digits.clear()
        return code


def validate_new_pad_code(code: str) -> None:
    """Rule for NEW codes entered on the pad (enrolment). Digits only, long enough to resist
    offline guessing if the slot file is stolen."""
    if not code.isdigit() or not code.isascii():
        raise PadError("pad codes must be digits only")
    if len(code) < MIN_PAD_DIGITS:
        raise PadError(f"pad codes must be at least {MIN_PAD_DIGITS} digits")


def render(layout, entered: int, prompt: str = "Passcode") -> str:
    row = lambda ds: "   " + "   ".join(f"[{d}]" for d in ds)
    return "\n".join([
        f"{prompt}   entered: {'*' * entered}",
        "",
        row(layout[0:3]),
        row(layout[3:6]),
        row(layout[6:9]),
        row(layout[9:10]),
        "",
        "Press the NUMPAD KEY in the same position as your digit",
        "(not the digit itself).  Enter = done   Backspace = undo   Esc = cancel",
        "",
    ])


def collect_code(read_key, show, reshuffle_each_press: bool = True, max_len: int = MAX_LEN) -> str:
    """
    Core entry loop, independent of the terminal so it can be tested.
      read_key() -> one character
      show(layout, entered_count) -> draws the pad
    """
    s = PadSession(reshuffle_each_press)
    show(s.layout, len(s))
    while True:
        k = read_key()
        if k in ("\r", "\n"):
            return s.finish()
        if k == "\x03":
            raise KeyboardInterrupt
        if k == "\x1b":
            s.finish()
            raise PadError("cancelled")
        if k in ("\x7f", "\b"):
            s.backspace()
        elif k in POSITION_KEYS and len(s) < max_len:
            s.press(POSITION_KEYS.index(k))
        else:
            continue  # ignore unknown keys without redrawing
        show(s.layout, len(s))


# ---------------- real terminal ----------------
def _read_key() -> str:
    if os.name == "nt":
        import msvcrt
        return msvcrt.getwch()
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)  # no echo, no line buffering, Ctrl-C still works
        return os.read(fd, 1).decode("utf-8", "ignore")
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def terminal_pad(prompt: str = "Passcode", reshuffle_each_press: bool = True) -> str:
    """Interactive scrambled pad on the current terminal. Returns the digit string."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise PadError("the scrambled pad needs an interactive terminal")
    out = sys.stdout

    def show(layout, n):
        out.write("\033[H\033[J" + render(layout, n, prompt))
        out.flush()

    out.write("\033[?1049h")  # alternate screen: layouts never land in the scrollback
    try:
        return collect_code(_read_key, show, reshuffle_each_press)
    finally:
        out.write("\033[?1049l")
        out.flush()
        if os.name != "nt":
            import termios
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)  # drop stray escape bytes


# =====================================================================================
# 2. MOUSE-ONLY KEYPAD WINDOW (tkinter)
# =====================================================================================
# The passcode can only be entered by CLICKING digits on screen. The window binds no keyboard
# events and every widget is a Label (not focusable, not activated by Space/Enter), so typing
# does nothing. After every click the digits are reshuffled (section 1).
#
# What this defends against: keyloggers (no keystrokes exist), and anyone watching your hands
# on the keyboard. What it does NOT defend against: screen recording / screenshots / someone
# looking at the screen, since the digits must be visible to you. Use a privacy filter.
#
# tkinter ships with Python on Windows and macOS. Linux: sudo apt install python3-tk

BG, KEY, KEY_HOT = "#15161c", "#262833", "#3a3e52"
FG, MUTED, ACCENT, DANGER = "#e8e8ee", "#8b8fa3", "#4f8cff", "#c0504d"


class MousePad:
    def __init__(self, prompt="Passcode", reshuffle_each_press=True, max_len=MAX_LEN):
        if tk is None:
            raise PadError("the mouse pad needs tkinter (Linux: sudo apt install python3-tk)")
        try:
            self.root = tk.Tk()
        except tk.TclError as e:
            raise PadError(f"cannot open a window (no display?): {e}")
        self.session = PadSession(reshuffle_each_press)
        self.max_len = max_len
        self.result = None
        self.cancelled = False
        self._build(prompt)
        self._refresh()

    # ----- construction -----
    def _label(self, parent, text="", **kw):
        base = dict(text=text, bg=KEY, fg=FG, cursor="hand2",
                    font=("TkDefaultFont", 20, "bold"), width=4)
        base.update(kw)
        return tk.Label(parent, **base)

    def _hover(self, widget, normal=KEY):
        widget.bind("<Enter>", lambda e: widget.config(bg=KEY_HOT))
        widget.bind("<Leave>", lambda e: widget.config(bg=normal))

    def _build(self, prompt):
        r = self.root
        r.title("Passcode")
        r.configure(bg=BG, padx=22, pady=18)
        r.resizable(False, False)
        r.protocol("WM_DELETE_WINDOW", self._cancel)
        try:
            r.attributes("-topmost", True)
        except tk.TclError:
            pass
        tk.Label(r, text=prompt, bg=BG, fg=FG, font=("TkDefaultFont", 13, "bold")).pack()
        tk.Label(r, text="Click the digits. The keyboard is disabled.", bg=BG, fg=MUTED,
                 font=("TkDefaultFont", 9)).pack(pady=(2, 8))
        self.dots = tk.Label(r, text="", bg=BG, fg=ACCENT, font=("TkDefaultFont", 16), height=1)
        self.dots.pack(pady=(0, 8))

        grid = tk.Frame(r, bg=BG)
        grid.pack()
        self.keys = []
        for i in range(10):
            row, col = (i // 3, i % 3) if i < 9 else (3, 1)
            k = self._label(grid)
            k.grid(row=row, column=col, padx=5, pady=5, ipadx=10, ipady=10)
            k.bind("<Button-1>", lambda e, i=i: self._press(i))
            self._hover(k)
            self.keys.append(k)

        self.undo_btn = self._label(grid, "Undo", font=("TkDefaultFont", 11), fg=MUTED)
        self.undo_btn.grid(row=3, column=0, padx=5, pady=5, sticky="nsew")
        self.undo_btn.bind("<Button-1>", lambda e: self._undo())
        self._hover(self.undo_btn)

        self.ok_btn = self._label(grid, "OK", font=("TkDefaultFont", 13, "bold"), bg=ACCENT)
        self.ok_btn.grid(row=3, column=2, padx=5, pady=5, sticky="nsew")
        self.ok_btn.bind("<Button-1>", lambda e: self._ok())

        self.cancel_btn = tk.Label(r, text="Cancel", bg=BG, fg=DANGER, cursor="hand2",
                                   font=("TkDefaultFont", 10))
        self.cancel_btn.pack(pady=(10, 0))
        self.cancel_btn.bind("<Button-1>", lambda e: self._cancel())

        r.update_idletasks()
        x = (r.winfo_screenwidth() - r.winfo_reqwidth()) // 2
        y = (r.winfo_screenheight() - r.winfo_reqheight()) // 3
        r.geometry(f"+{x}+{y}")

    # ----- behaviour -----
    def _refresh(self):
        for key, digit in zip(self.keys, self.session.layout):
            key.config(text=digit)
        n = len(self.session)
        self.dots.config(text=" ".join("●" * n) if n else "·")

    def _press(self, position):
        if len(self.session) < self.max_len:
            self.session.press(position)
            self._refresh()

    def _undo(self):
        self.session.backspace()
        self._refresh()

    def _ok(self):
        if len(self.session) == 0:
            return
        self.result = self.session.finish()
        self.root.destroy()

    def _cancel(self):
        self.session.finish()
        self.cancelled = True
        self.root.destroy()

    def run(self) -> str:
        self.root.mainloop()
        if self.cancelled or self.result is None:
            raise PadError("cancelled")
        return self.result


def mouse_pad(prompt="Passcode", reshuffle_each_press=True) -> str:
    """Open the mouse-only pad, block until OK/Cancel, return the digit string."""
    return MousePad(prompt, reshuffle_each_press).run()


# =====================================================================================
# 3. VAULT CORE: key slots, AES-256-GCM, Argon2id, lockout, hash-chained audit log
# =====================================================================================
MIN_CODE_LEN = 8
ENTRY_MODES = ("any", "mouse")
DEFAULT_KDF = {"t": 3, "m": 65536, "p": 2}  # Argon2id: 3 passes, 64 MiB, 2 lanes
GENESIS = "0" * 64

# Lockout policy, iPhone style. After `max_fails` consecutive wrong codes the user is locked,
# and EVERY further wrong code moves one step down this list. None = locked permanently
# (until another enrolled user runs unlock-user). A correct code resets the counter.
ESCALATING = (60, 300, 900, 3600, None)   # 3 fails: 1 min, then 5 min, 15 min, 1 h, forever
PERMANENT = (None,)                       # 3 fails: locked forever
LOCKOUTS = {"escalating": ESCALATING, "permanent": PERMANENT}


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, path="vault_data", kdf=None, max_fails=3, lock_schedule=None,
                 lock_seconds=None):
        self.dir = Path(path)
        self.kdf = kdf or DEFAULT_KDF
        self.max_fails = max_fails
        if lock_schedule is not None:
            self.lock_schedule = tuple(lock_schedule)
        elif lock_seconds is not None:           # old style: same lock length every time
            self.lock_schedule = (lock_seconds,)
        else:
            self.lock_schedule = None            # use the vault's own config (default escalating)
        self.slots_file = self.dir / "slots.json"
        self.vault_file = self.dir / "vault.bin"
        self.state_file = self.dir / "state.json"
        self.log_file = self.dir / "audit.log"
        self.config_file = self.dir / "config.json"

    # ---------- crypto helpers ----------
    def _kek(self, code: str, salt: bytes, p: dict) -> bytes:
        return hash_secret_raw(
            secret=code.encode(), salt=salt,
            time_cost=p["t"], memory_cost=p["m"], parallelism=p["p"],
            hash_len=32, type=Type.ID,
        )

    def _wrap(self, user: str, code: str, master: bytes) -> dict:
        salt, nonce = os.urandom(16), os.urandom(12)
        kek = self._kek(code, salt, self.kdf)
        ct = AESGCM(kek).encrypt(nonce, master, b"slot-v1|" + user.encode())
        return {"salt": b64e(salt), "nonce": b64e(nonce), "wrapped": b64e(ct), "kdf": self.kdf}

    def _unwrap(self, user: str, code: str):
        """Return master key if (user, code) is valid, else None."""
        slots = self._load(self.slots_file, {})
        slot = slots.get(user)
        if slot is None:
            # burn the same CPU/memory as a real attempt so timing doesn't reveal valid usernames
            self._kek(code, b"\x00" * 16, self.kdf)
            return None
        kek = self._kek(code, b64d(slot["salt"]), slot["kdf"])
        try:
            return AESGCM(kek).decrypt(b64d(slot["nonce"]), b64d(slot["wrapped"]),
                                       b"slot-v1|" + user.encode())
        except InvalidTag:
            return None

    # ---------- storage helpers ----------
    def _load(self, f: Path, default):
        return json.loads(f.read_text()) if f.exists() else default

    def _save(self, f: Path, obj):
        tmp = f.with_suffix(f.suffix + ".tmp")
        tmp.write_text(json.dumps(obj, indent=2))
        os.replace(tmp, f)

    def _encrypt_vault(self, master: bytes, data: bytes):
        nonce = os.urandom(12)
        self.vault_file.write_bytes(nonce + AESGCM(master).encrypt(nonce, data, b"vault-v1"))

    def _decrypt_vault(self, master: bytes) -> bytes:
        raw = self.vault_file.read_bytes()
        return AESGCM(master).decrypt(raw[:12], raw[12:], b"vault-v1")

    # ---------- audit log (hash chain) ----------
    def _last_hash(self) -> str:
        if not self.log_file.exists():
            return GENESIS
        lines = self.log_file.read_text().splitlines()
        return json.loads(lines[-1])["hash"] if lines else GENESIS

    @staticmethod
    def _entry_hash(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def _log(self, user: str, event: str, result: str):
        entry = {"ts": round(time.time(), 3), "user": user, "event": event,
                 "result": result, "prev": self._last_hash()}
        entry["hash"] = self._entry_hash(entry)
        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def verify_log(self):
        """Return (ok, index_of_first_bad_entry_or_None)."""
        prev = GENESIS
        if not self.log_file.exists():
            return True, None
        for i, line in enumerate(self.log_file.read_text().splitlines()):
            e = json.loads(line)
            if e["prev"] != prev or e["hash"] != self._entry_hash(e):
                return False, i
            prev = e["hash"]
        return True, None

    def read_log(self):
        if not self.log_file.exists():
            return []
        return [json.loads(l) for l in self.log_file.read_text().splitlines()]

    # ---------- lockout ----------
    def _schedule(self):
        if self.lock_schedule is not None:
            return self.lock_schedule
        return LOCKOUTS[self._load(self.config_file, {}).get("lockout", "escalating")]

    def lock_status(self, user: str):
        """None if the user may try now, else seconds left (math.inf = permanent lock)."""
        st = self._load(self.state_file, {}).get(user, {})
        if st.get("permanent"):
            return math.inf
        left = st.get("locked_until", 0) - time.time()
        return left if left > 0 else None

    def log_blocked(self, user: str):
        """Record an attempt that was refused because the user is locked."""
        self._log(user, "unlock", "fail:locked")

    def _record_fail(self, user: str):
        state = self._load(self.state_file, {})
        st = state.setdefault(user, {"fails": 0, "locked_until": 0, "permanent": False})
        st["fails"] += 1
        if st["fails"] >= self.max_fails:
            schedule = self._schedule()
            step = min(st["fails"] - self.max_fails + 1, len(schedule)) - 1
            seconds = schedule[step]
            if seconds is None:
                st["permanent"] = True
                self._log(user, "lockout", "permanent")
            else:
                st["locked_until"] = time.time() + seconds
                self._log(user, "lockout", f"locked {seconds}s")
        self._save(self.state_file, state)

    def _record_success(self, user: str):
        state = self._load(self.state_file, {})
        state[user] = {"fails": 0, "locked_until": 0, "permanent": False}
        self._save(self.state_file, state)

    # ---------- public API ----------
    @staticmethod
    def _check_code(code: str):
        if len(code) < MIN_CODE_LEN:
            raise VaultError(f"passcode must be at least {MIN_CODE_LEN} characters")

    def init(self, user: str, code: str, entry_mode: str = "any", lockout: str = "escalating"):
        if self.slots_file.exists():
            raise VaultError("vault already exists")
        if entry_mode not in ENTRY_MODES:
            raise VaultError(f"entry mode must be one of {ENTRY_MODES}")
        if lockout not in LOCKOUTS:
            raise VaultError(f"lockout must be one of {tuple(LOCKOUTS)}")
        self._check_code(code)
        self.dir.mkdir(parents=True, exist_ok=True)
        master = os.urandom(32)
        self._save(self.slots_file, {user: self._wrap(user, code, master)})
        self._encrypt_vault(master, b"")
        self._save(self.config_file, {"entry": entry_mode, "lockout": lockout})
        self._log(user, "init", f"ok:{entry_mode}:{lockout}")

    def entry_mode(self) -> str:
        """'mouse' = the CLI only accepts codes from the on-screen mouse pad; 'any' = no rule."""
        return self._load(self.config_file, {}).get("entry", "any")

    def set_entry_mode(self, user: str, code: str, mode: str) -> bool:
        if mode not in ENTRY_MODES:
            raise VaultError(f"entry mode must be one of {ENTRY_MODES}")
        if self.unlock(user, code) is None:
            return False
        cfg = self._load(self.config_file, {})
        cfg["entry"] = mode
        self._save(self.config_file, cfg)
        self._log(user, "entry-mode", f"ok:{mode}")
        return True

    def unlock_user(self, admin: str, admin_code: str, target: str) -> bool:
        """Clear another user's lockout (including a permanent one). Needs a valid, unlocked,
        DIFFERENT user, so a locked-out person cannot unlock themselves."""
        if admin == target:
            raise VaultError("another enrolled user must unlock you")
        if target not in self._load(self.slots_file, {}):
            raise VaultError("no such user")
        if self.unlock(admin, admin_code) is None:
            return False
        state = self._load(self.state_file, {})
        state[target] = {"fails": 0, "locked_until": 0, "permanent": False}
        self._save(self.state_file, state)
        self._log(admin, "unlock-user", f"ok:{target}")
        return True

    def unlock(self, user: str, code: str):
        """Return the master key on success, None on failure. Always logs."""
        if self.lock_status(user) is not None:
            self._log(user, "unlock", "fail:locked")
            return None
        master = self._unwrap(user, code)
        if master is None:
            known = user in self._load(self.slots_file, {})
            self._log(user, "unlock", "fail:bad_code" if known else "fail:unknown_user")
            if known:
                self._record_fail(user)
            return None
        self._record_success(user)
        self._log(user, "unlock", "ok")
        return master

    def read(self, user: str, code: str):
        master = self.unlock(user, code)
        return None if master is None else self._decrypt_vault(master)

    def write(self, user: str, code: str, data: bytes) -> bool:
        master = self.unlock(user, code)
        if master is None:
            return False
        self._encrypt_vault(master, data)
        self._log(user, "write", "ok")
        return True

    def enroll(self, admin: str, admin_code: str, new_user: str, new_code: str) -> bool:
        """An existing user authorises a new user (new slot wraps the same master key)."""
        self._check_code(new_code)
        slots = self._load(self.slots_file, {})
        if new_user in slots:
            raise VaultError("user already exists")
        master = self.unlock(admin, admin_code)
        if master is None:
            return False
        slots[new_user] = self._wrap(new_user, new_code, master)
        self._save(self.slots_file, slots)
        self._log(admin, "enroll", f"ok:{new_user}")
        return True

    def revoke(self, admin: str, admin_code: str, target: str) -> bool:
        """Delete a user's slot. They can no longer unlock; everyone else is unaffected."""
        slots = self._load(self.slots_file, {})
        if target not in slots:
            raise VaultError("no such user")
        if len(slots) == 1:
            raise VaultError("cannot revoke the last user")
        if self.unlock(admin, admin_code) is None:
            return False
        del slots[target]
        self._save(self.slots_file, slots)
        self._log(admin, "revoke", f"ok:{target}")
        return True


# =====================================================================================
# 4. COMMAND LINE
# =====================================================================================
def _ask(prompt):
    return getpass.getpass(prompt)


def _make_askers(mode: str):
    """mode: 'plain' (hidden keyboard entry), 'pad' (scrambled pad in the terminal) or
    'mouse' (clickable window, keyboard ignored). Returns (ask, ask_new). ask_new is for NEW
    codes: pad and mouse modes enforce digits-only, a minimum length, and ask twice because
    scrambled entry makes typos easy."""
    if mode == "plain":
        return _ask, _ask
    pad = mouse_pad if mode == "mouse" else terminal_pad

    def ask(prompt):
        return pad(prompt.rstrip(": "))

    def ask_new(prompt):
        first = pad(prompt.rstrip(": "))
        validate_new_pad_code(first)
        if pad("Confirm " + prompt.rstrip(": ")) != first:
            raise VaultError("the two entries did not match")
        return first

    return ask, ask_new


def _lock_message(left) -> str:
    if left == math.inf:
        return ("LOCKED permanently. Another enrolled user must run:\n"
                "  unlock-user <their name> <your name>")
    h, rem = divmod(int(left) + 1, 3600)
    m, s = divmod(rem, 60)
    return f"LOCKED. Try again in {h}:{m:02}:{s:02}" if h else f"LOCKED. Try again in {m}:{s:02}"


def _gate(v: Vault, user: str):
    """Before any prompt: refuse (and log the attempt) if this user is locked out."""
    left = v.lock_status(user)
    if left is not None:
        v.log_blocked(user)
        sys.exit(_lock_message(left))


def _deny(v: Vault, user: str):
    msg = "ACCESS DENIED"
    left = v.lock_status(user)
    if left is not None:  # this failure just triggered a lock
        msg += "\n" + _lock_message(left)
    sys.exit(msg)


# which argument names the user who must authenticate for each command
AUTH_ARG = {"read": "user", "write": "user", "entry-mode": "user",
            "enroll": "admin", "revoke": "admin", "unlock-user": "admin"}


def main():
    ap = argparse.ArgumentParser(description="Multi-user passcode vault")
    ap.add_argument("--dir", default="vault_data", help="vault directory")
    ap.add_argument("--pad", action="store_true",
                    help="enter digit codes on a scrambled keypad in the terminal (use a real numpad)")
    ap.add_argument("--mouse", action="store_true",
                    help="enter digit codes by clicking a scrambled on-screen keypad; keyboard "
                         "ignored. With 'init' the whole vault becomes mouse-only")
    ap.add_argument("--lockout", choices=sorted(LOCKOUTS), default="escalating",
                    help="only with 'init': escalating = 3 fails locks 1m, then 5m, 15m, 1h, then "
                         "forever; permanent = 3 fails locks forever (default: escalating)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, extra in [("init", ["user"]), ("read", ["user"]), ("write", ["user"]),
                        ("enroll", ["admin", "new_user"]), ("revoke", ["admin", "target"]),
                        ("unlock-user", ["admin", "target"]), ("entry-mode", ["user", "mode"]),
                        ("log", []), ("verify", [])]:
        p = sub.add_parser(name)
        for a in extra:
            p.add_argument(a)
    a = ap.parse_args()
    v = Vault(a.dir)

    # a vault set to mouse-only ignores --pad / plain keyboard entry
    mode = "mouse" if (a.mouse or v.entry_mode() == "mouse") else ("pad" if a.pad else "plain")
    ask, ask_new = _make_askers(mode)

    try:
        if a.cmd in AUTH_ARG:
            _gate(v, getattr(a, AUTH_ARG[a.cmd]))

        if a.cmd == "init":
            v.init(a.user, ask_new("Passcode: "),
                   entry_mode="mouse" if a.mouse else "any", lockout=a.lockout)
            print(f"Vault created. First user: {a.user}  "
                  f"(entry: {'mouse-only' if a.mouse else 'any'}, lockout: {a.lockout})")
        elif a.cmd == "read":
            data = v.read(a.user, ask("Passcode: "))
            if data is None:
                _deny(v, a.user)
            print(data.decode() or "(vault is empty)")
        elif a.cmd == "write":
            code = ask("Passcode: ")
            print("Enter text, finish with Ctrl-D:")
            text = sys.stdin.read().encode()
            if not v.write(a.user, code, text):
                _deny(v, a.user)
        elif a.cmd == "enroll":
            admin_code = ask(f"{a.admin}'s passcode: ")
            new_code = ask_new(f"New passcode for {a.new_user}: ")
            if not v.enroll(a.admin, admin_code, a.new_user, new_code):
                _deny(v, a.admin)
            print("Enrolled.")
        elif a.cmd == "revoke":
            if not v.revoke(a.admin, ask(f"{a.admin}'s passcode: "), a.target):
                _deny(v, a.admin)
            print("Revoked.")
        elif a.cmd == "unlock-user":
            if not v.unlock_user(a.admin, ask(f"{a.admin}'s passcode: "), a.target):
                _deny(v, a.admin)
            print(f"Unlocked {a.target}.")
        elif a.cmd == "entry-mode":
            if not v.set_entry_mode(a.user, ask("Passcode: "), a.mode):
                _deny(v, a.user)
            print(f"Entry mode is now: {a.mode}")
        elif a.cmd == "log":
            for e in v.read_log():
                t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"]))
                print(f"{t}  {e['user']:<12} {e['event']:<11} {e['result']}")
        elif a.cmd == "verify":
            ok, bad = v.verify_log()
            print("LOG OK" if ok else f"LOG TAMPERED at entry #{bad}")
            sys.exit(0 if ok else 1)
    except (VaultError, PadError) as e:
        sys.exit(f"error: {e}")
    except KeyboardInterrupt:
        sys.exit("cancelled")


if __name__ == "__main__":
    main()
