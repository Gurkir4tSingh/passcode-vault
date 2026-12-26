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
import hmac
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
# Argon2id: 3 passes, 256 MiB, 4 lanes. Raised from 64 MiB/2 lanes after a security review
# flagged offline guessing as the main real risk; see README for the measured timing.
DEFAULT_KDF = {"t": 3, "m": 262144, "p": 4}
GENESIS = "0" * 64
LOG_HMAC_CONTEXT = b"audit-log-v1"
RESERVED_USERNAMES = ("recovery",)

# Lockout policy, iPhone style. After `max_fails` consecutive wrong codes the user is locked,
# and EVERY further wrong code moves one step down this list. None = locked permanently
# (until another enrolled user runs unlock-user). A correct code resets the counter.
#
# IMPORTANT: this is an ONLINE throttle only. It slows down someone guessing through THIS
# PROGRAM's own CLI. It has ZERO effect on someone who copies slots.json/vault.bin and writes
# their own script to guess offline -- state.json (where lockout counters live) is not a
# security boundary, and anyone who can edit files can simply reset their own counter. The
# real defence against offline guessing is Argon2id plus a long/high-entropy passcode.
ESCALATING = (60, 300, 900, 3600, None)   # 3 fails: 1 min, then 5 min, 15 min, 1 h, forever
PERMANENT = (None,)                       # 3 fails: locked forever
LOCKOUTS = {"escalating": ESCALATING, "permanent": PERMANENT}

# A small, deliberately non-exhaustive blocklist of codes that are far more guessable than
# their length suggests. This is defence in depth on top of the length/digit-floor checks
# below, not a substitute for them.
COMMON_WEAK_CODES = frozenset({
    "password", "passw0rd", "letmein", "iloveyou", "qwertyui", "qwerty123", "changeme",
    "00000000", "11111111", "12345678", "87654321",
    "0000000000", "1111111111", "1234567890", "0123456789", "9876543210",
})


def _is_simple_run(code: str) -> bool:
    """True for a monotonic run like '12345678', '87654321' or '0123456789' (digits wrap
    9->0), or 'abcdefgh'. These look varied but are trivial to guess."""
    if len(code) < 4:
        return False

    def step(a, b):
        d = ord(b) - ord(a)
        if code.isdigit():
            d %= 10
            if d > 5:
                d -= 10
        return d

    s0 = step(code[0], code[1])
    if s0 not in (1, -1):
        return False
    return all(step(code[i], code[i + 1]) == s0 for i in range(len(code) - 1))


def _generate_recovery_code() -> str:
    """A long random code for the auto-created 'recovery' user. Unambiguous alphabet (no
    0/O/1/I/L), ~100 bits of entropy -- meant to be written down once and stored off this
    computer, not memorised."""
    alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(4)]
    return "-".join(groups)


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, path="vault_data", kdf=None, max_fails=3, lock_schedule=None,
                 lock_seconds=None, anchor_file=None):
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
        # Optional external anchor (see README "Truncation"). Put this path OUTSIDE vault_data
        # -- a synced folder, a USB drive, another machine -- or it protects nothing, since an
        # attacker who can edit vault_data can edit a same-disk anchor just as easily.
        self.anchor_file = Path(anchor_file) if anchor_file else None

    # ---------- crypto helpers ----------
    def _kek(self, code: str, salt: bytes, p: dict) -> bytes:
        return hash_secret_raw(
            secret=code.encode(), salt=salt,
            time_cost=p["t"], memory_cost=p["m"], parallelism=p["p"],
            hash_len=32, type=Type.ID,
        )

    def _wrap(self, user: str, code: str, master: bytes, log_salt: bytes = None) -> dict:
        """log_salt is normally fresh (a brand-new user). When RE-wrapping an existing user's
        own slot under a new master key (revoke/rotate-key), the caller passes that user's
        EXISTING log_salt through unchanged -- see _log_key_for() for why: the AES-wrap salt
        rotating on every re-wrap is correct and necessary, but it must not also silently
        invalidate every log entry that user authenticated before the rotation."""
        salt, nonce = os.urandom(16), os.urandom(12)
        kek = self._kek(code, salt, self.kdf)
        ct = AESGCM(kek).encrypt(nonce, master, b"slot-v1|" + user.encode())
        if log_salt is None:
            log_salt = os.urandom(16)
        return {"salt": b64e(salt), "nonce": b64e(nonce), "wrapped": b64e(ct), "kdf": self.kdf,
                "log_salt": b64e(log_salt)}

    def _unwrap_with_kek(self, user: str, code: str):
        """Return (kek, master) if (user, code) is valid, else (None, None). No side effects
        (no logging, no lockout bookkeeping) -- used both by the real unlock path and by
        read-only authenticity checks in verify_log()."""
        slots = self._load(self.slots_file, {})
        slot = slots.get(user)
        if slot is None:
            # burn the same CPU/memory as a real attempt so timing doesn't reveal valid usernames
            self._kek(code, b"\x00" * 16, self.kdf)
            return None, None
        kek = self._kek(code, b64d(slot["salt"]), slot["kdf"])
        try:
            master = AESGCM(kek).decrypt(b64d(slot["nonce"]), b64d(slot["wrapped"]),
                                         b"slot-v1|" + user.encode())
        except InvalidTag:
            return None, None
        return kek, master

    def _unwrap(self, user: str, code: str):
        return self._unwrap_with_kek(user, code)[1]

    def _kek_for(self, user: str, code: str) -> bytes:
        """Recompute this user's current KEK. Caller must already know `code` is valid."""
        return self._unwrap_with_kek(user, code)[0]

    def _log_key_for(self, user: str, code: str):
        """Stable per-user log-authentication key. Deliberately independent of the AES-wrap
        KEK above: that KEK's salt legitimately changes on revoke/rotate-key (a fresh salt
        per re-wrap is correct AES-GCM hygiene), but a log-signing key tied to it would mean
        every entry a user authenticated BEFORE a rotation silently stops verifying after one
        -- a false "forged" reading with nothing actually wrong. log_salt is generated once
        per user and carried forward unchanged across re-wraps (see _wrap()), so this key
        -- and therefore every past entry's signature -- survives rotation. It is cheap
        (one HMAC, not Argon2) since its job is authenticity, not resisting offline brute
        force of the passcode itself; that job is the AES-wrap KEK's. Returns None if `user`
        doesn't exist. Does NOT itself check that `code` is correct for `user` -- callers
        that need that guarantee (verify_log) must check with _unwrap/_unwrap_with_kek first."""
        slots = self._load(self.slots_file, {})
        slot = slots.get(user)
        if slot is None:
            return None
        return hmac.new(code.encode(), LOG_HMAC_CONTEXT + b64d(slot["log_salt"]),
                        hashlib.sha256).digest()

    def _vault_aad(self) -> bytes:
        """AAD for vault.bin, binding it to the CURRENT slots.json and config.json. If either
        file is edited by anything other than this module's own authenticated operations,
        this AAD no longer matches what vault.bin was encrypted under, and decryption fails
        loudly (see read()) instead of silently running with tampered settings."""
        cfg = self._load(self.config_file, {})
        slots_hash = (hashlib.sha256(self.slots_file.read_bytes()).hexdigest()
                     if self.slots_file.exists() else "none")
        config_hash = hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()
        epoch = cfg.get("epoch", 0)
        return f"vault-v2|epoch:{epoch}|slots:{slots_hash}|config:{config_hash}".encode()

    # ---------- storage helpers ----------
    def _load(self, f: Path, default):
        return json.loads(f.read_text()) if f.exists() else default

    def _save(self, f: Path, obj):
        tmp = f.with_name(f.name + ".tmp")
        tmp.write_text(json.dumps(obj, indent=2))
        os.replace(tmp, f)

    def _encrypt_vault(self, master: bytes, data: bytes):
        nonce = os.urandom(12)
        self.vault_file.write_bytes(nonce + AESGCM(master).encrypt(nonce, data, self._vault_aad()))

    def _decrypt_vault(self, master: bytes) -> bytes:
        raw = self.vault_file.read_bytes()
        return AESGCM(master).decrypt(raw[:12], raw[12:], self._vault_aad())

    # ---------- audit log: hash chain + per-user HMAC + monotonic seq ----------
    #
    # Every entry is hash-chained as before (prev/hash), which alone already detects
    # reordering or deleting a MIDDLE entry (a later entry's "prev" stops matching).
    #
    # On top of that, entries written during an AUTHENTICATED operation (a successful
    # unlock, write, enroll, revoke, ...) also carry an HMAC keyed by a log-key derived from
    # THAT SPECIFIC USER's own KEK (not the shared master key -- see README for why: a shared
    # master-key-derived MAC would let any enrolled user forge entries for any OTHER user,
    # which defeats the point of per-user attribution). Verifying those entries later needs
    # that same user's current passcode, so "was this really logged by someone who knew
    # <user>'s passcode" becomes a yes/no question anyone can ask with their own code.
    #
    # A FAILED attempt (wrong code, unknown user, locked) has no valid secret to authenticate
    # with by definition, so it stays hash-chain-only. That's inherent, not an oversight: the
    # hash chain still means an attacker can't delete/reorder entries without breaking the
    # link to every later entry, including the next authenticated one.
    #
    # Pure tail TRUNCATION (deleting the newest N entries, nothing after them left to notice
    # a broken link) is NOT detectable from the log file alone -- no local check can be,
    # against an attacker who can edit every local file. The optional --anchor mitigates this
    # only if the anchor file genuinely lives somewhere that attacker cannot also reach.
    def _last_entry(self):
        if not self.log_file.exists():
            return None
        lines = self.log_file.read_text().splitlines()
        return json.loads(lines[-1]) if lines else None

    def _last_hash(self) -> str:
        e = self._last_entry()
        return e["hash"] if e else GENESIS

    def _next_seq(self) -> int:
        e = self._last_entry()
        return e["seq"] + 1 if e else 0

    @staticmethod
    def _entry_hash(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k not in ("hash", "mac", "mac_user")}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def _log(self, user: str, event: str, result: str, log_key: bytes = None):
        entry = {"seq": self._next_seq(), "ts": round(time.time(), 3), "user": user,
                 "event": event, "result": result, "prev": self._last_hash()}
        entry["hash"] = self._entry_hash(entry)
        if log_key is not None:
            entry["mac_user"] = user
            entry["mac"] = hmac.new(log_key, entry["hash"].encode(), hashlib.sha256).hexdigest()
        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        if self.anchor_file is not None:
            tmp = self.anchor_file.parent / (self.anchor_file.name + ".tmp")
            tmp.write_text(json.dumps({"seq": entry["seq"], "hash": entry["hash"]}))
            os.replace(tmp, self.anchor_file)

    def verify_log(self, user: str = None, code: str = None) -> dict:
        """Always checks the hash chain. If `user`+`code` are given, ALSO checks that every
        entry claiming to be `user`'s (mac_user == user) carries a valid HMAC under that
        user's CURRENT passcode -- proof it was really logged by someone who knew it, not
        just edited to look like it. Returns a dict; see the fields below."""
        result = {"chain_ok": True, "bad_index": None,
                  "auth_checked_for": None, "auth_ok": None, "auth_bad_index": None}
        entries = [json.loads(l) for l in self.log_file.read_text().splitlines()] \
            if self.log_file.exists() else []

        prev = GENESIS
        for i, e in enumerate(entries):
            if e.get("prev") != prev or e.get("hash") != self._entry_hash(e):
                result["chain_ok"] = False
                result["bad_index"] = i
                break
            prev = e["hash"]

        if self.anchor_file is not None and self.anchor_file.exists() and result["chain_ok"]:
            anchor = json.loads(self.anchor_file.read_text())
            last = entries[-1] if entries else None
            if last is None or anchor["seq"] > last["seq"]:
                result["chain_ok"] = False
                result["bad_index"] = f"truncated (anchor expects seq {anchor['seq']}, " \
                                      f"log has {last['seq'] if last else 'none'})"
            elif entries[anchor["seq"]]["hash"] != anchor["hash"]:
                result["chain_ok"] = False
                result["bad_index"] = anchor["seq"]

        if user is not None and code is not None:
            if self._unwrap(user, code) is None:
                raise VaultError("cannot verify authenticity: passcode is not valid for this user")
            log_key = self._log_key_for(user, code)
            result["auth_checked_for"] = user
            result["auth_ok"] = True
            for i, e in enumerate(entries):
                if e.get("mac_user") != user:
                    continue
                expected = hmac.new(log_key, e["hash"].encode(), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, e.get("mac", "")):
                    result["auth_ok"] = False
                    result["auth_bad_index"] = i
                    break
        return result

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
        if code.isdigit() and len(code) < MIN_PAD_DIGITS:
            raise VaultError(f"an all-digit passcode must be at least {MIN_PAD_DIGITS} digits "
                              "(a short numeric code is far too easy to guess offline)")
        if code.lower() in COMMON_WEAK_CODES or len(set(code)) == 1 or _is_simple_run(code):
            raise VaultError("that passcode is too common or too predictable; choose another")

    def _authenticate(self, user: str, code: str):
        """Full authenticated unlock: lockout check, success/failure bookkeeping, logging.
        Returns master key bytes, or None on failure."""
        if self.lock_status(user) is not None:
            self._log(user, "unlock", "fail:locked")
            return None
        known = user in self._load(self.slots_file, {})
        master = self._unwrap(user, code)
        if master is None:
            self._log(user, "unlock", "fail:bad_code" if known else "fail:unknown_user")
            if known:
                self._record_fail(user)
            return None
        self._record_success(user)
        self._log(user, "unlock", "ok", log_key=self._log_key_for(user, code))
        return master

    def init(self, user: str, code: str, entry_mode: str = "any", lockout: str = "escalating",
             create_recovery: bool = True):
        if self.slots_file.exists():
            raise VaultError("vault already exists")
        if user in RESERVED_USERNAMES:
            raise VaultError(f"{user!r} is a reserved username")
        if entry_mode not in ENTRY_MODES:
            raise VaultError(f"entry mode must be one of {ENTRY_MODES}")
        if lockout not in LOCKOUTS:
            raise VaultError(f"lockout must be one of {tuple(LOCKOUTS)}")
        if lockout == "permanent" and not create_recovery:
            raise VaultError("permanent lockout needs at least 2 users; recovery user was "
                              "disabled -- enroll a second user first, then use set-lockout")
        self._check_code(code)
        self.dir.mkdir(parents=True, exist_ok=True)
        master = os.urandom(32)
        slots = {user: self._wrap(user, code, master)}
        recovery_code = None
        if create_recovery:
            recovery_code = _generate_recovery_code()
            slots["recovery"] = self._wrap("recovery", recovery_code, master)
        self._save(self.slots_file, slots)
        self._save(self.config_file, {"entry": entry_mode, "lockout": lockout, "epoch": 0})
        self._encrypt_vault(master, b"")
        self._log(user, "init", f"ok:{entry_mode}:{lockout}", log_key=self._log_key_for(user, code))
        return recovery_code

    def entry_mode(self) -> str:
        """'mouse' = the CLI only accepts codes from the on-screen mouse pad; 'any' = no rule."""
        return self._load(self.config_file, {}).get("entry", "any")

    def set_entry_mode(self, user: str, code: str, mode: str) -> bool:
        if mode not in ENTRY_MODES:
            raise VaultError(f"entry mode must be one of {ENTRY_MODES}")
        master = self._authenticate(user, code)
        if master is None:
            return False
        data = self._decrypt_vault(master)
        cfg = self._load(self.config_file, {})
        cfg["entry"] = mode
        self._save(self.config_file, cfg)
        self._encrypt_vault(master, data)
        self._log(user, "entry-mode", f"ok:{mode}", log_key=self._log_key_for(user, code))
        return True

    def set_lockout(self, user: str, code: str, policy: str) -> bool:
        """Change the lockout policy later (not just at init). Permanent is refused with
        fewer than 2 enrolled users, so a single user can never permanently brick themselves."""
        if policy not in LOCKOUTS:
            raise VaultError(f"lockout must be one of {tuple(LOCKOUTS)}")
        slots = self._load(self.slots_file, {})
        if policy == "permanent" and len(slots) < 2:
            raise VaultError("need at least 2 enrolled users before permanent lockout can be set")
        master = self._authenticate(user, code)
        if master is None:
            return False
        data = self._decrypt_vault(master)
        cfg = self._load(self.config_file, {})
        cfg["lockout"] = policy
        self._save(self.config_file, cfg)
        self._encrypt_vault(master, data)
        self._log(user, "set-lockout", f"ok:{policy}", log_key=self._log_key_for(user, code))
        return True

    def unlock_user(self, admin: str, admin_code: str, target: str) -> bool:
        """Clear another user's lockout (including a permanent one). Needs a valid, unlocked,
        DIFFERENT user, so a locked-out person cannot unlock themselves."""
        if admin == target:
            raise VaultError("another enrolled user must unlock you")
        if target not in self._load(self.slots_file, {}):
            raise VaultError("no such user")
        master = self._authenticate(admin, admin_code)
        if master is None:
            return False
        state = self._load(self.state_file, {})
        state[target] = {"fails": 0, "locked_until": 0, "permanent": False}
        self._save(self.state_file, state)
        self._log(admin, "unlock-user", f"ok:{target}", log_key=self._log_key_for(admin, admin_code))
        return True

    def unlock(self, user: str, code: str):
        """Return the master key on success, None on failure. Always logs."""
        return self._authenticate(user, code)

    def read(self, user: str, code: str):
        master = self.unlock(user, code)
        if master is None:
            return None
        try:
            return self._decrypt_vault(master)
        except InvalidTag:
            self._log(user, "read", "fail:vault_tampered", log_key=self._log_key_for(user, code))
            raise VaultError(
                "the passcode was correct, but vault.bin does not match the current "
                "slots.json/config.json. Either these files were restored from a backup taken "
                "before a key rotation or a settings change, or they were tampered with.")

    def write(self, user: str, code: str, data: bytes) -> bool:
        master = self._authenticate(user, code)
        if master is None:
            return False
        self._encrypt_vault(master, data)
        self._log(user, "write", "ok", log_key=self._log_key_for(user, code))
        return True

    def enroll(self, admin: str, admin_code: str, new_user: str, new_code: str) -> bool:
        """An existing user authorises a new user (new slot wraps the same master key)."""
        self._check_code(new_code)
        if new_user in RESERVED_USERNAMES:
            raise VaultError(f"{new_user!r} is a reserved username")
        slots = self._load(self.slots_file, {})
        if new_user in slots:
            raise VaultError("user already exists")
        master = self._authenticate(admin, admin_code)
        if master is None:
            return False
        data = self._decrypt_vault(master)              # pre-mutation AAD
        slots[new_user] = self._wrap(new_user, new_code, master)
        self._save(self.slots_file, slots)               # slots.json changes -> AAD changes
        self._encrypt_vault(master, data)                 # re-seal under the NEW AAD
        self._log(admin, "enroll", f"ok:{new_user}", log_key=self._log_key_for(admin, admin_code))
        return True

    def revoke(self, admin: str, admin_code: str, target: str):
        """Delete target's slot AND rotate the master key. Every OTHER remaining regular user
        is also cut off and must be re-enrolled -- see README ("why revoke requires
        re-enrolling everyone else") for why there is no safe shortcut around this.

        The auto-created "recovery" user is handled differently, on purpose: it CANNOT be
        re-enrolled through enroll() (it's reserved), so treating it like any other bystander
        would mean a routine revoke silently and permanently destroys your only break-glass
        path. Instead, if a recovery slot exists (and isn't itself the target), it is
        automatically re-wrapped under the new master key with a FRESH recovery passcode,
        which is returned so the caller can print/display it -- the old recovery code is
        invalidated by this, exactly like everyone else's old passcode would be.

        Returns (ok, [regular usernames that now need re-enrollment], new_recovery_code_or_None).
        """
        slots = self._load(self.slots_file, {})
        if admin == target:
            raise VaultError("cannot revoke yourself")
        if target not in slots:
            raise VaultError("no such user")
        if len(slots) < 2:
            raise VaultError("cannot revoke the last user")
        master_old = self._authenticate(admin, admin_code)
        if master_old is None:
            return False, [], None
        data = self._decrypt_vault(master_old)
        master_new = os.urandom(32)
        others = sorted(u for u in slots if u not in (admin, target, "recovery"))
        old_log_salt = b64d(slots[admin]["log_salt"])    # preserved -- see _wrap()/_log_key_for()
        new_slots = {admin: self._wrap(admin, admin_code, master_new, log_salt=old_log_salt)}
        new_recovery_code = None
        if "recovery" in slots and target != "recovery":
            new_recovery_code = _generate_recovery_code()
            new_slots["recovery"] = self._wrap("recovery", new_recovery_code, master_new)
        self._save(self.slots_file, new_slots)
        cfg = self._load(self.config_file, {})
        cfg["epoch"] = cfg.get("epoch", 0) + 1
        self._save(self.config_file, cfg)
        self._encrypt_vault(master_new, data)
        log_key = self._log_key_for(admin, admin_code)    # unchanged by the re-wrap above
        self._log(admin, "revoke", f"ok:{target}", log_key=log_key)
        if new_recovery_code is not None:
            self._log(admin, "rotate", "recovery_code_reissued", log_key=log_key)
        if others:
            self._log(admin, "rotate", "reauth_required:" + ",".join(others), log_key=log_key)
        return True, others, new_recovery_code

    def rotate_key(self, admin: str, admin_code: str):
        """Manually rotate the master key for hygiene, with no revocation. Run it yourself on
        a schedule (cron / Task Scheduler) if you want periodic rotation; this module has no
        in-process scheduler. Same re-enrollment requirement as revoke for regular users, and
        the same automatic recovery-code reissue -- see revoke()'s docstring for why.
        Returns (ok, [regular usernames that now need re-enrollment], new_recovery_code_or_None).
        """
        slots = self._load(self.slots_file, {})
        master_old = self._authenticate(admin, admin_code)
        if master_old is None:
            return False, [], None
        data = self._decrypt_vault(master_old)
        master_new = os.urandom(32)
        others = sorted(u for u in slots if u not in (admin, "recovery"))
        old_log_salt = b64d(slots[admin]["log_salt"])    # preserved -- see _wrap()/_log_key_for()
        new_slots = {admin: self._wrap(admin, admin_code, master_new, log_salt=old_log_salt)}
        new_recovery_code = None
        if "recovery" in slots:
            new_recovery_code = _generate_recovery_code()
            new_slots["recovery"] = self._wrap("recovery", new_recovery_code, master_new)
        self._save(self.slots_file, new_slots)
        cfg = self._load(self.config_file, {})
        cfg["epoch"] = cfg.get("epoch", 0) + 1
        self._save(self.config_file, cfg)
        self._encrypt_vault(master_new, data)
        log_key = self._log_key_for(admin, admin_code)    # unchanged by the re-wrap above
        self._log(admin, "rotate-key", "ok", log_key=log_key)
        if new_recovery_code is not None:
            self._log(admin, "rotate", "recovery_code_reissued", log_key=log_key)
        if others:
            self._log(admin, "rotate", "reauth_required:" + ",".join(others), log_key=log_key)
        return True, others, new_recovery_code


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


def _print_recovery_code(code: str):
    print()
    print("=" * 72)
    print("A RECOVERY passcode was created for user 'recovery'.")
    print("WRITE IT DOWN NOW and store it somewhere safe OFF this computer")
    print("(a password manager, or printed and locked away). It will not be shown again:")
    print()
    print(f"    {code}")
    print()
    print("Use it only to run:   unlock-user recovery <name>")
    print("=" * 72)


# which argument names the user who must authenticate for each command
AUTH_ARG = {"read": "user", "write": "user", "entry-mode": "user", "set-lockout": "user",
            "enroll": "admin", "revoke": "admin", "unlock-user": "admin", "rotate-key": "admin"}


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
    ap.add_argument("--anchor", default=None,
                    help="path to an external anchor file (put it OUTSIDE --dir -- a synced "
                         "folder, a USB drive, another machine -- so verify can notice if the "
                         "log was truncated; see README)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, extra in [("init", ["user"]), ("read", ["user"]), ("write", ["user"]),
                        ("enroll", ["admin", "new_user"]), ("revoke", ["admin", "target"]),
                        ("unlock-user", ["admin", "target"]), ("entry-mode", ["user", "mode"]),
                        ("set-lockout", ["user", "policy"]), ("rotate-key", ["admin"]),
                        ("log", [])]:
        p = sub.add_parser(name)
        for arg_name in extra:
            p.add_argument(arg_name)
        if name == "init":
            p.add_argument("--no-recovery", action="store_true",
                           help="skip creating a 'recovery' user (then permanent lockout "
                                "needs a 2nd enrolled user before it can be turned on)")
    verify_p = sub.add_parser("verify")
    verify_p.add_argument("user", nargs="?", default=None,
                          help="also check that this user's own log entries are authentic "
                               "(prompts for their passcode)")
    a = ap.parse_args()
    v = Vault(a.dir, anchor_file=a.anchor)

    # a vault set to mouse-only ignores --pad / plain keyboard entry
    mode = "mouse" if (a.mouse or v.entry_mode() == "mouse") else ("pad" if a.pad else "plain")
    ask, ask_new = _make_askers(mode)

    try:
        if a.cmd in AUTH_ARG:
            _gate(v, getattr(a, AUTH_ARG[a.cmd]))

        if a.cmd == "init":
            recovery_code = v.init(a.user, ask_new("Passcode: "),
                                   entry_mode="mouse" if a.mouse else "any", lockout=a.lockout,
                                   create_recovery=not a.no_recovery)
            print(f"Vault created. First user: {a.user}  "
                  f"(entry: {'mouse-only' if a.mouse else 'any'}, lockout: {a.lockout})")
            if recovery_code:
                _print_recovery_code(recovery_code)
        elif a.cmd == "read":
            try:
                data = v.read(a.user, ask("Passcode: "))
            except VaultError as e:
                sys.exit(f"error: {e}")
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
            ok, others, new_recovery = v.revoke(a.admin, ask(f"{a.admin}'s passcode: "), a.target)
            if not ok:
                _deny(v, a.admin)
            print("Revoked. Master key rotated.")
            if others:
                print("These users must be re-enrolled before they can unlock again: "
                      + ", ".join(others))
            if new_recovery is not None:
                print("The old recovery code no longer works. A new one was issued:")
                _print_recovery_code(new_recovery)
        elif a.cmd == "rotate-key":
            ok, others, new_recovery = v.rotate_key(a.admin, ask(f"{a.admin}'s passcode: "))
            if not ok:
                _deny(v, a.admin)
            print("Master key rotated.")
            if others:
                print("These users must be re-enrolled before they can unlock again: "
                      + ", ".join(others))
            if new_recovery is not None:
                print("The old recovery code no longer works. A new one was issued:")
                _print_recovery_code(new_recovery)
        elif a.cmd == "unlock-user":
            if not v.unlock_user(a.admin, ask(f"{a.admin}'s passcode: "), a.target):
                _deny(v, a.admin)
            print(f"Unlocked {a.target}.")
        elif a.cmd == "entry-mode":
            if not v.set_entry_mode(a.user, ask("Passcode: "), a.mode):
                _deny(v, a.user)
            print(f"Entry mode is now: {a.mode}")
        elif a.cmd == "set-lockout":
            if not v.set_lockout(a.user, ask("Passcode: "), a.policy):
                _deny(v, a.user)
            print(f"Lockout policy is now: {a.policy}")
        elif a.cmd == "log":
            for e in v.read_log():
                t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"]))
                tag = "*" if "mac" in e else " "
                print(f"{t} {tag} {e['user']:<12} {e['event']:<12} {e['result']}")
        elif a.cmd == "verify":
            code = ask("Passcode: ") if a.user else None
            try:
                r = v.verify_log(a.user, code)
            except VaultError as e:
                sys.exit(f"error: {e}")
            print("LOG OK" if r["chain_ok"] else f"LOG TAMPERED at entry #{r['bad_index']}")
            if r["auth_checked_for"]:
                if r["auth_ok"]:
                    print(f"Authenticity OK for {r['auth_checked_for']}'s own entries "
                          "(marked * in `log`).")
                else:
                    print(f"AUTHENTICITY FAILED for {r['auth_checked_for']} at entry "
                          f"#{r['auth_bad_index']} -- an entry claims to be theirs but its "
                          "signature does not match.")
            sys.exit(0 if r["chain_ok"] and r["auth_ok"] is not False else 1)
    except (VaultError, PadError) as e:
        sys.exit(f"error: {e}")
    except KeyboardInterrupt:
        sys.exit("cancelled")


if __name__ == "__main__":
    main()
