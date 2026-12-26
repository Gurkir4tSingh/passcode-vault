"""Tests for passcode_vault.py.   Run:  python -m unittest -v

The mouse-pad tests drive the real tkinter window with real mouse events; they are skipped when
tkinter or a display is missing. Headless Linux:  xvfb-run -a python3 -m unittest -v
"""
import hashlib
import hmac
import inspect
import json
import math
import secrets
import tempfile
import time
import types
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import passcode_vault as pv
from passcode_vault import Vault, VaultError

FAST = {"t": 1, "m": 8, "p": 1}  # cheap Argon2 params so tests run fast
GOOD, BAD = "my-master-pass-1", "wrong-wrong-wrong"


# ======================================================================================
# Vault: key slots, revoke, log chain
# ======================================================================================
def make(tmp, create_recovery=False, **kw):
    v = Vault(tmp, kdf=FAST, **kw)
    v.init("me", GOOD, create_recovery=create_recovery)
    return v


class VaultTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def test_each_user_has_own_code_same_vault(self):
        v = make(self.tmp)
        self.assertTrue(v.write("me", "my-master-pass-1", b"lab secrets"))
        self.assertTrue(v.enroll("me", "my-master-pass-1", "wife", "wife-pass-1234"))
        self.assertTrue(v.enroll("me", "my-master-pass-1", "chief", "chief-pass-5678"))
        self.assertEqual(v.read("wife", "wife-pass-1234"), b"lab secrets")
        self.assertEqual(v.read("chief", "chief-pass-5678"), b"lab secrets")

    def test_wrong_code_and_cross_user_code_rejected(self):
        v = make(self.tmp)
        v.enroll("me", "my-master-pass-1", "wife", "wife-pass-1234")
        self.assertIsNone(v.read("me", "wrong-wrong-wrong"))
        self.assertIsNone(v.read("wife", "my-master-pass-1"))  # someone else's code
        self.assertIsNone(v.read("ghost", "wife-pass-1234"))   # unknown user

    def test_no_plaintext_secrets_on_disk(self):
        v = make(self.tmp)
        v.write("me", "my-master-pass-1", b"TOP-SECRET-PAYLOAD")
        for f in Path(self.tmp).iterdir():
            self.assertNotIn(b"TOP-SECRET-PAYLOAD", f.read_bytes())
            self.assertNotIn(b"my-master-pass-1", f.read_bytes())

    def test_revoke_cuts_off_target_and_everyone_else_must_reenroll(self):
        """Revoke now rotates the master key. The target is gone; every OTHER remaining user
        is cryptographically cut off too (see README) and must be re-enrolled; only the admin
        who performed the revoke keeps working immediately."""
        v = make(self.tmp)
        v.enroll("me", GOOD, "friend", "friend-pass-999")
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        ok, others, new_recovery = v.revoke("me", GOOD, "friend")
        self.assertTrue(ok)
        self.assertEqual(others, ["wife"])
        self.assertIsNone(new_recovery)   # no recovery slot in this vault (create_recovery=False)
        self.assertIsNone(v.read("friend", "friend-pass-999"))   # revoked: gone for good
        self.assertIsNone(v.read("wife", "wife-pass-1234"))      # cut off: needs re-enrolling
        self.assertIsNotNone(v.read("me", GOOD))                  # admin: rewrapped immediately
        self.assertTrue(v.enroll("me", GOOD, "wife", "wife-pass-1234"))
        self.assertIsNotNone(v.read("wife", "wife-pass-1234"))

    def test_cannot_revoke_last_user_or_enroll_weak_code(self):
        v = make(self.tmp)
        with self.assertRaises(VaultError):
            v.revoke("me", "my-master-pass-1", "me")
        with self.assertRaises(VaultError):
            v.enroll("me", "my-master-pass-1", "bob", "short")

    def test_enroll_needs_valid_admin(self):
        v = make(self.tmp)
        self.assertFalse(v.enroll("me", "not-the-right-code", "bob", "bob-pass-12345"))
        self.assertNotIn("bob", json.loads((Path(self.tmp) / "slots.json").read_text()))

    def test_slot_cannot_be_moved_between_users(self):
        v = make(self.tmp)
        v.enroll("me", "my-master-pass-1", "wife", "wife-pass-1234")
        sf = Path(self.tmp) / "slots.json"
        slots = json.loads(sf.read_text())
        slots["mallory"] = slots["wife"]  # copy wife's slot under another name
        sf.write_text(json.dumps(slots))
        self.assertIsNone(v.read("mallory", "wife-pass-1234"))  # AAD binds slot to user id

    def test_lockout_after_failures_even_with_right_code(self):
        v = make(self.tmp, max_fails=3, lock_seconds=1)
        for _ in range(3):
            self.assertIsNone(v.read("me", "bad-bad-bad-bad"))
        self.assertIsNone(v.read("me", "my-master-pass-1"))  # locked
        time.sleep(1.1)
        self.assertIsNotNone(v.read("me", "my-master-pass-1"))  # lock expired

    def test_log_records_who_and_verifies(self):
        v = make(self.tmp)
        v.enroll("me", "my-master-pass-1", "wife", "wife-pass-1234")
        v.read("wife", "wife-pass-1234")
        v.read("wife", "nope-nope-nope")
        v.read("ghost", "whatever-whatever")
        results = [(e["user"], e["event"], e["result"]) for e in v.read_log()]
        self.assertIn(("wife", "unlock", "ok"), results)
        self.assertIn(("wife", "unlock", "fail:bad_code"), results)
        self.assertIn(("ghost", "unlock", "fail:unknown_user"), results)
        r = v.verify_log()
        self.assertTrue(r["chain_ok"])
        self.assertIsNone(r["bad_index"])

    def test_log_tampering_detected(self):
        v = make(self.tmp)
        for _ in range(3):
            v.read("me", GOOD)
        lf = Path(self.tmp) / "audit.log"
        lines = lf.read_text().splitlines()
        # 1) edit an entry (hide who did it) -- breaks that entry's own hash
        e = json.loads(lines[1]); e["user"] = "someone_else"
        edited = lines[:1] + [json.dumps(e, sort_keys=True)] + lines[2:]
        lf.write_text("\n".join(edited) + "\n")
        r = v.verify_log()
        self.assertFalse(r["chain_ok"])
        self.assertEqual(r["bad_index"], 1)
        # 2) delete a MIDDLE entry -- breaks the next entry's prev-pointer
        lf.write_text("\n".join(lines[:1] + lines[2:]) + "\n")
        self.assertFalse(v.verify_log()["chain_ok"])


# ======================================================================================
# Scrambled keypad logic and observer model
# ======================================================================================
def type_on_pad(code, reshuffle=True):
    """Simulate a user entering `code` on the pad. Returns (entered_code, keys_pressed, layouts_seen).
    The user looks at the CURRENT layout, finds the digit, presses the key at that position."""
    layouts, keys = [], []
    queue = list(code)

    def show(layout, n):
        layouts.append(layout)

    def read_key():
        if not queue:
            return "\n"
        digit = queue.pop(0)
        key = pv.POSITION_KEYS[layouts[-1].index(digit)]
        keys.append(key)
        return key

    entered = pv.collect_code(read_key, show, reshuffle_each_press=reshuffle)
    return entered, keys, layouts


class LayoutTests(unittest.TestCase):
    def test_layout_is_a_permutation_of_all_ten_digits(self):
        for _ in range(200):
            self.assertEqual(sorted(pv.new_layout()), list(pv.DIGITS))

    def test_layout_is_uniform_per_position(self):
        n = 20000
        counts = [Counter() for _ in range(10)]
        for _ in range(n):
            for pos, d in enumerate(pv.new_layout()):
                counts[pos][d] += 1
        # expected 2000 per cell, sd ~42; +/- 5 sd
        for pos in range(10):
            for d in pv.DIGITS:
                self.assertTrue(1788 <= counts[pos][d] <= 2212, (pos, d, counts[pos][d]))

    def test_uses_cryptographic_rng(self):
        self.assertIsInstance(pv._rng, secrets.SystemRandom)
        self.assertNotIn("import random", inspect.getsource(pv))

    def test_position_keys_cover_numpad_once(self):
        self.assertEqual(sorted(pv.POSITION_KEYS), list(pv.DIGITS))


class SessionTests(unittest.TestCase):
    def test_press_maps_position_to_digit(self):
        s = pv.PadSession(reshuffle_each_press=False)
        lay = s.layout
        for pos in (3, 0, 9):
            s.press(pos)
        self.assertEqual(s.finish(), lay[3] + lay[0] + lay[9])

    def test_reshuffles_after_every_press(self):
        s = pv.PadSession()
        seen = {tuple(s.layout)}
        for _ in range(30):
            s.press(0)
            seen.add(tuple(s.layout))
        self.assertGreaterEqual(len(seen), 30)  # a repeat has probability ~1/10! each time

    def test_no_reshuffle_mode_keeps_layout(self):
        s = pv.PadSession(reshuffle_each_press=False)
        lay = s.layout
        s.press(1); s.press(2)
        self.assertEqual(s.layout, lay)

    def test_rejects_bad_positions(self):
        s = pv.PadSession()
        for bad in (-1, 10, 99, "3", 3.0, None, True):
            with self.assertRaises(ValueError):
                s.press(bad)
        self.assertEqual(len(s), 0)

    def test_backspace_and_finish_clear_state(self):
        s = pv.PadSession()
        s.press(0); s.press(1); s.backspace()
        self.assertEqual(len(s), 1)
        s.finish()
        self.assertEqual(len(s), 0)
        self.assertEqual(s.finish(), "")


class CollectCodeTests(unittest.TestCase):
    def test_round_trip_user_enters_intended_code(self):
        for code in ("0123456789", "9999999999", "1212121212", "5"):
            entered, _, _ = type_on_pad(code)
            self.assertEqual(entered, code)

    def test_backspace_corrects_typo(self):
        layouts = []

        def show(layout, n):
            layouts.append(layout)

        keys = iter(["TYPO", "BACK", "4", "2", "\n"])  # TYPO/BACK are markers, 4/2 are digits wanted

        def read_key():
            k = next(keys)
            if k == "TYPO":
                return pv.POSITION_KEYS[layouts[-1].index("9")]  # wrong digit
            if k in ("BACK", "\n"):
                return "\x7f" if k == "BACK" else k
            return pv.POSITION_KEYS[layouts[-1].index(k)]

        self.assertEqual(pv.collect_code(read_key, show), "42")

    def test_escape_cancels_and_ctrl_c_interrupts(self):
        with self.assertRaises(pv.PadError):
            pv.collect_code(lambda: "\x1b", lambda l, n: None)
        with self.assertRaises(KeyboardInterrupt):
            pv.collect_code(lambda: "\x03", lambda l, n: None)

    def test_unknown_keys_ignored_and_length_capped(self):
        keys = iter(["a", "z", " ", "7", "7", "7", "\n"])
        out = pv.collect_code(lambda: next(keys), lambda l, n: None, reshuffle_each_press=False, max_len=2)
        self.assertEqual(len(out), 2)

    def test_render_shows_all_digits_and_hides_code(self):
        text = pv.render(pv.new_layout(), 4)
        for d in pv.DIGITS:
            self.assertIn(f"[{d}]", text)
        self.assertIn("****", text)


class NewCodeRuleTests(unittest.TestCase):
    def test_validate_new_pad_code(self):
        pv.validate_new_pad_code("1234567890")
        for bad in ("123456789", "12345abcde", "", "1234 567890", "١٢٣٤٥٦٧٨٩٠"):
            with self.assertRaises(pv.PadError):
                pv.validate_new_pad_code(bad)


class ObserverTests(unittest.TestCase):
    """What an attacker learns from finger movement alone vs. movement + a view of the screen."""

    CODE = "4829105736"

    def test_finger_movement_alone_reveals_nothing_per_digit(self):
        n = 300
        by_index = [Counter() for _ in self.CODE]
        for _ in range(n):
            _, keys, _ = type_on_pad(self.CODE)
            for i, k in enumerate(keys):
                by_index[i][k] += 1
        for i, c in enumerate(by_index):
            # best single guess for "which key is digit i" should be ~10%, not ~100%
            self.assertLess(c.most_common(1)[0][1] / n, 0.2, (i, c))

    def test_per_press_shuffle_hides_repeated_digits(self):
        distinct = lambda reshuffle: sum(
            len(set(type_on_pad("1" * 10, reshuffle)[1])) for _ in range(50)) / 50
        self.assertEqual(distinct(False), 1)   # one layout: same key every time, repeats visible
        self.assertGreater(distinct(True), 5)  # expected ~6.5 distinct keys

    def test_seeing_layout_plus_fingers_recovers_code(self):
        """The known limit: an observer who also sees the screen wins. Documented, not hidden."""
        entered, keys, layouts = type_on_pad(self.CODE)
        recovered = "".join(layouts[i][pv.POSITION_KEYS.index(k)] for i, k in enumerate(keys))
        self.assertEqual(recovered, self.CODE)


class VaultIntegrationTests(unittest.TestCase):
    def test_pad_entered_codes_work_with_vault(self):
        with tempfile.TemporaryDirectory() as tmp:
            v = Vault(tmp, kdf=FAST)
            owner, _, _ = type_on_pad("1357924680")
            v.init("me", owner)
            v.write("me", type_on_pad("1357924680")[0], b"lab secrets")
            wife = type_on_pad("2468013579")[0]
            pv.validate_new_pad_code(wife)
            self.assertTrue(v.enroll("me", type_on_pad("1357924680")[0], "wife", wife))
            self.assertEqual(v.read("wife", type_on_pad("2468013579")[0]), b"lab secrets")
            # a mistyped pad code is just a normal failed attempt and is logged
            self.assertIsNone(v.read("wife", type_on_pad("2468013570")[0]))
            self.assertIn(("wife", "unlock", "fail:bad_code"),
                          [(e["user"], e["event"], e["result"]) for e in v.read_log()])
            self.assertTrue(v.verify_log()["chain_ok"])


# ======================================================================================
# Lockout policy and unlock-user
# ======================================================================================
class Clock:
    """Fake wall clock so lockout timing is tested without sleeping."""
    def __init__(self):
        self.now = 1_000_000.0
        patcher = mock.patch.object(pv, "time", types.SimpleNamespace(time=lambda: self.now))
        patcher.start()
        self.patcher = patcher

    def advance(self, seconds):
        self.now += seconds

    def stop(self):
        self.patcher.stop()


class LockoutTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = self._t.name
        self.clock = Clock()

    def tearDown(self):
        self.clock.stop()
        self._t.cleanup()

    def vault(self, **kw):
        v = Vault(self.tmp, kdf=FAST, **kw)
        v.init("me", GOOD)
        return v

    def wrong(self, v, user="me", n=1):
        for _ in range(n):
            self.assertIsNone(v.read(user, BAD))

    # ----- escalating policy -----
    def test_two_mistakes_do_not_lock_third_does(self):
        v = self.vault()
        self.wrong(v, n=2)
        self.assertIsNone(v.lock_status("me"))
        self.wrong(v)
        self.assertAlmostEqual(v.lock_status("me"), 60, delta=1)

    def test_correct_code_is_refused_while_locked_and_logged(self):
        v = self.vault()
        self.wrong(v, n=3)
        self.assertIsNone(v.read("me", GOOD))
        self.assertIn(("me", "unlock", "fail:locked"),
                      [(e["user"], e["event"], e["result"]) for e in v.read_log()])

    def test_each_further_mistake_escalates_then_permanent(self):
        v = self.vault()
        expected = [60, 300, 900, 3600]
        self.wrong(v, n=3)
        self.assertAlmostEqual(v.lock_status("me"), expected[0], delta=1)
        for secs in expected[1:]:
            self.clock.advance(expected[expected.index(secs) - 1] + 1)  # wait out previous lock
            self.assertIsNone(v.lock_status("me"))
            self.wrong(v)  # ONE more mistake moves to the next step
            self.assertAlmostEqual(v.lock_status("me"), secs, delta=1)
        self.clock.advance(3601)
        self.wrong(v)
        self.assertEqual(v.lock_status("me"), math.inf)
        self.assertIn(("me", "lockout", "permanent"),
                      [(e["user"], e["event"], e["result"]) for e in v.read_log()])

    def test_permanent_lock_never_expires_even_for_correct_code(self):
        v = self.vault(lock_schedule=(None,))
        self.wrong(v, n=3)
        self.clock.advance(10 * 365 * 86400)  # ten years
        self.assertEqual(v.lock_status("me"), math.inf)
        self.assertIsNone(v.read("me", GOOD))

    def test_success_after_lock_expires_resets_counter(self):
        v = self.vault()
        self.wrong(v, n=3)
        self.clock.advance(61)
        self.assertIsNotNone(v.read("me", GOOD))
        self.wrong(v, n=2)                      # counter restarted: still not locked
        self.assertIsNone(v.lock_status("me"))

    def test_lock_persists_across_restart(self):
        v = self.vault()
        self.wrong(v, n=3)
        again = Vault(self.tmp, kdf=FAST)       # new process, same files
        self.assertIsNotNone(again.lock_status("me"))
        self.assertIsNone(again.read("me", GOOD))

    def test_locks_are_per_user(self):
        v = self.vault()
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        self.wrong(v, n=3)
        self.assertIsNotNone(v.lock_status("me"))
        self.assertIsNone(v.lock_status("wife"))
        self.assertIsNotNone(v.read("wife", "wife-pass-1234"))

    # ----- persisted policy choice -----
    def test_permanent_policy_chosen_at_init_persists(self):
        v = Vault(self.tmp, kdf=FAST)
        v.init("me", GOOD, lockout="permanent")
        again = Vault(self.tmp, kdf=FAST)       # reads policy from config.json
        self.wrong(again, n=3)
        self.assertEqual(again.lock_status("me"), math.inf)

    def test_bad_policy_names_rejected(self):
        with self.assertRaises(VaultError):
            Vault(self.tmp, kdf=FAST).init("me", GOOD, lockout="whenever")
        with self.assertRaises(VaultError):
            Vault(self.tmp, kdf=FAST).init("me", GOOD, entry_mode="telepathy")

    # ----- unlock-user -----
    def test_other_user_can_clear_permanent_lock(self):
        v = self.vault(lock_schedule=(None,))
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        self.wrong(v, user="wife", n=3)
        self.assertEqual(v.lock_status("wife"), math.inf)
        self.assertTrue(v.unlock_user("me", GOOD, "wife"))
        self.assertIsNone(v.lock_status("wife"))
        self.assertIsNotNone(v.read("wife", "wife-pass-1234"))
        self.assertIn(("me", "unlock-user", "ok:wife"),
                      [(e["user"], e["event"], e["result"]) for e in v.read_log()])
        self.assertTrue(v.verify_log()["chain_ok"])

    def test_locked_user_cannot_unlock_themselves(self):
        v = self.vault(lock_schedule=(None,))
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        self.wrong(v, user="wife", n=3)
        with self.assertRaises(VaultError):
            v.unlock_user("wife", "wife-pass-1234", "wife")
        self.assertEqual(v.lock_status("wife"), math.inf)

    def test_unlock_user_needs_valid_admin_code(self):
        v = self.vault(lock_schedule=(None,))
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        self.wrong(v, user="wife", n=3)
        self.assertFalse(v.unlock_user("me", BAD, "wife"))
        self.assertEqual(v.lock_status("wife"), math.inf)

    def test_locked_admin_cannot_unlock_others(self):
        v = self.vault(lock_schedule=(None,))
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        v.enroll("me", GOOD, "chief", "chief-pass-5678")
        self.wrong(v, user="wife", n=3)
        self.wrong(v, user="me", n=3)           # admin is now locked too
        self.assertFalse(v.unlock_user("me", GOOD, "wife"))
        self.assertEqual(v.lock_status("wife"), math.inf)
        self.assertTrue(v.unlock_user("chief", "chief-pass-5678", "wife"))  # a third user can

    def test_unlock_user_rejects_unknown_target(self):
        v = self.vault()
        with self.assertRaises(VaultError):
            v.unlock_user("me", GOOD, "ghost")

    def test_sole_permanently_locked_user_has_no_in_app_recovery(self):
        """Documented trade-off: with one user and a permanent lock nobody can clear it."""
        v = self.vault(lock_schedule=(None,))
        self.wrong(v, n=3)
        with self.assertRaises(VaultError):
            v.unlock_user("me", GOOD, "me")
        self.assertEqual(v.lock_status("me"), math.inf)

    # ----- config handling -----
    def test_entry_mode_default_set_and_requires_auth(self):
        v = self.vault()
        self.assertEqual(v.entry_mode(), "any")
        self.assertFalse(v.set_entry_mode("me", BAD, "mouse"))
        self.assertEqual(v.entry_mode(), "any")
        self.assertTrue(v.set_entry_mode("me", GOOD, "mouse"))
        self.assertEqual(Vault(self.tmp, kdf=FAST).entry_mode(), "mouse")

    def test_changing_entry_mode_keeps_lockout_policy(self):
        v = Vault(self.tmp, kdf=FAST)
        v.init("me", GOOD, lockout="permanent")
        v.set_entry_mode("me", GOOD, "mouse")
        cfg = json.loads((Path(self.tmp) / "config.json").read_text())
        self.assertEqual(cfg, {"entry": "mouse", "lockout": "permanent", "epoch": 0})

    def test_state_file_from_older_version_still_loads(self):
        v = self.vault()
        (Path(self.tmp) / "state.json").write_text(json.dumps({"me": {"fails": 1, "locked_until": 0}}))
        self.assertIsNone(v.lock_status("me"))
        self.wrong(v, n=2)
        self.assertIsNotNone(v.lock_status("me"))   # 1 old + 2 new = 3 -> locked


# ======================================================================================
# Code policy: unified digit floor, common/predictable-code blocklist
# ======================================================================================
class CodePolicyTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = self._t.name
        self.v = Vault(self.tmp, kdf=FAST)
        self.v.init("me", GOOD, create_recovery=False)

    def tearDown(self):
        self._t.cleanup()

    def enroll_with(self, code):
        return self.v.enroll("me", GOOD, "bob", code)

    def test_short_digit_code_rejected_even_though_long_enough_in_characters(self):
        """8 characters clears MIN_CODE_LEN, but an 8-DIGIT code is still far too guessable
        offline; the Vault API itself enforces the pad's 10-digit floor, not just the CLI."""
        with self.assertRaises(VaultError):
            self.enroll_with("12349876")   # 8 digits, not a run, still too short to be digits-only
        self.assertTrue(self.enroll_with("1234598760"))  # 10 digits, not a blocklisted pattern

    def test_non_digit_eight_char_code_is_fine(self):
        self.assertTrue(self.enroll_with("xk#92!qz"))

    def test_common_weak_codes_rejected(self):
        for bad in ("password", "PASSWORD", "letmein", "12345678", "87654321",
                    "0123456789", "1234567890"):
            with self.assertRaises(VaultError):
                self.enroll_with(bad)

    def test_all_same_character_rejected(self):
        with self.assertRaises(VaultError):
            self.enroll_with("aaaaaaaa")
        with self.assertRaises(VaultError):
            self.enroll_with("0000000000")

    def test_simple_ascending_or_descending_run_rejected(self):
        for bad in ("abcdefgh", "hgfedcba", "23456789"):
            with self.assertRaises(VaultError):
                self.enroll_with(bad)

    def test_scattered_digit_code_of_proper_length_accepted(self):
        self.assertTrue(self.enroll_with("4829105736"))

    def test_bypassing_the_cli_still_hits_the_same_floor(self):
        """The old gap: validate_new_pad_code was only called from the CLI layer. Calling the
        Vault API directly for a brand-new vault (as any non-CLI caller would) must enforce
        the same digit-floor rule, not just enroll() on an existing one."""
        fresh = Vault(self.tmp + "-fresh", kdf=FAST)
        with self.assertRaises(VaultError):
            fresh.init("someone", "12345678")  # 8 digits: too short as an all-digit code


# ======================================================================================
# Audit log authenticity: per-user HMAC, monotonic seq, external anchor
# ======================================================================================
class LogAuthenticityTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = self._t.name
        self.v = Vault(self.tmp, kdf=FAST)
        self.v.init("me", GOOD, create_recovery=False)
        self.v.enroll("me", GOOD, "wife", "wife-pass-1234")

    def tearDown(self):
        self._t.cleanup()

    def test_successful_entries_carry_a_seq_and_a_mac_failed_ones_do_not(self):
        self.v.read("wife", "wife-pass-1234")      # ok -> authenticated
        self.v.read("wife", "nope-nope-nope")      # fail -> no secret exists to authenticate with
        entries = self.v.read_log()
        seqs = [e["seq"] for e in entries]
        self.assertEqual(seqs, list(range(len(entries))))   # strictly increasing from 0
        ok_entries = [e for e in entries if e["result"] == "ok" and e["user"] == "wife"]
        self.assertTrue(all("mac" in e and e["mac_user"] == "wife" for e in ok_entries))
        fail_entries = [e for e in entries if e["result"].startswith("fail:") and e["user"] == "wife"]
        self.assertTrue(all("mac" not in e for e in fail_entries))

    def test_authenticity_check_passes_with_the_right_passcode(self):
        self.v.read("wife", "wife-pass-1234")
        r = self.v.verify_log("wife", "wife-pass-1234")
        self.assertTrue(r["chain_ok"])
        self.assertEqual(r["auth_checked_for"], "wife")
        self.assertTrue(r["auth_ok"])

    def test_authenticity_check_rejects_wrong_passcode(self):
        with self.assertRaises(VaultError):
            self.v.verify_log("wife", "totally-wrong-code")

    def test_forged_entry_fails_authenticity_even_though_hash_chain_can_be_rebuilt(self):
        """An attacker with file access can always rebuild a self-consistent hash chain (it's
        unkeyed). What they CANNOT do is forge a valid mac for an entry claiming to be
        'wife's, because that needs wife's own passcode. Simulate exactly that: insert a fake
        'wife: unlock ok' entry with a hash-chain that is internally consistent, but no real
        mac (or a mac guessed without the passcode)."""
        self.v.read("wife", "wife-pass-1234")
        lf = Path(self.tmp) / "audit.log"
        entries = [json.loads(l) for l in lf.read_text().splitlines()]
        last = entries[-1]
        forged = {"seq": last["seq"] + 1, "ts": last["ts"] + 1, "user": "wife",
                 "event": "unlock", "result": "ok", "prev": last["hash"]}
        forged["hash"] = self.v._entry_hash(forged)
        forged["mac_user"] = "wife"
        forged["mac"] = "00" * 32   # attacker cannot compute the real one without wife's code
        entries.append(forged)
        lf.write_text("\n".join(json.dumps(e, sort_keys=True) for e in entries) + "\n")
        r = self.v.verify_log("wife", "wife-pass-1234")
        self.assertTrue(r["chain_ok"])          # the chain itself is self-consistent
        self.assertFalse(r["auth_ok"])          # but the forged mac doesn't check out
        self.assertEqual(r["auth_bad_index"], len(entries) - 1)

    def test_one_user_cannot_authenticate_as_another(self):
        """The log key is derived from each user's OWN log_salt + passcode, not a shared
        master-key secret, so knowing your own passcode never lets you produce a valid mac
        for someone else's entries."""
        self.v.read("wife", "wife-pass-1234")
        wife_entry = next(e for e in self.v.read_log() if e.get("mac_user") == "wife")
        me_log_key = self.v._log_key_for("me", GOOD)
        forged_mac = hmac_mod_new(me_log_key, wife_entry["hash"])
        self.assertNotEqual(forged_mac, wife_entry["mac"])

    def test_authenticity_for_a_user_survives_that_users_own_key_rotation(self):
        """Regression test for a real bug found via manual CLI testing: entries logged BEFORE
        an admin's slot gets re-salted (by revoke/rotate-key) must still verify afterwards.
        A log-authentication key tied to the AES-wrap KEK (whose salt legitimately changes on
        every re-wrap) would orphan every pre-rotation entry and misreport them as forged."""
        self.v.enroll("me", GOOD, "bystander", "bystander-pass-99")
        before = self.v.verify_log("me", GOOD)
        self.assertTrue(before["auth_ok"])
        ok, others, new_recovery = self.v.rotate_key("me", GOOD)
        self.assertTrue(ok)
        self.assertEqual(sorted(others), ["bystander", "wife"])
        self.assertIsNone(new_recovery)   # no recovery slot in this vault (create_recovery=False)
        after = self.v.verify_log("me", GOOD)
        self.assertTrue(after["chain_ok"])
        self.assertTrue(after["auth_ok"],
                        "entries from before rotate-key were wrongly flagged as forged")

    def test_anchor_detects_truncation(self):
        anchor = Path(self.tmp) / ".." / "anchor.json"
        anchor = anchor.resolve()
        v = Vault(self.tmp, kdf=FAST, anchor_file=anchor)
        v.read("wife", "wife-pass-1234")
        v.read("wife", "wife-pass-1234")
        self.assertTrue(v.verify_log()["chain_ok"])
        # truncate the tail of the log -- undetectable by the hash chain alone
        lf = Path(self.tmp) / "audit.log"
        lines = lf.read_text().splitlines()
        lf.write_text("\n".join(lines[:-1]) + "\n")
        r = v.verify_log()
        self.assertFalse(r["chain_ok"])
        anchor.unlink(missing_ok=True)

    def test_without_an_anchor_truncation_is_not_detected(self):
        """Honest limitation, tested on purpose: no local-only check can catch pure tail
        truncation. This is why --anchor exists and why it must live off this disk."""
        self.v.read("wife", "wife-pass-1234")
        self.v.read("wife", "wife-pass-1234")
        lf = Path(self.tmp) / "audit.log"
        lines = lf.read_text().splitlines()
        lf.write_text("\n".join(lines[:-1]) + "\n")
        self.assertTrue(self.v.verify_log()["chain_ok"])  # looks fine -- that's the limitation


def hmac_mod_new(key, msg_hash):
    return hmac.new(key, msg_hash.encode(), hashlib.sha256).hexdigest()


# ======================================================================================
# Master-key rotation on revoke / rotate-key
# ======================================================================================
class RotationTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = self._t.name
        self.v = Vault(self.tmp, kdf=FAST)
        self.v.init("me", GOOD, create_recovery=False)
        self.v.enroll("me", GOOD, "wife", "wife-pass-1234")
        self.v.enroll("me", GOOD, "leak", "leak-pass-9999")

    def tearDown(self):
        self._t.cleanup()

    def test_revoke_actually_changes_the_master_key(self):
        """The whole point of fix #2: an exfiltrated (old master key, old vault.bin) pair must
        become useless against the vault.bin that exists AFTER revoke."""
        master_before = self.v.unlock("me", GOOD)
        raw_before = (Path(self.tmp) / "vault.bin").read_bytes()
        self.v.revoke("me", GOOD, "leak")
        raw_after = (Path(self.tmp) / "vault.bin").read_bytes()
        self.assertNotEqual(raw_before, raw_after)
        with self.assertRaises(Exception):   # InvalidTag: old key cannot open the new ciphertext
            AESGCM(master_before).decrypt(raw_after[:12], raw_after[12:], b"irrelevant-aad")

    def test_revoke_requires_reenrollment_of_bystanders(self):
        ok, others, new_recovery = self.v.revoke("me", GOOD, "leak")
        self.assertTrue(ok)
        self.assertEqual(others, ["wife"])
        self.assertIsNone(new_recovery)
        self.assertIsNone(self.v.read("wife", "wife-pass-1234"))
        self.assertIsNotNone(self.v.read("me", GOOD))
        self.assertTrue(self.v.enroll("me", GOOD, "wife", "wife-pass-1234"))
        self.assertIsNotNone(self.v.read("wife", "wife-pass-1234"))

    def test_rotate_key_without_revoking_anyone(self):
        self.v.write("me", GOOD, b"before rotation")
        ok, others, new_recovery = self.v.rotate_key("me", GOOD)
        self.assertTrue(ok)
        self.assertIsNone(new_recovery)
        self.assertEqual(sorted(others), ["leak", "wife"])
        self.assertEqual(self.v.read("me", GOOD), b"before rotation")  # admin: data preserved
        self.assertIsNone(self.v.read("wife", "wife-pass-1234"))        # must re-enroll

    def test_rotate_bumps_epoch_and_is_logged(self):
        cfg_before = json.loads((Path(self.tmp) / "config.json").read_text())
        self.v.rotate_key("me", GOOD)
        cfg_after = json.loads((Path(self.tmp) / "config.json").read_text())
        self.assertEqual(cfg_after["epoch"], cfg_before["epoch"] + 1)
        results = [(e["user"], e["event"]) for e in self.v.read_log()]
        self.assertIn(("me", "rotate-key"), results)
        self.assertIn(("me", "rotate"), results)

    def test_cannot_revoke_self(self):
        with self.assertRaises(VaultError):
            self.v.revoke("me", GOOD, "me")


# ======================================================================================
# File binding / anti-rollback: vault.bin is cryptographically bound to slots.json+config.json
# ======================================================================================
class FileBindingTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = self._t.name
        self.v = Vault(self.tmp, kdf=FAST)
        self.v.init("me", GOOD, create_recovery=False)
        self.v.write("me", GOOD, b"secret payload")

    def tearDown(self):
        self._t.cleanup()

    def test_legitimate_operations_keep_reading_working(self):
        """Enroll/entry-mode/set-lockout all change slots.json or config.json; each must
        re-seal vault.bin so reading afterward still works normally."""
        self.v.enroll("me", GOOD, "wife", "wife-pass-1234")
        self.assertEqual(self.v.read("me", GOOD), b"secret payload")
        self.v.set_entry_mode("me", GOOD, "mouse")
        self.assertEqual(self.v.read("me", GOOD), b"secret payload")
        self.v.enroll("me", GOOD, "chief", "chief-pass-5678")
        self.v.set_lockout("me", GOOD, "permanent")
        self.assertEqual(self.v.read("me", GOOD), b"secret payload")

    def test_external_edit_to_config_breaks_decryption_instead_of_silently_applying(self):
        cfg_file = Path(self.tmp) / "config.json"
        cfg = json.loads(cfg_file.read_text())
        cfg["lockout"] = "permanent"  # pretend an attacker changed this by hand, bypassing set_lockout
        cfg_file.write_text(json.dumps(cfg))
        with self.assertRaises(VaultError) as ctx:
            self.v.read("me", GOOD)
        self.assertIn("tampered", str(ctx.exception).lower())

    def test_external_edit_to_slots_breaks_decryption(self):
        """Add an unrelated entry to slots.json -- 'me's own slot (salt/kdf/wrapped value) is
        untouched, so the passcode still unwraps correctly and unlock succeeds; only the
        FILE'S HASH changed. That alone must still be enough to break vault.bin's AAD."""
        slots_file = Path(self.tmp) / "slots.json"
        slots = json.loads(slots_file.read_text())
        slots["mallory"] = slots["me"]
        slots_file.write_text(json.dumps(slots))
        with self.assertRaises(VaultError) as ctx:
            self.v.read("me", GOOD)
        self.assertIn("tampered", str(ctx.exception).lower())

    def test_vault_tampered_event_is_logged(self):
        cfg_file = Path(self.tmp) / "config.json"
        cfg = json.loads(cfg_file.read_text())
        cfg["entry"] = "mouse"
        cfg_file.write_text(json.dumps(cfg))
        with self.assertRaises(VaultError):
            self.v.read("me", GOOD)
        results = [(e["user"], e["event"], e["result"]) for e in self.v.read_log()]
        self.assertIn(("me", "read", "fail:vault_tampered"), results)


# ======================================================================================
# Recovery user at init, and set-lockout's 2-user floor for 'permanent'
# ======================================================================================
class RecoveryAndSetLockoutTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.tmp = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def test_init_creates_a_recovery_user_by_default(self):
        v = Vault(self.tmp, kdf=FAST)
        code = v.init("me", GOOD)
        self.assertIsNotNone(code)
        slots = json.loads((Path(self.tmp) / "slots.json").read_text())
        self.assertIn("recovery", slots)
        self.assertIsNotNone(v.read("recovery", code))

    def test_no_recovery_option_skips_it(self):
        v = Vault(self.tmp, kdf=FAST)
        code = v.init("me", GOOD, create_recovery=False)
        self.assertIsNone(code)
        slots = json.loads((Path(self.tmp) / "slots.json").read_text())
        self.assertNotIn("recovery", slots)

    def test_recovery_user_can_clear_a_permanent_lock(self):
        v = Vault(self.tmp, kdf=FAST, lock_schedule=(None,))
        code = v.init("me", GOOD)   # recovery created by default
        for _ in range(3):
            self.assertIsNone(v.read("me", BAD))
        self.assertEqual(v.lock_status("me"), math.inf)
        self.assertTrue(v.unlock_user("recovery", code, "me"))
        self.assertIsNone(v.lock_status("me"))

    def test_permanent_lockout_refused_at_init_without_recovery(self):
        v = Vault(self.tmp, kdf=FAST)
        with self.assertRaises(VaultError):
            v.init("me", GOOD, lockout="permanent", create_recovery=False)

    def test_set_lockout_permanent_needs_two_users(self):
        v = Vault(self.tmp, kdf=FAST)
        v.init("me", GOOD, create_recovery=False)
        with self.assertRaises(VaultError):
            v.set_lockout("me", GOOD, "permanent")
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        self.assertTrue(v.set_lockout("me", GOOD, "permanent"))

    def test_set_lockout_takes_effect_immediately(self):
        v = Vault(self.tmp, kdf=FAST)
        v.init("me", GOOD, create_recovery=True)
        v.set_lockout("me", GOOD, "permanent")
        for _ in range(3):
            self.assertIsNone(v.read("me", BAD))
        self.assertEqual(v.lock_status("me"), math.inf)

    def test_recovery_is_a_reserved_username(self):
        v = Vault(self.tmp, kdf=FAST)
        with self.assertRaises(VaultError):
            v.init("recovery", GOOD, create_recovery=False)
        v.init("me", GOOD, create_recovery=False)
        with self.assertRaises(VaultError):
            v.enroll("me", GOOD, "recovery", "another-pass-1234")

    def test_rotate_key_reissues_recovery_instead_of_orphaning_it(self):
        """Regression test for a real bug found via manual CLI testing: 'recovery' cannot be
        re-enrolled through enroll() (it's reserved), so treating it like an ordinary bystander
        that 'must be re-enrolled' after a routine rotate-key would silently and permanently
        destroy the only break-glass path. It must instead be re-wrapped with a fresh code."""
        v = Vault(self.tmp, kdf=FAST, lock_schedule=(None,))
        old_code = v.init("me", GOOD)   # recovery created by default
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        ok, others, new_code = v.rotate_key("me", GOOD)
        self.assertTrue(ok)
        self.assertEqual(others, ["wife"])          # wife: ordinary bystander, must re-enroll
        self.assertNotIn("recovery", others)         # recovery: NOT listed as a bystander
        self.assertIsNotNone(new_code)
        self.assertNotEqual(new_code, old_code)
        # the OLD recovery code is dead (its slot was re-wrapped under a new salt)...
        self.assertIsNone(v.unlock("recovery", old_code))
        # ...but the vault still has a working recovery user, under the NEW code, and it can
        # still do its one job: clear a permanent lock.
        for _ in range(3):
            self.assertIsNone(v.read("me", BAD))
        self.assertEqual(v.lock_status("me"), math.inf)
        self.assertTrue(v.unlock_user("recovery", new_code, "me"))
        self.assertIsNone(v.lock_status("me"))

    def test_revoke_also_reissues_recovery(self):
        v = Vault(self.tmp, kdf=FAST)
        old_code = v.init("me", GOOD)
        v.enroll("me", GOOD, "leak", "leak-pass-12345")
        ok, others, new_code = v.revoke("me", GOOD, "leak")
        self.assertTrue(ok)
        self.assertEqual(others, [])                 # only "leak" existed besides admin+recovery
        self.assertIsNotNone(new_code)
        self.assertIsNone(v.unlock("recovery", old_code))
        self.assertIsNotNone(v.unlock("recovery", new_code))

    def test_revoking_recovery_itself_does_not_reissue_it(self):
        """An admin can deliberately revoke "recovery" as a target (e.g. to turn the feature
        off); that must not immediately hand back a brand-new one."""
        v = Vault(self.tmp, kdf=FAST)
        v.init("me", GOOD)
        v.enroll("me", GOOD, "wife", "wife-pass-1234")
        ok, others, new_code = v.revoke("me", GOOD, "recovery")
        self.assertTrue(ok)
        self.assertIsNone(new_code)
        slots = json.loads((Path(self.tmp) / "slots.json").read_text())
        self.assertNotIn("recovery", slots)


# ======================================================================================
# Mouse-only window (needs tkinter + display)
# ======================================================================================
def _can_open_window():
    if pv.tk is None:
        return False
    try:
        r = pv.tk.Tk()
        r.destroy()
        return True
    except pv.tk.TclError:
        return False


@unittest.skipUnless(_can_open_window(), "needs tkinter and a display")
class MousePadTests(unittest.TestCase):
    def setUp(self):
        self.pad = pv.MousePad("Test pad")
        self.pad.root.update()

    def tearDown(self):
        try:
            self.pad.root.destroy()
        except pv.tk.TclError:
            pass

    # helpers: real Tk mouse events delivered to the real widgets
    def click(self, widget):
        widget.event_generate("<Button-1>", x=5, y=5)
        try:
            self.pad.root.update()
        except pv.tk.TclError:
            pass  # window was closed by the click (OK / Cancel)

    def shown(self):
        return [k.cget("text") for k in self.pad.keys]

    def click_digit(self, d):
        self.click(self.pad.keys[self.shown().index(d)])

    def click_code(self, code):
        for d in code:
            self.click_digit(d)

    def test_ten_keys_show_each_digit_once(self):
        self.assertEqual(sorted(self.shown()), list(pv.DIGITS))

    def test_click_enters_the_digit_shown_and_reshuffles(self):
        before = self.shown()
        self.click(self.pad.keys[4])
        self.assertEqual(len(self.pad.session), 1)
        self.assertNotEqual(self.shown(), before)       # reshuffled (1 in 10! it would not)
        self.assertEqual(self.pad.session.finish(), before[4])

    def test_enter_full_code_with_mouse(self):
        self.click_code("2468013579")
        self.click(self.pad.ok_btn)
        self.assertEqual(self.pad.result, "2468013579")

    def test_undo_removes_last_digit(self):
        self.click_code("123")
        self.click(self.pad.undo_btn)
        self.click_code("9")
        self.click(self.pad.ok_btn)
        self.assertEqual(self.pad.result, "129")

    def test_ok_on_empty_entry_does_nothing(self):
        self.click(self.pad.ok_btn)
        self.assertIsNone(self.pad.result)
        self.assertTrue(self.pad.root.winfo_exists())

    def test_cancel_discards_code(self):
        self.click_code("1234")
        self.click(self.pad.cancel_btn)
        self.assertTrue(self.pad.cancelled)
        self.assertIsNone(self.pad.result)
        with self.assertRaises(pv.PadError):
            self.pad.run()  # window already closed -> no digits ever returned

    def test_keyboard_does_nothing(self):
        r = self.pad.root
        r.focus_force()
        r.update()
        for target in (r, self.pad.keys[0], self.pad.ok_btn):
            for keysym in ("1", "5", "Return", "KP_Enter", "space", "Tab", "BackSpace", "Escape"):
                target.event_generate("<Key>", keysym=keysym)
        r.update()
        self.assertEqual(len(self.pad.session), 0)
        self.assertIsNone(self.pad.result)
        self.assertFalse(self.pad.cancelled)
        self.assertTrue(r.winfo_exists())

    def test_no_widget_is_keyboard_focusable(self):
        widgets = self.pad.keys + [self.pad.ok_btn, self.pad.undo_btn, self.pad.cancel_btn]
        for w in widgets:
            self.assertEqual(str(w.cget("takefocus")), "0", w)

    def test_max_length_enforced(self):
        small = pv.MousePad("x", max_len=3)
        try:
            small.root.update()
            for _ in range(6):
                small.keys[0].event_generate("<Button-1>", x=5, y=5)
            self.assertEqual(len(small.session), 3)
        finally:
            small.root.destroy()

    def test_run_blocks_until_ok_and_returns_code(self):
        def script():
            self.click_code("1357924680")
            self.click(self.pad.ok_btn)
        self.pad.root.after(100, script)
        self.assertEqual(self.pad.run(), "1357924680")

    def test_run_raises_when_cancelled(self):
        self.pad.root.after(100, lambda: self.click(self.pad.cancel_btn))
        with self.assertRaises(pv.PadError):
            self.pad.run()


if __name__ == "__main__":
    unittest.main()
