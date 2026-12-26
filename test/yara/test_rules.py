"""Tests for rules/yara with the real YARA engine. Samples are read as text, never run.

    python3 -m pip install -r test/yara/requirements.txt
    python3 -I test/yara/test_rules.py
"""
import base64
import json
import pathlib
import re
import unittest

import yara

HERE = pathlib.Path(__file__).resolve().parent
RULE_FILE = HERE.parents[1] / "rules" / "yara" / "discord-token-stealers.yar"
RULES = yara.compile(str(RULE_FILE), error_on_warning=True)
SAMPLES = json.loads((HERE / "expected.json").read_text())["samples"]
HUNTING = {"Discord_Core_Module_Writer"}
D = "DiscordStealer_"
# For one sample per rule: string groups the rule cannot do without, and how many it needs of each.
NEEDED = [
    ("encrypted-token-python", D + "Encrypted_Token_Decrypt", {"marker": 1, "key": 1, "dec": 1}),
    ("token-regex-js", D + "Token_Regex_Over_Storage", {"re": 1, "store": 1}),
    ("client-sweep", D + "Client_Sweep_With_Sink", {"store": 1, "client": 2, "sink": 1}),
    ("core-injector", D + "Core_Injector", {"core": 1, "write": 1, "hook": 1}),
    ("core-writer-no-webhook", "Discord_Core_Module_Writer", {"core": 1, "file": 1, "write": 1}),
    ("electron-debugger-hook", D + "Electron_Credential_Hook", {"electron": 1, "tap": 1, "target": 2, "discord": 1}),
    ("electron-webrequest-hook", D + "QR_Login_Block", {"gateway": 1, "hook": 1, "cancel": 1}),
    ("account-value-report", D + "Account_Value_Report", {"billing": 1, "me": 1, "sink": 1}),
    ("protector-kill", D + "Protection_Bypass", {"dtp": 3, "kill": 1}),
    ("betterdiscord-patch", D + "Protection_Bypass", {"bd": 1, "patch": 1}),
    ("backup-code-search", D + "Backup_Code_Search", {"name": 1, "walk": 1, "sink": 1}),
]


def matches(data: bytes) -> list[str]:
    return sorted(m.rule for m in RULES.match(data=data))


def text(name: str) -> str:
    return (HERE / "samples" / name).read_text()


class RuleTests(unittest.TestCase):
    def test_samples(self):
        for s in SAMPLES:
            with self.subTest(s["file"]):
                self.assertEqual(matches(text(s["file"]).encode()), s["rules"])

    def test_every_sample_is_listed_and_inert(self):
        self.assertEqual({p.name for p in (HERE / "samples").iterdir()}, {s["file"] for s in SAMPLES})
        for s in SAMPLES:
            with self.subTest(s["file"]):
                body = text(s["file"])
                self.assertNotRegex(body, r"webhooks/[1-9]\d{5,}")
                self.assertTrue(body.splitlines()[0].endswith(("published reports", "same words as a")))

    def test_near_misses_hit_no_stealer_rule(self):
        near = [s for s in SAMPLES if s["file"].startswith("near-")]
        self.assertGreaterEqual(len(near), 10)
        for s in near:
            self.assertLessEqual(set(s["rules"]), HUNTING, s["file"])

    def test_every_rule_has_a_sample_and_a_source(self):
        hit = {r for s in SAMPLES for r in s["rules"]}
        for r in RULES:
            with self.subTest(r.identifier):
                self.assertIn(r.identifier, hit)
                for key in ("description", "severity", "reference", "catches", "misses"):
                    self.assertTrue(r.meta.get(key), key)
                self.assertTrue(r.meta["reference"].startswith("https://"))

    def test_each_part_of_a_rule_is_needed(self):
        """Blank out one group of strings, down to one too few, and the rule must stop matching."""
        self.assertEqual({rule for _, rule, _ in NEEDED}, {r.identifier for r in RULES})
        for name, rule, groups in NEEDED:
            body = text(f"{name}.sample.txt").encode()
            hit = next(m for m in RULES.match(data=body) if m.rule == rule)
            for group, need in groups.items():
                with self.subTest(rule=rule, group=group):
                    strings = [x for x in hit.strings if x.identifier.lstrip("$").rstrip("0123456789").split("_")[0] == group]
                    self.assertGreaterEqual(len(strings), need)
                    cut = bytearray(body)
                    for x in strings[need - 1:]:
                        for i in x.instances:
                            cut[i.offset:i.offset + i.matched_length] = b"~" * i.matched_length
                    self.assertNotIn(rule, matches(bytes(cut)))

    def test_strings_stored_as_utf16(self):
        """.NET builds keep strings as UTF-16."""
        for name in ("encrypted-token-python", "token-regex-js", "client-sweep", "account-value-report", "core-injector"):
            with self.subTest(name):
                body = text(f"{name}.sample.txt")
                self.assertEqual(matches(body.encode("utf-16-le")), matches(body.encode()))

    def test_base64_webhook_and_marker(self):
        """Two of the reports describe addresses kept as base64."""
        hidden = lambda m: base64.b64encode(m[0].encode()).decode()
        sweep = re.sub(r"https://discord\.com/api/webhooks/\S+?(?=')", hidden, text("client-sweep.sample.txt"))
        self.assertNotIn("webhooks", sweep)
        self.assertEqual(matches(sweep.encode()), ["DiscordStealer_Client_Sweep_With_Sink"])
        token = re.sub(r"dQw4w9WgXcQ:", hidden, text("encrypted-token-python.sample.txt"))
        self.assertNotIn("dQw4w9WgXcQ", token)
        self.assertEqual(matches(token.encode()), ["DiscordStealer_Encrypted_Token_Decrypt"])

    def test_token_regex_spellings(self):
        """Spellings quoted in the JFrog reports, plus doubled backslashes and spelled-out classes."""
        for shape in (
            r"[\d\w_-]{24}\.[\d\w_-]{6}\.[\d\w_-]{27}",
            r"mfa\.[\d\w_-]{84}",
            r"[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{27}",
            r"[a-zA-Z0-9_-]{23,28}\.[a-zA-Z0-9_-]{6,7}\.[a-zA-Z0-9_-]{27,}",
        ):
            with self.subTest(shape):
                self.assertEqual(matches(f"{shape} leveldb".encode()), ["DiscordStealer_Token_Regex_Over_Storage"])
                self.assertEqual(matches(shape.encode()), [])

    def test_one_sign_is_never_enough(self):
        """No single line of any sample may set off a stealer rule."""
        for s in SAMPLES:
            for line in text(s["file"]).splitlines():
                self.assertEqual([m for m in matches(line.encode()) if m not in HUNTING], [], line)


if __name__ == "__main__":
    unittest.main()
