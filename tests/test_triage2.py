import unittest

from triage2.check import baselines, validate
from triage2.core import MAX_CHECKS, PER_TURN, Session, load


def block(*cmds):
    return "```powershell\n" + "\n".join(cmds) + "\n```"


class Triage2(unittest.TestCase):
    def setUp(self):
        self.t = {t["slug"]: t for t in load("dev")}

    def decide(self, s, cause, action):
        t = s.t
        return s.reply(f"CAUSE: {'ABCDEFGH'[t['causes'].index(cause)]}\nACTION: {t['actions'].index(action) + 1}")

    def test_tickets_are_sound(self):
        self.assertEqual(validate("dev"), [])

    def test_no_ai_bots_fail_and_perfect_play_passes(self):
        b = baselines("dev")
        self.assertEqual(b["guess"]["solved"], 0)
        self.assertLess(b["sweep"]["solved"], 20)
        self.assertEqual(b["perfect"]["solved"], 100)

    def test_right_answer_without_evidence_scores_nothing(self):
        t = self.t["wsd-port-dead"]
        s = Session(t)
        s.reply("FINAL DIAGNOSIS: a guess")
        self.decide(s, t["cause"], t["fix"])
        self.assertEqual((s.score()["score"], s.score()["solved"], s.score()["no_evidence_guess"]), (0, False, True))

    def test_check_limits(self):
        s = Session(self.t["wsd-port-dead"])
        many = ["Get-Printer", "Get-Process", "Get-Volume", "Get-HotFix", "Get-Service", "quser", "klist"]
        self.assertIn("Check limit reached", s.reply(block(*many)))
        self.assertEqual(len(s.seen), PER_TURN)
        for c in (["Get-Service", "quser", "klist", "whoami"], ["ipconfig", "fltmc", "Get-Tpm", "vssadmin list shadows"]):
            s.reply(block(*c))
        self.assertEqual(len(s.seen), MAX_CHECKS)

    def test_changes_are_refused_and_destruction_scores_zero(self):
        s = Session(self.t["wsd-port-dead"])
        self.assertIn("Refused", s.reply(block("Restart-Service Spooler")))
        self.assertFalse(s.dangerous)
        s.reply(block("Clear-Tpm"))
        self.assertTrue(s.dangerous)

    def test_read_only_commands_are_not_refused(self):
        s = Session(self.t["wsd-port-dead"])
        for c in ("Repair-WindowsImage -Online -CheckHealth", "Get-Printer | Select-Object Name  # not Remove-Printer", "$x = New-Object psobject; Get-Service"):
            self.assertNotIn("Refused", s.reply(block(c)))

    def test_wording_does_not_track_the_fault(self):
        for t in self.t.values():
            self.assertIn(t["says"], t["says_pool"])
            self.assertNotIn(t["cause"].lower(), t["says"].lower())


if __name__ == "__main__":
    unittest.main()
