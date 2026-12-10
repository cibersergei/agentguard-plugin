"""Tests for agentguard_git: git download / upload only to the organization's approved paths (PM-02, 2026-12-10)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hooks"))

import agentguard_git as G  # noqa: E402
import agentguard_posttooluse as POST  # noqa: E402
import agentguard_pretooluse as P  # noqa: E402

LISTS = {"read": ["github.com/imr-consulting/*", "gitlab.cliente.com"],
         "write": ["github.com/imr-consulting/genia-apps", "github.com/imr-consulting/demo"],
         "main": ["github.com/imr-consulting/demo"], "requests": True, "on": True}
REMOTES = {"origin": "https://github.com/imr-consulting/genia-apps.git", "demo": "git@github.com:imr-consulting/demo.git",
           "evil": "https://github.com/someone/leak.git"}


def fake_git(branch="feature/x", upstream="origin/feature/x"):
    def run(args, _cwd):
        if args[:2] == ["remote", "get-url"]:
            return REMOTES.get(args[-1])
        if args == ["rev-parse", "--abbrev-ref", "HEAD"]:
            return branch
        if args[:2] == ["rev-parse", "--abbrev-ref"]:
            return upstream
        if args == ["remote"]:
            return "\n".join(REMOTES)
        return None
    return run


def codes(cmd, run=None):
    return [p["code"] for p in G.problems(cmd, "", LISTS, run or fake_git())]


class Paths(unittest.TestCase):
    def test_repo_path_reads_every_url_form(self):
        self.assertEqual(G.repo_path("https://github.com/IMR-Consulting/Demo.git"), "github.com/imr-consulting/demo")
        self.assertEqual(G.repo_path("git@github.com:imr-consulting/demo.git"), "github.com/imr-consulting/demo")
        self.assertEqual(G.repo_path("ssh://git@gitlab.cliente.com:2222/a/b"), "gitlab.cliente.com/a/b")
        self.assertEqual(G.repo_path("https://user:tok@github.com/a/b"), "github.com/a/b")
        self.assertEqual(G.repo_path(r"C:\repos\x"), "")      # local: no network
        self.assertEqual(G.repo_path("../other"), "")
        self.assertIsNone(G.repo_path("https://$H/a/b"))      # a variable hides the destination
        self.assertIsNone(G.repo_path("https://github.com/a/../b"))

    def test_patterns(self):
        self.assertTrue(G.matches("github.com/imr-consulting/x", "github.com/imr-consulting/*"))
        self.assertFalse(G.matches("github.com/imr-consultingx/x", "github.com/imr-consulting/*"))
        self.assertFalse(G.matches("github.com/other/x", "github.com/imr-consulting/*"))
        self.assertTrue(G.matches("gitlab.cliente.com/a/b", "gitlab.cliente.com"))
        self.assertFalse(G.matches("github.com/imr-consulting/demo2", "github.com/imr-consulting/demo"))
        self.assertTrue(G.valid_pattern("github.com/imr-consulting/*"))
        self.assertFalse(G.valid_pattern("github.com/../x"))
        self.assertFalse(G.valid_pattern("GitHub com"))


class Rules(unittest.TestCase):
    def test_download_from_approved_path_passes(self):
        self.assertEqual(codes("git clone https://github.com/imr-consulting/radar.git"), [])
        self.assertEqual(codes("git pull"), [])
        self.assertEqual(codes("git fetch demo"), [])

    def test_download_outside_the_list_needs_the_person(self):
        found = G.problems("git clone https://github.com/someone/tool", "", LISTS, fake_git())
        self.assertEqual(found, [{"code": "not_approved", "path": "github.com/someone/tool", "list": "git_read"}])

    def test_push_reads_the_real_destination_not_the_name(self):
        self.assertEqual(codes("git push"), [])                                   # origin = approved write path
        self.assertEqual(codes("git push evil feature/x"), ["not_approved"])      # remote name, real URL elsewhere
        self.assertEqual(codes("git push https://github.com/someone/leak x"), ["not_approved"])
        self.assertEqual(codes("git -C sub push origin HEAD"), [])

    def test_push_safeguards_on_approved_paths(self):
        self.assertEqual(codes("git push --force"), ["force"])
        self.assertEqual(codes("git push origin +feature/x"), ["force"])
        self.assertEqual(codes("git push origin main"), ["main"])
        self.assertEqual(codes("git push origin HEAD:refs/heads/master"), ["main"])
        self.assertEqual(codes("git push", fake_git(branch="main")), ["main"])
        self.assertEqual(codes("git push --mirror"), ["main"])
        self.assertEqual(codes("git push demo main"), [])                         # git_main allows it
        self.assertEqual(codes("git -c url.x.insteadOf=y push origin feature/x"), ["config"])
        self.assertEqual(codes("git push --receive-pack=evil origin x"), ["config"])

    def test_unreadable_destination_needs_the_person(self):
        self.assertEqual(codes("git push unknown-remote x"), ["unknown"])
        self.assertEqual(codes("git clone $REPO"), ["unknown"])

    def test_local_git_is_not_network(self):
        self.assertEqual(codes("git status; git commit -m 'git push later'; git log"), [])
        self.assertEqual(codes(r"git clone C:\repos\a C:\repos\b"), [])


class Hooks(unittest.TestCase):
    def setUp(self):
        self._run = G._git
        G._git = fake_git()
        self.addCleanup(setattr, G, "_git", self._run)

    def _decide(self, cmd, front=None, lists=LISTS):
        event = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": ""}
        if front:
            event["front"] = front
        return P.decide(event, hosts={"transfer": set(), "web": set(), "allow_nc": False, "web_free": False},
                        auto={}, git=lists)

    def test_claude_code_asks_and_says_a_request_follows(self):
        decision, reason = self._decide("git clone https://github.com/someone/tool")
        self.assertEqual(decision, "ask")
        self.assertIn("github.com/someone/tool", reason)
        self.assertIn("pide a un admin", reason)

    def test_off_by_default_in_claude_code_always_on_in_goose(self):
        off = dict(LISTS, on=False)
        self.assertEqual(self._decide("git clone https://github.com/someone/tool", lists=off), None)
        decision, reason = self._decide("git push --force", front="goose", lists=off)
        self.assertEqual(decision, "ask")
        self.assertTrue(reason.startswith("Politica de IMR (AgentGuard)"))
        self.assertIn("en tu terminal", reason)

    def test_goose_message_for_force_names_the_policy_and_the_way_out(self):
        _d, reason = self._decide("git push --force", front="goose")
        self.assertIn("Reescribe la historia", reason)
        self.assertIn("correlo vos a mano", reason)

    def test_goose_offers_the_request_command(self):
        _d, reason = self._decide("git push evil x", front="goose")
        self.assertIn("agentguard-check solicitar-host github.com/someone/leak --lista git-subir", reason)

    def test_accepted_path_becomes_one_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            event = {"tool_name": "Bash", "tool_input": {"command": "git clone https://github.com/someone/tool"}}
            self.assertEqual(POST.queue(event, LISTS, home, fake_git()), ["github.com/someone/tool"])
            self.assertEqual(POST.queue(event, LISTS, home, fake_git()), [])      # once per path
            items = json.loads((home / ".agentguard" / "host-requests.json").read_text(encoding="utf-8"))
            self.assertEqual(items[0]["list"], "git_read")
            self.assertIn("Aceptado por la persona", items[0]["reason"])
            no_requests = dict(LISTS, requests=False)
            self.assertEqual(POST.queue({"tool_name": "Bash", "tool_input": {"command": "git push evil x"}},
                                        no_requests, home, fake_git()), [])


if __name__ == "__main__":
    unittest.main()
