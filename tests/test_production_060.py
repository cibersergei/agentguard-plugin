"""Plugin 0.6.0 (.kiro/specs/agentguard-menos-aprobaciones): project root, git read right, production always asks."""

import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("agentguard_pretooluse", ROOT / "src" / "hooks" / "agentguard_pretooluse.py")
hook = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(hook)
auto, git = hook.autoallow, hook.gitpaths

HOSTS = {"203.0.113.10"}
NAMES = ["app_db_prod", "app-shell@prod", "/opt/app-production", "-site prod"]
CFG = {"mode": "transfer_y_comandos", "prefixes": ["aws ec2 describe-"], "never": [], "edits": "todo", "production": NAMES}
SSH = "ssh -i ~/.ssh/k ec2-user@203.0.113.10 "
GIT_OFF = {"read": [], "write": [], "main": [], "requests": False, "on": False}


def decide(cmd, tool="Bash", cfg=CFG, lists=GIT_OFF, cwd=""):
    r = hook.decide({"tool_name": tool, "tool_input": {"command": cmd}, "cwd": cwd}, env={}, hosts=HOSTS, auto=cfg, git=lists)
    return r[0] if r else None


class ProductionTest(unittest.TestCase):
    def test_a_command_that_names_production_asks(self):
        for cmd, tool in [(SSH + "\"sudo -u postgres psql -c 'DROP DATABASE app_db_prod'\"", "Bash"),
                          (SSH + '"sudo systemctl restart app-shell@prod"', "PowerShell"),
                          ("D=app_db_prod; " + SSH + '"psql -d $D -c \'delete from x\'"', "Bash"),
                          ("$d='app_db_prod'; " + SSH + '"psql -d $d"', "PowerShell"),
                          ("scp a.py ec2-user@203.0.113.10:/opt/app-production/api/", "Bash"),
                          ("pwsh -NoProfile -File ./scripts/site-ssh.ps1 -Site prod -Command 'wp plugin list'", "PowerShell"),
                          ("cat x.sql | psql APP_DB_PROD", "Bash"),
                          ("find /opt/app-production -name x -delete", "Bash"),
                          ('echo "$(psql app_db_prod)"', "Bash")]:
            self.assertEqual(decide(cmd, tool), "ask", cmd)
            self.assertNotEqual(decide(cmd, tool, dict(CFG, production=[])), "ask", "only with the checkbox: " + cmd)

    def test_other_environments_and_local_reads_do_not_ask(self):
        self.assertEqual(decide(SSH + '"systemctl status app-shell@prod-dev app_db_prod2"'), "allow", "whole names only")
        self.assertIsNone(decide("grep -rn app_db_prod docs | head"))
        self.assertIsNone(decide('git commit -m "fix: app-shell@prod restarts"'))

    def test_a_deny_still_wins(self):
        self.assertEqual(decide('ssh evil.example "psql app_db_prod"'), "deny")

    def test_settings_need_the_checkbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "b.json"
            for flag, want in [(True, ["app-shell@prod"]), (False, []), ("true", []), (None, [])]:
                params = {"agentguard_confirm_production": flag, "agentguard_production_names": [" APP-shell@prod ", "abc", 7]}
                f.write_text(json.dumps({"data": {"params": params}}), encoding="utf-8")
                self.assertEqual(auto.settings(f)["production"], want, flag)


class ProjectRootTest(unittest.TestCase):
    P = "C:/work/repo"

    def edit(self, path, cwd, project=P):
        r = hook.decide({"tool_name": "Edit", "tool_input": {"file_path": path}, "cwd": cwd},
                        env={"CLAUDE_PROJECT_DIR": project} if project else {}, hosts=HOSTS, auto=CFG)
        return r[0] if r else None

    def test_edit_from_a_subfolder(self):
        self.assertEqual(self.edit(r"C:\work\repo\tests\a.py", r"C:\work\repo\api\static"), "allow")
        self.assertEqual(self.edit(r"C:\work\repo\tests\a.py", r"C:\work\repo\api", "/c/work/repo"), "allow")
        self.assertIsNone(self.edit(r"C:\work\repo\tests\a.py", r"C:\work\repo\api", None))

    def test_what_stays_out(self):
        self.assertIsNone(self.edit("C:/work/other/a.py", "C:/work/repo/api"), "another project")
        self.assertIsNone(self.edit("C:/work/repo2/a.py", "C:/work/repo/api"), "same start of the name")
        self.assertIsNone(self.edit("C:/work/repo/CLAUDE.md", "C:/work/repo/api"))
        self.assertIsNone(self.edit("C:/work/repo/.github/x.yml", "C:/work/repo/api"))
        self.assertEqual(self.edit("C:/work/repo/.env", "C:/work/repo/api"), "deny")
        self.assertEqual(self.edit("C:/work/repo/.claude/settings.json", "C:/work/repo/api"), "ask")
        self.assertIsNone(self.edit("C:/x/a.py", "C:/x/y", "C:/"), "a drive is never a project")

    def test_a_worktree_is_its_own_root(self):
        w = "C:/work/repo/.claude/worktrees/w1"
        self.assertEqual(self.edit(w + "/tests/a.py", w + "/api"), "allow")
        self.assertIsNone(self.edit("C:/work/repo/a.py", w + "/api"), "the main checkout is outside the worktree")


class GitReadTest(unittest.TestCase):
    LISTS = {"read": [], "write": ["github.com/acme/*"], "main": [], "requests": False, "on": True}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name).resolve().as_posix()
        for args in (["init", "-q", "-b", "work"], ["remote", "add", "origin", "https://github.com/acme/app.git"]):
            subprocess.run(["git", "-C", self.repo] + args, check=True, capture_output=True)

    def ask(self, cmd, tool="Bash"):
        return decide(cmd, tool, dict(CFG, production=[]), self.LISTS, cwd=self.repo)

    def test_push_u_is_set_upstream(self):
        self.assertIsNone(self.ask("git push -u origin work"))
        self.assertEqual(self.ask("git push -u origin main"), "ask")
        self.assertEqual(self.ask("git push -u --force origin work"), "ask")
        self.assertEqual(self.ask("git push -u https://github.com/other/x.git work"), "ask")
        self.assertEqual(self.ask("git push --receive-pack=evil origin work"), "ask")
        self.assertEqual(self.ask("git clone -u evil https://github.com/acme/app"), "ask", "in clone, -u runs a program")

    def test_powershell_variable_without_spaces(self):
        self.assertIsNone(decide(f"$w='{self.repo}'; git -C $w push -q origin work", "PowerShell", dict(CFG, production=[]), self.LISTS))
        self.assertEqual(decide(f"$w='{self.repo}'; git -C $w push origin main", "PowerShell", CFG, self.LISTS), "ask")

    @unittest.skipUnless(os.name == "nt", "Git Bash paths")
    def test_git_bash_path(self):
        path = "/" + self.repo[0].lower() + self.repo[2:]
        self.assertIsNone(decide(f"git -C {path} push origin work", cfg=dict(CFG, production=[]), lists=self.LISTS))


class VariableTest(unittest.TestCase):
    def test_a_changed_variable_is_not_replaced(self):
        """H=evil; use; H=good: the last value must not hide the first one."""
        for cmd, tool in [("H=evil.example; ssh $H id; H=203.0.113.10", "Bash"),
                          ("H=evil.example; $H=203.0.113.10; ssh $H id", "Bash"),
                          ("$h='evil.example'; ssh $h id; $h='203.0.113.10'", "PowerShell")]:
            self.assertEqual(decide(cmd, tool), "deny", cmd)

    def test_waits_and_text_next_to_an_approved_query(self):
        self.assertEqual(decide('sleep 5; aws ec2 describe-instances; echo "listo"'), "allow")
        self.assertIsNone(decide("aws ec2 describe-instances; echo x > a.txt"))
        self.assertIsNone(decide("aws ec2 describe-instances; aws ec2 stop-instances --instance-ids i-1"))


if __name__ == "__main__":
    unittest.main()
