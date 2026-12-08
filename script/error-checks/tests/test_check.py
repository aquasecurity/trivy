import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).parents[1]))
SPEC = importlib.util.spec_from_file_location("error", Path(__file__).parents[1] / "check.py")
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


def setUpModule():
    # Self-tests must not publish synthetic findings into the workflow summary.
    global report_environment
    report_environment = patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": "", "CHECK_BASE_BRANCH": ""})
    report_environment.start()


def tearDownModule():
    report_environment.stop()


class CommitTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name)
        self.git("init", "-b", "main")
        self.git("config", "user.email", "scanner-test@example.invalid")
        self.git("config", "user.name", "Scanner Test")
        self.initial = self.commit("go.mod", "module example.test/product\n\ngo 1.20\n")
        self.base = self.commit("cmd/registry/main.go", "package main\nfunc main() {}\n")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], stderr=subprocess.DEVNULL).decode().strip()

    def commit(self, name, content):
        (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
        (self.repo / name).write_text(content)
        self.git("add", name)
        self.git("commit", "-s", "-qm", "scanner fixture")
        return self.git("rev-parse", "HEAD")

    def select(self, kind, event, head):
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": kind, "GITHUB_SHA": head}):
            return check.select_commits(self.repo, event)

    def test_every_commit_even_if_head_removes_defect(self):
        first = self.commit("secret.txt", "synthetic failing commit")
        head = self.commit("secret.txt", "fixed in later commit")
        event = {"pull_request": {"base": {"sha": self.base}, "head": {"sha": head}}}
        self.assertEqual(self.select("pull_request", event, head), [first, head])
        event = {"before": self.base, "after": head, "commits": []}
        self.assertEqual(self.select("push", event, head), [first, head])

    def test_merge_result_is_scanned(self):
        self.git("checkout", "-b", "feature")
        head = self.commit("feature.txt", "feature")
        self.git("checkout", "main")
        self.commit("main.txt", "new base change")
        self.git("merge", "--signoff", "--no-ff", "feature", "-m", "merge fixture")
        merged = self.git("rev-parse", "HEAD")
        event = {"pull_request": {"base": {"sha": self.base}, "head": {"sha": head}}}
        self.assertEqual(self.select("pull_request", event, merged), [head, merged])

    def test_new_branch_does_not_skip_commits(self):
        head = self.commit("new.txt", "new")
        event = {"before": "0" * 40, "after": head}
        self.assertEqual(self.select("push", event, head), [self.initial, self.base, head])

    def test_new_feature_branch_only_excludes_shared_default_history(self):
        self.git("update-ref", "refs/remotes/origin/main", self.base)
        first = self.commit("first.txt", "first")
        head = self.commit("last.txt", "last")
        event = {"before": "0" * 40, "after": head, "ref": "refs/heads/feature",
                 "repository": {"default_branch": "main"}}
        self.assertEqual(self.select("push", event, head), [first, head])

    def test_new_branch_uses_configured_release_base(self):
        self.git("update-ref", "refs/remotes/origin/release/2.8", self.base)
        head = self.commit("topic.txt", "topic")
        event = {"before": "0" * 40, "after": head, "ref": "refs/heads/topic",
                 "repository": {"default_branch": "main"}}
        with patch.dict(os.environ, {"CHECK_BASE_BRANCH": "release/2.8"}):
            self.assertEqual(self.select("push", event, head), [head])

    def test_manual_and_merge_queue_scan_full_head(self):
        for kind in ("workflow_dispatch", "merge_group"):
            self.assertEqual(self.select(kind, {}, self.base), [self.base])

    def test_event_policy_uses_changes_before_merge_and_full_product_after_merge(self):
        head = self.commit("docs.txt", "documentation")
        push = {"before": self.base, "after": head, "ref": "refs/heads/feature", "repository": {"default_branch": "main"}}
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push", "GITHUB_SHA": head}):
            self.assertEqual([item[2] for item in check.select_scans(self.repo, push)], ["changes"])
            push["ref"] = "refs/heads/main"
            self.assertEqual([item[2] for item in check.select_scans(self.repo, push)], ["changes", "full"])
        merged = {"action": "closed", "pull_request": {"merged": True, "merge_commit_sha": head}}
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_SHA": head}):
            self.assertEqual(check.select_scans(self.repo, merged), [(head, None, "full")])
            merged["pull_request"]["merged"] = False
            self.assertEqual(check.select_scans(self.repo, merged), [])





    def test_missing_history_and_invalid_sha_fail_closed(self):
        with self.assertRaises(check.ScanError):
            check.commit(self.repo, "--all")
        with self.assertRaises(check.ScanError):
            self.select("push", {"before": "f" * 40, "after": self.base}, self.base)

    def test_changed_ranges_treat_embedded_asset_names_as_literal_paths(self):
        self.commit("assets/a.conf", "safe\n")
        base = self.commit("assets/[a].conf", "safe\n")
        head = self.commit("assets/[a].conf", "changed\n")
        changes = check.changed_ranges(self.repo, head, base, {"assets/a.conf", "assets/[a].conf"})
        self.assertEqual(changes, {"assets/[a].conf": [(1, 1)]})

    def test_snapshot_ignores_export_ignore_and_never_follows_symlinks(self):
        self.commit(".gitattributes", "hidden.go export-ignore\n")
        self.commit("hidden.go", "package hidden")
        (self.repo / "outside-link").symlink_to("/etc/passwd")
        self.git("add", "outside-link")
        sha = self.commit("last.txt", "last")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            check.export_snapshot(self.repo, sha, root)
            self.assertEqual((root / "hidden.go").read_text(), "package hidden")
            self.assertFalse((root / "outside-link").exists())



class PolicyTests(unittest.TestCase):
    def message_rules(self, text, spelling_exit=0):
        return {item["rule"] for item in check.message_findings(
            text, "errors.go", 3, misspelled=spelling_exit == 65)}





    def test_escalation_requires_self_service(self):
        self.assertIn("error-contact-only", self.message_rules("DNS failed. Contact technical support."))
        self.assertNotIn("error-contact-only", self.message_rules(
            "DNS lookup failed. Verify the configured DNS server and retry. If it persists, contact support."))
        self.assertIn("error-contact-only", self.message_rules("Contact your administrator"))
        self.assertIn("error-contact-only", self.message_rules("Contact support to configure the cluster"))
        self.assertNotIn("error-contact-only", self.message_rules("Contact support if needed. Check DNS and retry."))


    def test_messages_provide_clear_troubleshooting_guidance(self):
        self.assertIn("error-cryptic", self.message_rules("Unknown error"))
        self.assertIn("error-cryptic", self.message_rules("Server error"))
        self.assertIn("error-missing-remediation", self.message_rules("Registry connection failed"))
        self.assertIn("error-repeated-word", self.message_rules("Check the the DNS server"))
        self.assertIn("error-spelling", self.message_rules("Check the occured error", spelling_exit=65))
        self.assertEqual(self.message_rules("Invalid port: set a port from 1 to 65535 and retry"), set())


    def test_build_failure_and_findings_fail_gate(self):
        with tempfile.TemporaryDirectory() as temporary, contextlib.redirect_stdout(io.StringIO()):
            report = Path(temporary) / "report.json"
            for scan in ({"command_exit": 1}, {"error": "failed"}, {"findings": [{}]}):
                self.assertEqual(check.write_report(report, [scan]), 1)
            self.assertEqual(check.write_report(report, [{"findings": [], "command_exit": 0}]), 0)
            self.assertEqual(set(json.loads(report.read_text())), {"schema_version", "checks", "summary", "findings", "scans"})






if __name__ == "__main__":
    unittest.main()
