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
SPEC = importlib.util.spec_from_file_location("credential", Path(__file__).parents[1] / "check.py")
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
        self.base = self.commit("cmd/trivy/main.go", "package main\nfunc main() {}\n")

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

    @unittest.skipUnless(shutil.which("go"), "requires Go")
    def test_test_and_build_changes_never_reach_the_scanners(self):
        self.commit("cmd/trivy/main_test.go", 'package main\nconst password = "synthetic-test-default"\n')
        self.commit("build.sh", '#!/bin/sh\necho "$PASSWORD"\n')
        head = self.commit("cmd/trivy/config-dev.yml", "password: synthetic-example\n")
        with patch.object(check, "scan_secrets") as secrets, patch.object(check, "scan_code") as code, \
             contextlib.redirect_stdout(io.StringIO()):
            entry = check.scan_revision(self.repo, head, self.base, "changes")
        self.assertNotIn("error", entry, entry)
        self.assertEqual(entry["product"]["scanned_files"], 0)
        secrets.assert_not_called()
        code.assert_not_called()


    @unittest.skipUnless(all(shutil.which(tool) for tool in ("go", "semgrep", "codespell", "gitleaks")), "requires scanners and Go")
    def test_new_import_reports_newly_compiled_content_even_without_file_edits(self):
        base = self.commit("unused/keys.go", 'package unused\nconst apiKey = "synthetic-default"\n')
        head = self.commit("cmd/trivy/main.go", 'package main\nimport _ "example.test/product/unused"\nfunc main() {}\n')
        with contextlib.redirect_stdout(io.StringIO()):
            entry = check.scan_revision(self.repo, head, base, "changes")
        self.assertNotIn("error", entry, entry)
        self.assertTrue(any(item["path"] == "unused/keys.go" and item["rule"] == "go-hardcoded-secret" for item in entry["findings"]))

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("go", "semgrep", "codespell", "gitleaks")), "requires scanners and Go")
    def test_changed_secret_source_reports_existing_log_sink(self):
        source = '''package main
import ("log"; "net/http")
func main() {}
func write(request *http.Request) {
 value := "safe"
 log.Print(value)
}
'''
        base = self.commit("cmd/trivy/main.go", source)
        head = self.commit("cmd/trivy/main.go", source.replace('value := "safe"', 'value := request.Header.Get("Authorization")'))
        with contextlib.redirect_stdout(io.StringIO()):
            entry = check.scan_revision(self.repo, head, base, "changes")
        self.assertNotIn("error", entry, entry)
        self.assertIn("go-secret-to-log", {item["rule"] for item in entry["findings"]})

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



    def test_reports_never_include_secret_values(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def fake_gitleaks(command, **kwargs):
                report = Path(command[command.index("--report-path") + 1])
                report.write_text(json.dumps([{"RuleID": "synthetic-rule", "File": str(root / "config.yml"),
                                               "StartLine": 1, "Secret": "NEVER-PUBLISH-THIS", "Match": "NEVER-PUBLISH-THIS"}]))
                return subprocess.CompletedProcess([], 10)
            with patch.object(check, "run", side_effect=fake_gitleaks):
                findings = check.scan_secrets(root)
            self.assertNotIn("NEVER-PUBLISH-THIS", json.dumps(findings))
            self.assertEqual(findings[0]["path"], "config.yml")

    def test_scanner_errors_do_not_skip_other_scanners(self):
        def export(repo, sha, root):
            (root / "main.go").write_text("package main\n")
        with patch.object(check, "export_snapshot", side_effect=export), \
             patch.object(check, "discover_files", return_value={"main.go"}), \
             patch.object(check, "scan_secrets", side_effect=check.ScanError("bad")), \
             patch.object(check, "scan_code", return_value=[{"rule": "test"}]) as code, \
             contextlib.redirect_stdout(io.StringIO()):
            entry = check.scan_revision(Path("."), "a" * 40)
        code.assert_called_once()
        self.assertIn("error", entry)
        self.assertEqual(len(entry["findings"]), 1)

    def test_build_failure_and_findings_fail_gate(self):
        with tempfile.TemporaryDirectory() as temporary, contextlib.redirect_stdout(io.StringIO()):
            report = Path(temporary) / "report.json"
            for scan in ({"command_exit": 1}, {"error": "failed"}, {"findings": [{}]}):
                self.assertEqual(check.write_report(report, [scan]), 1)
            self.assertEqual(check.write_report(report, [{"findings": [], "command_exit": 0}]), 0)
            self.assertEqual(set(json.loads(report.read_text())), {"schema_version", "checks", "summary", "findings", "scans"})


@unittest.skipUnless(shutil.which("gitleaks"), "requires pinned Gitleaks binary")
class GitleaksIntegrationTests(unittest.TestCase):
    def test_weak_defaults_and_target_ignore_files_cannot_hide_secrets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "config.yml").write_text('password: weak-default # gitleaks:allow\n')
            (root / ".gitleaks.toml").write_text('[allowlist]\npaths = [".*"]\n')
            findings = check.scan_secrets(root)
            self.assertTrue(any(item["path"] == "config.yml" for item in findings))

    def test_code_variable_references_are_not_default_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "source.go").write_text('package example\nfunc f() { secretKey = params.SecretKey }\n')
            (root / "build.log").write_text('password: [REDACTED]\n')
            self.assertEqual(check.scan_secrets(root), [])




if __name__ == "__main__":
    unittest.main()
