import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class WorkflowSecurityTests(unittest.TestCase):
    def test_actions_are_pinned_to_immutable_commits(self):
        workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertTrue(workflows)
        for path in workflows:
            name = path.name
            text = path.read_text(encoding="utf-8")
            uses = [
                line.strip()
                for line in text.splitlines()
                if line.strip().startswith("uses:")
            ]
            self.assertTrue(uses, name)
            for line in uses:
                with self.subTest(workflow=name, line=line):
                    self.assertRegex(
                        line,
                        r"^uses:\s+actions/[a-z0-9-]+@[0-9a-f]{40}(\s+#.*)?$",
                    )
            self.assertNotIn("pull_request_target", text)

    def test_workflows_separate_read_and_write_jobs(self):
        for name in ("check.yml", "socks5-check.yml"):
            text = (ROOT / ".github" / "workflows" / name).read_text(
                encoding="utf-8"
            )
            with self.subTest(workflow=name):
                self.assertIn("permissions:\n  contents: read", text)
                self.assertIn("permissions:\n      contents: write", text)
                self.assertIn("persist-credentials: false", text)
                self.assertIn("needs: check", text)
                self.assertIn("Twiddllo", text)
                self.assertIn("alireza.nekounam86@gmail.com", text)
                self.assertIn("[skip ci]", text)

    def test_check_workflow_installs_runtime_and_lint_dependencies(self):
        text = (ROOT / ".github" / "workflows" / "check.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("pip install", text)
        self.assertIn("-r requirements.txt", text)
        self.assertIn("-r requirements-dev.txt", text)

    def test_ci_workflow_is_read_only(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("permissions:\n  contents: read", text)
        self.assertNotIn("contents: write", text)
        self.assertIn("persist-credentials: false", text)

    def test_xray_download_is_checksum_verified(self):
        text = (ROOT / ".github" / "workflows" / "check.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("XRAY_SHA256:", text)
        self.assertIn("sha256sum", text)
        self.assertIn("Xray checksum verification failed", text)

    def test_runtime_requirements_are_pinned(self):
        lines = [
            line.strip()
            for line in (ROOT / "requirements.txt")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertTrue(lines)
        for line in lines:
            with self.subTest(line=line):
                self.assertRegex(line, r"^[A-Za-z0-9_.-]+==[0-9][A-Za-z0-9_.+-]*$")


if __name__ == "__main__":
    unittest.main()
