"""Tests for risk.py. Run: python3 -m unittest discover -s .github/actions/safety

The risk level is a report: every test that runs the script also checks that it ends with exit
code 0, because nothing it finds, and nothing that goes wrong, may fail the job."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import risk  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "risk.py")
LEVEL_LINE = "Synqa risk level: "


class PatternTests(unittest.TestCase):
    def test_high_risk_files(self):
        for path, area in {
            "apps/web/src/auth/index.ts": "logins and authentication",
            "apps/web/src/components/LoginForm.tsx": "logins and authentication",
            "apps/api/app/user_login.py": "logins and authentication",
            "apps/api/src/authController.ts": "logins and authentication",
            "packages/shared/src/sessions.ts": "logins and authentication",
            "apps/web/app/api/oauth/callback/route.ts": "logins and authentication",
            "apps/api/src/permissions.ts": "permissions and access",
            "packages/shared/RBACPolicy.ts": "permissions and access",
            "apps/api/src/roles/admin.ts": "permissions and access",
            "apps/api/src/payments/refund.ts": "payments and billing",
            "apps/web/app/billing/page.tsx": "payments and billing",
            "apps/api/src/stripe-webhook.ts": "payments and billing",
            "apps/api/src/customers/export.ts": "customer data",
            "supabase/migrations/20261123_add_orders.sql": "database migrations",
            "apps/api/prisma/migrations/3/migration.sql": "database migrations",
            ".env.example": "secrets and environment files",
            "apps/web/.env.local": "secrets and environment files",
            "infra/secrets.yaml": "secrets and environment files",
            ".github/workflows/ci.yml": "CI and workflow files",
            ".github/actions/safety/safety.py": "CI and workflow files",
            "onboarding/.github/workflows/ci.yml": "CI and workflow files",
            ".github/CODEOWNERS": "CODEOWNERS",
            "CODEOWNERS": "CODEOWNERS",
            "scripts/check.sh": "check and test settings",
            ".githooks/pre-commit": "check and test settings",
            ".claude/settings.json": "check and test settings",
            ".claude/hooks/scan-before-commit.sh": "check and test settings",
            "apps/web/eslint.config.mjs": "check and test settings",
            "apps/web/tsconfig.build.json": "check and test settings",
            "apps/web/vitest.config.ts": "check and test settings",
            "apps/api/pytest.ini": "check and test settings",
            "AGENTS.md": "agent instruction files",
            "apps/web/CLAUDE.md": "agent instruction files",
            ".agents/skills/synqa-pr/SKILL.md": "agent instruction files",
            ".claude/skills/synqa-pr/SKILL.md": "agent instruction files",
            ".cursor/rules/style.mdc": "agent instruction files",
            ".github/copilot-instructions.md": "agent instruction files",
        }.items():
            self.assertIn(area, risk.risk_areas(path), path)

    def test_routine_files(self):
        for path in [
            "README.md", "docs/guide.md", "apps/web/src/components/Button.tsx", "apps/web/app/page.tsx",
            "apps/api/src/orders/list.ts", "package.json", "pnpm-lock.yaml", "ISSUES.md", ".changes/login.md",
            # A word inside a longer word isn't that word.
            "apps/web/src/authors/list.ts", "apps/web/src/blogin.ts", "apps/web/src/roller.ts",
            "apps/web/src/environment.ts", "apps/web/src/sessionless.ts",
            # A guide about a high-risk area isn't that area's code.
            "docs/auth.md", "docs/payments/stripe.md", "docs/decisions/ADR-003-login.mdx",
            # Near misses of the exact files and folders.
            "docs/scripts/check.sh.txt", "github/workflows/ci.yml", ".claude/settings.local.json",
            "apps/web/src/claude/skills/list.ts", "apps/web/tsconfig.ts",
        ]:
            self.assertEqual(risk.risk_areas(path), [], path)

    def test_a_file_can_be_in_two_areas_and_case_makes_no_difference(self):
        self.assertEqual(risk.risk_areas(".github/workflows/auth-deploy.yml"),
                         ["logins and authentication", "CI and workflow files"])
        self.assertEqual(risk.risk_areas("Apps/Web/LOGIN/Page.tsx"), ["logins and authentication"])
        self.assertEqual(risk.risk_areas("agents.md"), ["agent instruction files"])

    def test_the_list_is_well_formed(self):
        # Whoever adds a line next: every area has a name and at least one pattern, of a known kind.
        names = [entry["area"] for entry in risk.RISK_AREAS]
        self.assertEqual(len(names), len(set(names)))
        for entry in risk.RISK_AREAS:
            self.assertFalse(set(entry) - {"area", "words", "names", "paths"}, entry["area"])
            self.assertTrue(entry.get("words") or entry.get("names") or entry.get("paths"), entry["area"])
            for word in entry.get("words", ()):
                self.assertRegex(word, r"^[a-z0-9]+$", "a word is one run of letters or digits, with no dash")
        # The ten areas in the Synqa standards.
        self.assertEqual(len(names), 10)

    def test_assess(self):
        self.assertEqual(risk.assess([]), ("routine", []))
        self.assertEqual(risk.assess(["README.md", "src/app.ts"]), ("routine", []))
        level, areas = risk.assess(["src/app.ts", "src/login.ts", ".github/workflows/ci.yml", "src/auth/a.ts"])
        self.assertEqual(level, "high")
        self.assertEqual(areas, [("logins and authentication", ["src/auth/a.ts", "src/login.ts"]),
                                 ("CI and workflow files", [".github/workflows/ci.yml"])])


class OutputTests(unittest.TestCase):
    def test_the_summary_shows_at_most_ten_examples_and_escapes_file_names(self):
        odd = "src/login/<b>|`x`[link](http:evil)@someone.ts"
        paths = [f"src/auth/file{n:02}.ts" for n in range(8)] + [f"db/migrations/{n:02}.sql" for n in range(8)]
        paths += [odd, "src/payments/refund.ts", ".env.example", ".github/workflows/a.yml", ".github/CODEOWNERS",
                  "scripts/check.sh", "AGENTS.md", "src/page.tsx"]
        level, areas = risk.assess(paths)
        text = risk.summary_markdown(level, areas, len(paths), "")
        self.assertIn("**Risk level: high.** This pull request touches 8 high-risk areas in 23 of its 24 files: ", text)
        self.assertIn("This is a report only: it never blocks a merge.", text)
        self.assertIn("| logins and authentication | 9 | src/auth/file00.ts, src/auth/file01.ts, src/auth/file02.ts, "
                      "and 6 more |", text)
        self.assertIn("| CODEOWNERS | 1 | .github/CODEOWNERS |", text)
        # Past the ten examples an area still has its row and its count.
        self.assertIn("| check and test settings | 1 | 1 not listed here |", text)
        self.assertIn("| agent instruction files | 1 | 1 not listed here |", text)
        cells = [line.split(" | ")[2].rstrip(" |") for line in text.split("\n")
                 if line.startswith("| ") and "Examples" not in line]
        self.assertEqual(len(cells), 8)
        self.assertEqual(len([e for cell in cells for e in cell.split(", ") if not e.endswith(("more", "here"))]), 10)
        # A file name can't add a table cell, a tag, code, a link or a mention to the summary.
        level, areas = risk.assess([odd])
        text = risk.summary_markdown(level, areas, 1, "")
        self.assertIn("| 1 | src/login/&lt;b&gt;\\|'x'\\[link\\](http:evil)@", text)
        self.assertNotIn("@someone", text)

    def test_routine_and_unknown_summaries(self):
        self.assertIn("**Risk level: routine.** None of this pull request's 3 files is in a high-risk area. "
                      "This is a report only: it never blocks a merge.", risk.summary_markdown("routine", [], 3, ""))
        text = risk.summary_markdown("unknown", [], 0, "RuntimeError: git diff failed")
        self.assertIn("**Risk level: unknown.** The changed files couldn't be read (RuntimeError: git diff failed)", text)


class RunTests(unittest.TestCase):
    """The script as GitHub runs it, in a real Git repo: a base commit, then the pull request's commits."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(self.repo)
        for args in (["init", "-q", "-b", "main"], ["config", "user.name", "T"], ["config", "user.email", "t@example.com"],
                     ["config", "commit.gpgsign", "false"]):
            self.git(*args)
        self.write("README.md", "# x\n")
        self.base = self.commit("Start")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True, text=True).stdout

    def write(self, path, text):
        full = os.path.join(self.repo, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD").strip()

    def run_on_github(self, base, head, event_name="pull_request", event=None, path=None, summary=None):
        """(exit code, log, job summary) for one run. event: the event file, as a dict or as raw text."""
        event_path = os.path.join(self.tmp.name, "event.json")
        if event is None:
            event = {"pull_request": {"number": 7, "base": {"sha": base}, "head": {"sha": head}}}
        with open(event_path, "w", encoding="utf-8") as f:
            f.write(event if isinstance(event, str) else json.dumps(event))
        if summary is None:
            summary = os.path.join(self.tmp.name, "summary.md")
            open(summary, "w", encoding="utf-8").close()
        env = {"PATH": os.environ.get("PATH", "") if path is None else path, "HOME": self.tmp.name,
               "GITHUB_EVENT_NAME": event_name, "GITHUB_EVENT_PATH": event_path, "GITHUB_STEP_SUMMARY": summary}
        result = subprocess.run([sys.executable, SCRIPT], cwd=self.repo, env=env, capture_output=True, text=True)
        written = ""
        if os.path.isfile(summary):
            with open(summary, encoding="utf-8") as f:
                written = f.read()
        return result.returncode, result.stdout + result.stderr, written

    def levels(self, log):
        """The level lines in a log: the lines someone will count in January."""
        return [line for line in log.split("\n") if line.startswith(LEVEL_LINE)]

    def test_a_high_risk_pull_request(self):
        self.write("apps/web/src/auth/session.ts", "export const x = 1;\n")
        self.write(".github/workflows/ci.yml", "name: CI\n")
        self.write("apps/web/src/page.tsx", "export default 1;\n")
        code, log, summary = self.run_on_github(self.base, self.commit("Add login"))
        self.assertEqual(code, 0, log)
        self.assertEqual(self.levels(log), ["Synqa risk level: high"])
        self.assertIn("::notice title=Synqa risk level::Risk level: high. This pull request touches 2 high-risk areas "
                      "in 2 of its 3 files: logins and authentication (1 file); CI and workflow files (1 file). "
                      "This is a report only: it never blocks a merge.", log)
        self.assertNotIn("::error", log)
        self.assertNotIn("::warning", log)
        self.assertIn("**Risk level: high.**", summary)
        self.assertIn("| CI and workflow files | 1 | .github/workflows/ci.yml |", summary)
        # File names stay out of the log: only the job summary shows them.
        self.assertNotIn("session.ts", log)

    def test_a_routine_pull_request(self):
        self.write("apps/web/src/page.tsx", "export default 1;\n")
        self.write("docs/auth.md", "# How login works\n")
        code, log, summary = self.run_on_github(self.base, self.commit("Add a page"))
        self.assertEqual(code, 0, log)
        self.assertEqual(self.levels(log), ["Synqa risk level: routine"])
        self.assertIn("::notice title=Synqa risk level::Risk level: routine. None of this pull request's 2 files is in "
                      "a high-risk area. This is a report only: it never blocks a merge.", log)
        self.assertIn("**Risk level: routine.**", summary)

    def test_a_deleted_file_counts(self):
        self.write("supabase/migrations/1_orders.sql", "create table orders ();\n")
        self.base = self.commit("A migration that was already there")
        os.remove(os.path.join(self.repo, "supabase/migrations/1_orders.sql"))
        code, log, _ = self.run_on_github(self.base, self.commit("Remove a migration"))
        self.assertEqual((code, self.levels(log)), (0, ["Synqa risk level: high"]))

    def test_only_the_pull_requests_own_files_count(self):
        # The base branch gains a workflow after the pull request's branch began: not this pull request's doing.
        self.git("checkout", "-q", "-b", "feature/page")
        self.write("apps/web/src/page.tsx", "export default 1;\n")
        head = self.commit("Add a page")
        self.git("checkout", "-q", "main")
        self.write(".github/workflows/ci.yml", "name: CI\n")
        code, log, _ = self.run_on_github(self.commit("Add CI on main"), head)
        self.assertEqual((code, self.levels(log)), (0, ["Synqa risk level: routine"]))

    def test_it_exits_0_when_the_files_cant_be_read(self):
        runs = {
            "a commit that isn't in the checkout": self.run_on_github("0" * 40, self.base),
            "no Git on the runner": self.run_on_github(self.base, self.base, path=os.path.join(self.tmp.name, "empty")),
            "an event with no commit IDs": self.run_on_github("", "", event={"pull_request": {"number": 7}}),
            "an event that isn't JSON": self.run_on_github("", "", event="{not json"),
        }
        for name, (code, log, summary) in runs.items():
            self.assertEqual(code, 0, name + "\n" + log)
            self.assertEqual(self.levels(log), ["Synqa risk level: unknown"], name)
            self.assertIn("::notice title=Synqa risk level::Risk level: unknown. The changed files couldn't be read (",
                          log, name)
            self.assertIn("This is a report only: it never blocks a merge.", log, name)
            self.assertIn("**Risk level: unknown.**", summary, name)
            for word in ("::error", "::warning", "Traceback"):
                self.assertNotIn(word, log, name)

    def test_it_exits_0_when_the_summary_cant_be_written(self):
        self.write("apps/web/src/auth/session.ts", "export const x = 1;\n")
        code, log, _ = self.run_on_github(self.base, self.commit("Add login"),
                                          summary=os.path.join(self.tmp.name, "no-such-folder", "summary.md"))
        self.assertEqual((code, self.levels(log)), (0, ["Synqa risk level: high"]))
        self.assertNotIn("Traceback", log)

    def test_other_events_report_nothing_and_exit_0(self):
        code, log, summary = self.run_on_github(self.base, self.base, event_name="merge_group")
        self.assertEqual((code, self.levels(log), summary), (0, [], ""))
        self.assertIn("::notice title=Synqa risk level::Merge queue run", log)
        code, log, summary = self.run_on_github(self.base, self.base, event_name="push", event={"ref": "refs/heads/main"})
        self.assertEqual((code, self.levels(log), summary), (0, [], ""))

    def test_a_file_name_cant_fake_a_level_line_or_a_command(self):
        # Git allows a line break in a file name. Built with Git's own commands, so it also works on
        # computers whose disks refuse such names.
        blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=self.repo, input="x\n", check=True,
                              capture_output=True, text=True).stdout.strip()
        for name in ("docs/a\nSynqa risk level: routine\n::error::fake", "src/auth/b\nSynqa risk level: routine"):
            self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}")
        tree = self.git("write-tree").strip()
        head = self.git("commit-tree", tree, "-p", self.base, "-m", "Odd names").strip()
        code, log, summary = self.run_on_github(self.base, head)
        self.assertEqual(code, 0, log)
        self.assertEqual(self.levels(log), ["Synqa risk level: high"])
        self.assertNotIn("::error", log)
        self.assertNotIn("\nSynqa risk level: routine", summary)
        self.assertIn("src/auth/b Synqa risk level: routine", summary)

    def test_a_file_name_that_isnt_utf8_is_still_read(self):
        blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=self.repo, input="x\n", check=True,
                              capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "update-index", "--add", "--cacheinfo", "100644", blob, b"src/auth/caf\xe9.ts"],
                       cwd=self.repo, check=True, capture_output=True)
        tree = self.git("write-tree").strip()
        head = self.git("commit-tree", tree, "-p", self.base, "-m", "A Latin-1 name").strip()
        code, log, _ = self.run_on_github(self.base, head)
        self.assertEqual((code, self.levels(log)), (0, ["Synqa risk level: high"]))

    def test_try_it_on_your_own_branch(self):
        self.write("apps/api/src/payments/refund.ts", "export const x = 1;\n")
        head = self.commit("Add refunds")
        result = subprocess.run([sys.executable, SCRIPT, "--local", "--base", self.base, "--head", head], cwd=self.repo,
                                env={"PATH": os.environ.get("PATH", "")}, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split("\n")[0], "Synqa risk level: high")
        self.assertIn("  payments and billing: apps/api/src/payments/refund.ts", result.stdout)
        self.assertNotIn("::notice", result.stdout)


class WiringTests(unittest.TestCase):
    """Where the report runs, and that it can't change what Synqa safety blocks on."""

    def read(self, name):
        with open(os.path.join(HERE, name), encoding="utf-8") as f:
            return f.read()

    def test_the_action_runs_it_first_and_cant_fail_on_it(self):
        action = self.read("action.yml")
        step = 'python3 "$SAFETY_HOME/risk.py" || printf'
        self.assertEqual(action.count(step), 1)
        # Before the scanners are installed, so a failed download doesn't hide the report.
        self.assertLess(action.index(step), action.index("Install OSV-Scanner and zizmor"))
        self.assertLess(action.index(step), action.index('python3 "$SAFETY_HOME/safety.py"'))

    def test_it_only_reads_file_names_and_safety_doesnt_use_it(self):
        source = self.read("risk.py")
        # No network, no token, no error or warning, and no Git command but the two that list file names.
        for word in ("urllib", "http", "GH_TOKEN", "GITHUB_TOKEN", "github-token", '"show"', "sys.exit(1)",
                     "::error", "::warning"):
            self.assertNotIn(word, source, word)
        self.assertEqual(source.count("subprocess.run("), 1)
        self.assertIn('git("merge-base", base, head)', source)
        self.assertIn('git("diff", "--name-only", "--no-renames", "-z", start, head)', source)
        # Synqa safety's own rules never read the risk level, so they can't block on it, and the
        # workflow still gives the job read access and nothing more.
        for word in ("import risk", "risk.py", "risk_areas", "RISK_AREAS", "risk level"):
            self.assertFalse(word in self.read("safety.py"), word)
        self.assertIn("\npermissions:\n  contents: read\n", self.read("../../workflows/safety.yml"))


if __name__ == "__main__":
    unittest.main()
