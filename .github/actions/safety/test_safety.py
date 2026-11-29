"""Tests for safety.py. Run: python3 -m unittest discover -s .github/actions/safety

The tests marked "real scanner" run only when ZIZMOR_BIN (and OSV_BIN, which needs the internet)
points to the real binary, as for safety.py --local; the others use stand-ins that record how
they were called."""

import base64
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safety  # noqa: E402

ZIZMOR_BIN = os.environ.get("ZIZMOR_BIN", "")
OSV_BIN = os.environ.get("OSV_BIN", "")

# Built when the tests run, so this file holds no key block for the secret scan to flag.
BEGIN, END = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
BODY = base64.b64encode(bytes(range(48))).decode()  # 64 base64 characters, the size of an ed25519 key
KEY_BLOCK = f"{BEGIN}\n{BODY}\n{END}\n"
OTHER_KEY_BLOCK = f"{BEGIN}\n{base64.b64encode(bytes(range(48, 96))).decode()}\n{END}\n"


class SecretFileTests(unittest.TestCase):
    def test_blocked(self):
        cases = {
            ".env": "", "apps/web/.env.local": "", ".env.production": "", ".env.local.example.bak": "",
            ".codex/auth.json": "{}", ".claude/.credentials.json": "{}", "apps/web/.claude/.credentials.json": "{}",
            ".claude/credentials.json": "{}", "keys/id_ed25519": "", "android/release.keystore": "",
            "AuthKey_ABC.p8": "", "certs/server.pem": KEY_BLOCK,
            ".npmrc": "//registry.npmjs.org/:_authToken=npm_abcdef",
            "deploy/sa.json": json.dumps({"type": "service_account", "private_key": KEY_BLOCK, "client_email": "a@b"}),
        }
        for path, text in cases.items():
            problem = safety.secret_file_problem(path, text)
            self.assertTrue(problem and not problem.startswith("warn:"), path)
        self.assertEqual(safety.secret_file_problem("deploy/sa.json", cases["deploy/sa.json"]), "a cloud service-account key")
        # From the review: Claude Code's login file has a dot in front of its name.
        self.assertEqual(safety.secret_file_problem(".claude/.credentials.json", "{}"), "a personal login file")

    def test_this_repo_keeps_claude_code_login_files_out_of_git(self):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")
        with open(os.path.join(root, ".gitignore"), encoding="utf-8") as f:
            ignored = f.read().split("\n")
        for name in ("**/.claude/.credentials.json", "**/.claude/credentials.json"):
            self.assertIn(name, ignored)

    def test_allowed_or_warned(self):
        for path, text in {".env.example": "KEY=your-key-here", "apps/web/.env.sample": "",
                           ".env.local.example": "API_URL=http://localhost:3000", "apps/api/.env.test.template": "",
                           ".env.dist": "", "apps/mobile/android/app/debug.keystore": "",
                           "certs/ca.pem": "-----BEGIN CERTIFICATE-----\nabc\n",
                           ".npmrc": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
                           "src/env.ts": "export const x = 1;", "id_ed25519.pub": "ssh-ed25519 AAA"}.items():
            self.assertIsNone(safety.secret_file_problem(path, text), path)
        self.assertTrue(safety.secret_file_problem(".claude/settings.local.json", "{}").startswith("warn:"))

    def test_a_placeholder_or_key_handling_code_isnt_a_key(self):
        # From the review: these were blocked because they mention the BEGIN line.
        for path, text in {
            ".env.example": f'PRIVATE_KEY="{BEGIN}\\n<paste your key here>\\n{END}"\n',
            "docs/setup.md": f"Paste the key, which starts with `{BEGIN}`:\n\n```\n{BEGIN}\n...\n{END}\n```\n",
            "src/keys.ts": f'export const isKey = (s: string) => s.startsWith("{BEGIN}") && s.includes("{END}");\n',
            "README.md": f"{BEGIN}\nYOUR_KEY_HERE\n{END}\n",
            "short.pem": f"{BEGIN}\n{BODY[:63]}\n{END}\n",  # 63 characters is too short for a key
            "mismatch.pem": f"{BEGIN}\n{BODY}\n-----END RSA " + "PRIVATE KEY-----\n",
            "sa.example.json": json.dumps({"private_key": f"{BEGIN}\n<the whole key, from the BEGIN line to the END line>\n{END}\n",
                                           "client_email": "you@project.iam.gserviceaccount.com"}),
        }.items():
            self.assertIsNone(safety.secret_file_problem(path, text), path)

    def test_real_key_material_blocks_wherever_it_is(self):
        rsa_style = f"-----BEGIN RSA {BEGIN[11:]}\n{BODY}\n{BODY}\n-----END RSA {END[9:]}\n"
        encrypted = (f"-----BEGIN RSA {BEGIN[11:]}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011AABB\n\n"
                     f"{BODY}\n-----END RSA {END[9:]}\n")
        for path, text in {
            "README.md": "# Setup\n\n" + KEY_BLOCK,
            ".env.example": "KEY=" + json.dumps(KEY_BLOCK) + "\n",  # a template with a real key in it
            "config.yml": "key: |\n" + textwrap.indent(KEY_BLOCK, "  "),
            "src/key.js": "const k = " + json.dumps(KEY_BLOCK).replace("/", "\\/") + ";\n",
            "rsa.pem": rsa_style, "enc.pem": encrypted,
        }.items():
            self.assertEqual(safety.secret_file_problem(path, text), "a file holding a private key", path)

    def test_only_key_material_the_pull_request_adds_counts(self):
        before = "# Setup\n\nThe old test key:\n\n" + KEY_BLOCK
        # A typo fix in a file that already held a key block (from the review: it was blocked).
        self.assertIsNone(safety.secret_file_problem("README.md", before.replace("Setup", "Set up"), before))
        # Re-wrapped or re-indented, it's still the same key.
        self.assertIsNone(safety.secret_file_problem("README.md", before.replace(BODY, BODY[:32] + "\n" + BODY[32:]), before))
        # A different key added next to it is new.
        self.assertEqual(safety.secret_file_problem("README.md", before + OTHER_KEY_BLOCK, before),
                         "a file holding a private key")
        npmrc = "//registry.npmjs.org/:_authToken=npm_abcdef\n"
        self.assertIsNone(safety.secret_file_problem(".npmrc", npmrc + "save-exact=true\n", npmrc))


class ClassifyTests(unittest.TestCase):
    def test_dependency_and_workflow_files(self):
        self.assertTrue(safety.is_dependency_file("pnpm-lock.yaml"))
        self.assertTrue(safety.is_dependency_file("apps/api/requirements-dev.txt"))
        self.assertFalse(safety.is_dependency_file("package.json"))
        self.assertTrue(safety.is_workflow_file(".github/workflows/ci.yml"))
        self.assertTrue(safety.is_workflow_file(".github/actions/x/action.yml"))
        self.assertFalse(safety.is_workflow_file("docs/ci.yml"))
        self.assertFalse(safety.is_workflow_file(".github/workflows/templates/ci.yml"))  # GitHub doesn't run these


def zizmor_finding(rule, severity, path, start, end, row=0, ignored=False, feature=""):
    """One finding shaped like zizmor 1.30's JSON output."""
    return {"ident": rule, "desc": rule.replace("-", " "), "determinations": {"severity": severity},
            "ignored": ignored,
            "locations": [
                {"symbolic": {"key": {"Local": {"verbatim_path": path}}, "kind": "Related"},
                 "concrete": {"location": {"offset_span": {"start": 0, "end": 1}}, "feature": "x"}},
                {"symbolic": {"key": {"Local": {"verbatim_path": path}}, "kind": "Primary"},
                 "concrete": {"location": {"start_point": {"row": row, "column": 0},
                                           "offset_span": {"start": start, "end": end}}, "feature": feature}}]}


class ScannerOutputTests(unittest.TestCase):
    def osv(self, *groups):
        return {"results": [{"packages": [{"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                                           "groups": [{"ids": [i], "max_severity": s} for i, s in groups]}]}]}

    def test_only_new_vulnerabilities_count(self):
        before = safety.osv_findings(self.osv(("GHSA-old", "9.8")))
        after = safety.osv_findings(self.osv(("GHSA-old", "9.8"), ("GHSA-new-high", "7.2"), ("GHSA-new-low", "5.3"),
                                             ("GHSA-new-unscored", "")))
        blocking, warning = safety.new_vulnerabilities(before, after)
        self.assertEqual(len(blocking), 1)
        self.assertIn("GHSA-new-high", blocking[0])
        self.assertEqual(len(warning), 2)

    def items(self, text, *found):
        """zizmor_items for findings of (rule, severity, quoted text) in a workflow file with this text."""
        with tempfile.TemporaryDirectory() as folder:
            path = ".github/workflows/ci.yml"
            os.makedirs(os.path.join(folder, ".github/workflows"))
            with open(os.path.join(folder, path), "w", encoding="utf-8") as f:
                f.write(text)
            findings, seen = [], {}
            for rule, severity, quote in found:
                start = text.index(quote, seen.get(quote, 0))
                seen[quote] = start + 1
                row = text.count("\n", 0, start)
                findings.append(zizmor_finding(rule, severity, path, start, start + len(quote), row,
                                               feature="the lines around it"))
            return safety.zizmor_items(findings, folder)

    def test_the_source_text_comes_from_the_file(self):
        items = self.items("jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n",
                           ("unpinned-uses", "High", "actions/checkout@v4"))
        self.assertEqual(items, [(".github/workflows/ci.yml", "unpinned-uses", "actions/checkout@v4", "High", False,
                                  "unpinned uses", 4)])
        # Without the file, zizmor's own quote of the lines around it.
        bare = safety.zizmor_items([zizmor_finding("unpinned-uses", "High", "a.yml", 10, 20, feature="uses: x@v1")])
        self.assertEqual(bare[0][2], "uses: x@v1")

    def test_only_findings_the_pull_request_adds_count(self):
        before = self.items("steps:\n  - uses: actions/checkout@v4\n",
                            ("unpinned-uses", "High", "actions/checkout@v4"),
                            ("excessive-permissions", "Medium", "steps:"))
        # The step moved down two lines and a new unpinned action came in.
        after = self.items("steps:\n  - run: echo hi\n  - run: echo ho\n  - uses: actions/checkout@v4\n"
                           "  - uses: actions/setup-node@v4\n",
                           ("unpinned-uses", "High", "actions/checkout@v4"),
                           ("unpinned-uses", "High", "actions/setup-node@v4"),
                           ("excessive-permissions", "Medium", "steps:"),
                           ("artipacked", "Medium", "uses: actions/checkout@v4"))
        blocking, warning = safety.new_zizmor_findings(before, after)
        self.assertEqual(blocking, ['.github/workflows/ci.yml line 5: unpinned-uses (High): unpinned uses at '
                                    '"actions/setup-node@v4"'])
        self.assertEqual(len(warning), 1)
        self.assertIn("artipacked", warning[0])
        # Nothing new: nothing to report.
        self.assertEqual(safety.new_zizmor_findings(before, before), ([], []))

    def test_a_second_copy_of_a_finding_is_new(self):
        before = self.items("- uses: actions/checkout@v4\n", ("unpinned-uses", "High", "actions/checkout@v4"))
        after = self.items("- uses: actions/checkout@v4\n- uses: actions/checkout@v4\n",
                           ("unpinned-uses", "High", "actions/checkout@v4"),
                           ("unpinned-uses", "High", "actions/checkout@v4"))
        blocking, _ = safety.new_zizmor_findings(before, after)
        self.assertEqual(len(blocking), 1)

    def test_dependabot_and_ignore_comments_only_warn(self):
        before = self.items("- uses: actions/checkout@v4\n", ("unpinned-uses", "High", "actions/checkout@v4"))
        after = self.items("- uses: actions/checkout@v5\n", ("unpinned-uses", "High", "actions/checkout@v5"))
        self.assertEqual(len(safety.new_zizmor_findings(before, after)[0]), 1)
        blocking, warning = safety.new_zizmor_findings(before, after, is_dependabot=True)
        self.assertEqual((blocking, len(warning)), ([], 1))
        hidden = [after[0][:4] + (True,) + after[0][5:]]
        blocking, warning = safety.new_zizmor_findings(before, hidden)
        self.assertEqual(blocking, [])
        self.assertIn("hidden by a zizmor: ignore comment", warning[0])


FAKE_SCANNER = '''
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
argv = sys.argv[1:]
config = None
if "--config" in argv:
    with open(argv[argv.index("--config") + 1], encoding="utf-8") as f:
        config = f.read()
with open(os.path.join(here, "calls.jsonl"), "a", encoding="utf-8") as f:
    f.write(json.dumps({"argv": argv, "cwd": os.getcwd(), "config": config}) + "\\n")
with open(os.path.join(here, "plan.json"), encoding="utf-8") as f:
    plan = json.load(f)
sys.stdout.write(plan["stdout"])
sys.stderr.write(plan["stderr"])
sys.exit(plan["code"])
'''

# zizmor 1.30.1's error output for a changed file it can't read (shortened).
ZIZMOR_FATAL = (" INFO zizmor: zizmor v1.30.1\nfatal: no audit was performed\n"
                "failed to load file://config/action.yml as action\n\nCaused by:\n"
                "    0: input does not match expected validation schema\n"
                '    1: "runs" is a required property\n\nStack backtrace:\n   0: zizmor::main\n')


class FakeScanner:
    """A stand-in for zizmor or OSV-Scanner: records each call and answers as planned."""

    def __init__(self, folder, name):
        self.dir = os.path.join(folder, name + "-stand-in")
        os.makedirs(self.dir)
        self.path = os.path.join(self.dir, name)
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(f"#!{sys.executable}\n{FAKE_SCANNER}")
        os.chmod(self.path, 0o755)
        self.plan()

    def plan(self, code=0, stdout="", stderr=""):
        with open(os.path.join(self.dir, "plan.json"), "w", encoding="utf-8") as f:
            json.dump({"code": code, "stdout": stdout, "stderr": stderr}, f)

    def calls(self):
        try:
            with open(os.path.join(self.dir, "calls.jsonl"), encoding="utf-8") as f:
                return [json.loads(line) for line in f]
        except FileNotFoundError:
            return []


class ScannerRunTests(unittest.TestCase):
    """How the scanners are started, and what counts as "couldn't run" (from the review: a repo's own
    zizmor or OSV-Scanner config switched them off, and a zizmor error read as "no findings")."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = os.path.join(self.tmp.name, "checkout")
        os.makedirs(self.folder)

    def tearDown(self):
        self.tmp.cleanup()

    def test_zizmor_skips_the_repo_config_and_never_reads_a_path_as_a_flag(self):
        zizmor = FakeScanner(self.tmp.name, "zizmor")
        safety.run_zizmor(zizmor.path, self.folder, ["-rf/action.yml", ".github/workflows/ci.yml"])
        (call,) = zizmor.calls()
        argv = call["argv"]
        self.assertIn("--no-config", argv)
        self.assertNotIn("--config", argv)
        self.assertIn("--strict-collection", argv)  # a changed file it can't read stops it
        self.assertEqual(argv[argv.index("--") + 1:], ["-rf/action.yml", ".github/workflows/ci.yml"])
        self.assertEqual(os.path.realpath(call["cwd"]), os.path.realpath(self.folder))

    def test_zizmor_exit_codes(self):
        zizmor = FakeScanner(self.tmp.name, "zizmor")
        finding = [zizmor_finding("unpinned-uses", "High", "a.yml", 0, 1)]
        for code in (0, 10, 11, 12, 13, 14):
            zizmor.plan(code, json.dumps(finding))
            self.assertEqual(safety.run_zizmor(zizmor.path, self.folder, ["a.yml"]), (finding, None), code)
        for code in (1, 2, 3, 9, 15, 101):
            zizmor.plan(code, "[]", "error")
            findings, why = safety.run_zizmor(zizmor.path, self.folder, ["a.yml"])
            self.assertIsNone(findings, code)
            self.assertIn(f"exit code {code}", why)
        # Before the pull request, a file zizmor couldn't read as a workflow simply had no findings.
        zizmor.plan(3, "", "error: no inputs collected")
        self.assertEqual(safety.run_zizmor(zizmor.path, self.folder, ["a.yml"], strict=False), ([], None))
        zizmor.plan(14, "not json")
        self.assertEqual(safety.run_zizmor(zizmor.path, self.folder, ["a.yml"])[1], "its report wasn't valid JSON")
        self.assertIn("didn't start", safety.run_zizmor(os.path.join(self.tmp.name, "missing"), self.folder, ["a.yml"])[1])

    def test_the_reason_names_the_file_zizmor_couldnt_read(self):
        zizmor = FakeScanner(self.tmp.name, "zizmor")
        zizmor.plan(1, "", ZIZMOR_FATAL)
        why = safety.run_zizmor(zizmor.path, self.folder, ["config/action.yml"])[1]
        self.assertTrue(why.startswith("exit code 1: failed to load file://config/action.yml as action"), why)
        self.assertNotIn("Stack backtrace", why)
        message = safety.couldnt_run("zizmor", "the changed workflows", why)
        self.assertIn("weren't checked", message)
        self.assertIn("re-run the job", message)
        self.assertIn("ask an owner", message)

    def test_osv_uses_our_empty_config_and_reads_ignored_files(self):
        osv = FakeScanner(self.tmp.name, "osv-scanner")
        with open(os.path.join(self.folder, "osv-scanner.toml"), "w", encoding="utf-8") as f:
            f.write('[[IgnoredVulns]]\nid = "GHSA-35jh-r3h4-6jhm"\n')
        config = os.path.join(self.tmp.name, "ours.toml")
        open(config, "w", encoding="utf-8").close()
        report = {"results": []}
        osv.plan(1, json.dumps(report))
        self.assertEqual(safety.run_osv(osv.path, self.folder, config), (report, None))
        argv = osv.calls()[0]["argv"]
        self.assertEqual(argv[argv.index("--config") + 1], config)
        self.assertIn("--no-ignore", argv)
        self.assertEqual(argv[-1], self.folder)

    def test_osv_exit_codes(self):
        osv = FakeScanner(self.tmp.name, "osv-scanner")
        config = os.path.join(self.tmp.name, "ours.toml")
        open(config, "w", encoding="utf-8").close()
        for code in (0, 1):
            osv.plan(code, '{"results": []}')
            self.assertEqual(safety.run_osv(osv.path, self.folder, config), ({"results": []}, None), code)
        osv.plan(128, "", "No package sources found")
        self.assertEqual(safety.run_osv(osv.path, self.folder, config), ({"results": []}, None))
        for code in (2, 127, 129):
            osv.plan(code, "", "Failed to read config file")
            report, why = safety.run_osv(osv.path, self.folder, config)
            self.assertIsNone(report, code)
            self.assertIn(f"exit code {code}: Failed to read config file", why)
        osv.plan(0, "{oops")
        self.assertEqual(safety.run_osv(osv.path, self.folder, config)[1], "its report wasn't valid JSON")


class GitRepoTests(unittest.TestCase):
    """A real Git repo: a base commit, then the pull request's commits."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = os.getcwd()
        self.repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(self.repo)
        os.chdir(self.repo)
        for args in (["init", "-q", "-b", "main"], ["config", "user.name", "T"], ["config", "user.email", "t@example.com"],
                     ["config", "commit.gpgsign", "false"]):
            subprocess.run(["git", *args], check=True)
        self.write("README.md", "# x\n")
        self.base = self.commit("Start")

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def write(self, path, text):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def commit(self, message):
        subprocess.run(["git", "add", "-A"], check=True)
        subprocess.run(["git", "commit", "-q", "-m", message], check=True)
        return subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()


class EndToEndTests(GitRepoTests):
    def test_env_file_blocks_without_scanners(self):
        self.write(".env", "SECRET=1\n")
        blocks, warnings, notes = safety.run_checks(self.base, self.commit("Oops"), "", "")
        self.assertEqual([b[0] for b in blocks], ["Secret files"])

    def test_clean_change_passes(self):
        self.write("README.md", "# x\nMore.\n")
        blocks, warnings, notes = safety.run_checks(self.base, self.commit("Docs"), "", "")
        self.assertEqual(blocks, [])
        self.assertEqual(warnings, [])

    def test_a_typo_fix_next_to_a_key_already_on_main_passes(self):
        self.write("docs/old-setup.md", "# Old stup\n\n" + KEY_BLOCK)
        self.base = self.commit("A key that was already there")
        self.write("docs/old-setup.md", "# Old setup\n\n" + KEY_BLOCK)
        self.write(".env.local.example", "API_URL=http://localhost:3000\n")
        self.write("apps/mobile/android/app/debug.keystore", "public debug key\n")
        blocks, _, _ = safety.run_checks(self.base, self.commit("Fix a typo"), "", "")
        self.assertEqual(blocks, [])
        self.write("docs/new-setup.md", "# New setup\n\n" + OTHER_KEY_BLOCK)
        blocks, _, _ = safety.run_checks(self.base, self.commit("Add a key"), "", "")
        self.assertEqual(blocks, [("Secret files", "docs/new-setup.md: a file holding a private key")])

    def test_a_scanner_that_cant_run_blocks(self):
        zizmor, osv = FakeScanner(self.tmp.name, "zizmor"), FakeScanner(self.tmp.name, "osv-scanner")
        zizmor.plan(1, "", " INFO zizmor\nfatal: no audit was performed\ninvalid input: .github/workflows/gone.yml\n")
        osv.plan(127, "", "Failed to read config file: toml: expected value")
        self.write(".github/workflows/ci.yml", "name: CI\n")
        self.write("package-lock.json", "{}\n")
        blocks, _, _ = safety.run_checks(self.base, self.commit("Add CI"), osv.path, zizmor.path)
        self.assertEqual([b[0] for b in blocks], ["Dependencies", "Workflows"])
        self.assertIn("OSV-Scanner couldn't run", blocks[0][1])
        self.assertIn("zizmor couldn't run", blocks[1][1])
        self.assertIn("invalid input: .github/workflows/gone.yml", blocks[1][1])
        # The scanners never saw the repo's own settings: zizmor ran without config, and OSV-Scanner
        # with an empty config file of ours, outside the repo and the checkouts it scans.
        self.assertIn("--no-config", zizmor.calls()[0]["argv"])
        (call,) = osv.calls()
        config = os.path.realpath(call["argv"][call["argv"].index("--config") + 1])
        self.assertEqual(call["config"], "")
        for folder in (self.repo, call["argv"][-1]):
            self.assertFalse(config.startswith(os.path.realpath(folder) + os.sep), folder)

    def test_a_file_named_action_yml_that_isnt_an_action_says_how_to_fix_it(self):
        zizmor = FakeScanner(self.tmp.name, "zizmor")
        zizmor.plan(1, "", ZIZMOR_FATAL)
        self.write("config/action.yml", "greeting: hello\n")
        blocks, _, _ = safety.run_checks(self.base, self.commit("Add config"), "", zizmor.path)
        self.assertEqual([b[0] for b in blocks], ["Workflows"])
        self.assertIn("config/action.yml as action", blocks[0][1])
        self.assertIn("is read as a GitHub action; if it isn't one, rename it.", blocks[0][1])


WORKFLOW = """\
name: CI
on: pull_request
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - run: echo build
"""


@unittest.skipUnless(ZIZMOR_BIN, "real scanner: set ZIZMOR_BIN to run it")
class RealZizmorTests(GitRepoTests):
    def setUp(self):
        super().setUp()
        self.write(".github/workflows/ci.yml", WORKFLOW)  # its tag pin is a High finding already on main
        self.base = self.commit("Add CI")

    def check(self, message, is_dependabot=False):
        return safety.run_checks(self.base, self.commit(message), "", safety.resolve(ZIZMOR_BIN), is_dependabot)

    def test_editing_a_workflow_that_already_had_a_finding_passes(self):
        self.write(".github/workflows/ci.yml", WORKFLOW.replace("name: CI", "name: Build") + "      - run: echo test\n")
        blocks, warnings, notes = self.check("Edit CI")
        self.assertEqual((blocks, warnings), ([], []))
        self.assertIn(("Workflows", "1 changed, no new findings (1 already there before this pull request)"), notes)

    def test_a_new_unpinned_action_blocks_and_repo_config_cant_hide_it(self):
        self.write(".github/zizmor.yml", "rules:\n  unpinned-uses:\n    disable: true\n")
        self.write(".github/workflows/ci.yml", WORKFLOW + "      - uses: actions/setup-node@v4\n")
        blocks, _, _ = self.check("Add Node")
        self.assertEqual(len(blocks), 1)
        self.assertIn("ci.yml line 12: unpinned-uses (High)", blocks[0][1])

    def test_a_dangling_symlink_blocks_instead_of_reading_as_no_findings(self):
        os.symlink("missing.yml", ".github/workflows/gone.yml")
        self.write(".github/workflows/ci.yml", WORKFLOW + "      - uses: actions/setup-node@v4\n")
        blocks, _, _ = self.check("Add a broken link")
        self.assertEqual([b[0] for b in blocks], ["Workflows"])
        self.assertIn("zizmor couldn't run", blocks[0][1])

    def test_dependabot_bumping_a_tag_pin_only_warns(self):
        self.write(".github/workflows/ci.yml", WORKFLOW.replace("checkout@v4", "checkout@v5"))
        blocks, warnings, _ = self.check("Bump actions/checkout from 4 to 5", is_dependabot=True)
        self.assertEqual(blocks, [])
        self.assertIn("unpinned-uses (High)", warnings[0][1])
        # The same change from a person adds a tag pin, and blocks.
        self.assertEqual(len(safety.run_checks(self.base, "HEAD", "", safety.resolve(ZIZMOR_BIN))[0]), 1)


LODASH_LOCK = json.dumps({
    "name": "x", "version": "1.0.0", "lockfileVersion": 3, "requires": True,
    "packages": {"": {"name": "x", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                 "node_modules/lodash": {"version": "4.17.15"}}}, indent=2)


@unittest.skipUnless(OSV_BIN, "real scanner: set OSV_BIN to run it (it needs the internet)")
class RealOsvTests(GitRepoTests):
    def test_a_vulnerable_dependency_blocks_and_repo_config_cant_hide_it(self):
        self.write("package-lock.json", LODASH_LOCK)
        self.write("osv-scanner.toml", '[[PackageOverrides]]\nname = "lodash"\necosystem = "npm"\nignore = true\n')
        blocks, _, _ = safety.run_checks(self.base, self.commit("Add lodash"), safety.resolve(OSV_BIN), "")
        self.assertTrue(blocks)
        self.assertTrue(all(b[0] == "New vulnerable dependency" and b[1].startswith("lodash 4.17.15") for b in blocks))


if __name__ == "__main__":
    unittest.main()
