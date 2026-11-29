#!/usr/bin/env python3
"""Synqa risk level: says whether a pull request touches a high-risk area. It only reports.

It reads the names of the files the pull request adds, changes or deletes and compares them with
the list below (RISK_AREAS). The level is "high" when at least one file is in a high-risk area,
"routine" when none is, and "unknown" when the file names couldn't be read. The result is one
notice on the pull request, a section in the job summary, and one line in the log that is always
written the same way, so the levels can be counted later:

    Synqa risk level: high
    Synqa risk level: routine
    Synqa risk level: unknown

It never blocks a merge and never fails the job: it ends with exit code 0 whatever it finds and
whatever goes wrong. It doesn't decide who must approve; rule 4 does. A file name is a rough
signal: "high" means "look closely", not "something is wrong", and "routine" isn't a promise.

It reads file names only, never what is in the files, runs nothing from the pull request and
needs no token. File names are untrusted text: on GitHub they go only into the job summary,
escaped, and never into the log, so a file name can't fake one of the lines above.

Try it on your own branch (it reads commits, not uncommitted changes):
    python3 risk.py --local --base origin/main
"""

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys

# ---------------------------------------------------------------------------
# The high-risk areas, from ADR-007 in synqa-internal-standards.
#
# THIS LIST ONLY REPORTS. Nothing in it can block a merge or fail a check, so a wrong guess costs
# a second look and no more. To change it, add or remove a pattern on the right line. Upper or
# lower case makes no difference. An area can have three kinds of pattern:
#
#   words    A word in a folder or file name. "login" matches apps/web/login/page.tsx,
#            LoginForm.tsx and user_login.py, but not blogin.ts. A plural s also matches
#            (logins). Markdown files are skipped: a guide about logins isn't the login code.
#   names    A file name, in any folder. * stands for any text, so .env* matches .env.local.
#   paths    A file or folder from the top of the repo, or the same inside any part of it
#            (apps/web/.githooks/ counts). A pattern that ends in / is a folder and all in it.
# ---------------------------------------------------------------------------
RISK_AREAS = [
    {"area": "logins and authentication",
     "words": ["auth", "authentication", "oauth", "sso", "login", "password", "session"]},
    {"area": "permissions and access",
     "words": ["permission", "authorization", "rbac", "acl", "rls", "role"]},
    {"area": "payments and billing",
     "words": ["payment", "billing", "stripe", "checkout", "invoice", "subscription"]},
    {"area": "customer data",
     "words": ["customer", "pii", "gdpr"]},
    {"area": "database migrations",
     "words": ["migration", "migrate"]},
    {"area": "secrets and environment files",
     "words": ["secret", "credential"],
     "names": [".env*"]},
    {"area": "CI and workflow files",
     "paths": [".github/workflows/", ".github/actions/"]},
    {"area": "CODEOWNERS",
     "names": ["CODEOWNERS"]},
    {"area": "check and test settings",
     "paths": ["scripts/check.sh", ".githooks/", ".husky/", ".claude/settings.json", ".claude/hooks/"],
     "names": ["eslint.config.*", ".eslintrc*", "biome.json*", ".prettierrc*", "prettier.config.*",
               "tsconfig*.json", "vitest.config.*", "jest.config.*", "playwright.config.*",
               "pytest.ini", "ruff.toml", ".ruff.toml", "mypy.ini", ".pre-commit-config.yaml", "lefthook.yml"]},
    {"area": "agent instruction files",
     "paths": [".agents/", ".claude/skills/", ".cursor/rules/"],
     "names": ["AGENTS.md", "CLAUDE.md", "GEMINI.md", "copilot-instructions.md"]},
]
MARKDOWN = (".md", ".mdx")
MAX_EXAMPLES = 10       # example file names in the job summary, over all areas
EXAMPLES_PER_AREA = 3
PHRASE = "Synqa risk level: "  # the line people count; keep it exactly like this
REPORT_ONLY = "This is a report only: it never blocks a merge."
# The words in a path: runs of letters, split where the case changes (LoginForm is Login and
# Form, RBACPolicy is RBAC and Policy), and runs of digits.
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


# ---------------------------------------------------------------------------
# The rules, as plain functions (tested in test_risk.py)
# ---------------------------------------------------------------------------

def _in_path(path, pattern):
    """True when path is this file or is in this folder, from the top of the repo or inside any part."""
    if pattern.endswith("/"):
        return ("/" + pattern) in ("/" + path)
    return path == pattern or path.endswith("/" + pattern)


def risk_areas(path):
    """The high-risk areas this file is in, in the order of RISK_AREAS; [] for a routine file."""
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    words = set() if name.endswith(MARKDOWN) else {w.lower() for w in _WORDS.findall(path)}
    words |= {w[:-1] for w in words if w.endswith("s")}
    found = []
    for entry in RISK_AREAS:
        if (words & {w.lower() for w in entry.get("words", ())}
                or any(fnmatch.fnmatchcase(name, n.lower()) for n in entry.get("names", ()))
                or any(_in_path(low, p.lower()) for p in entry.get("paths", ()))):
            found.append(entry["area"])
    return found


def assess(paths):
    """("high" or "routine", [(area, its files)]) for the files a pull request touches."""
    by_area = {}
    for path in sorted(set(paths)):
        for area in risk_areas(path):
            by_area.setdefault(area, []).append(path)
    areas = [(entry["area"], by_area[entry["area"]]) for entry in RISK_AREAS if entry["area"] in by_area]
    return ("high" if areas else "routine"), areas


# ---------------------------------------------------------------------------
# Reading the pull request from Git
# ---------------------------------------------------------------------------

def changed_paths(base, head):
    """Every file the pull request adds, changes or deletes, since its branch left the base branch.
    A file name that isn't valid UTF-8 is still read (its odd bytes are shown as marks)."""
    def git(*args):
        result = subprocess.run(["git", *args], capture_output=True, timeout=120)
        if result.returncode != 0:
            raise RuntimeError(f"git {args[0]} failed: {result.stderr.decode('utf-8', 'replace').strip()[:200]}")
        return result.stdout.decode("utf-8", "replace")
    start = git("merge-base", base, head).strip()
    return [p for p in git("diff", "--name-only", "--no-renames", "-z", start, head).split("\0") if p]


# ---------------------------------------------------------------------------
# Output. On GitHub the log gets only our own words; file names go to the job summary, escaped.
# ---------------------------------------------------------------------------

def clean(text, limit=200):
    """Untrusted text made safe for one line of the log or the Markdown job summary."""
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(text))
    text = text.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")
    text = text.replace("[", "\\[").replace("]", "\\]")  # a file name can't become a link
    text = text.replace("@", "@​")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def files(count):
    return f"{count} file" + ("" if count == 1 else "s")


def sentence(level, areas, total, why):
    """One plain sentence for the notice and the summary."""
    if level == "high":
        touched = len({p for _, paths in areas for p in paths})
        return (f"This pull request touches {len(areas)} high-risk area" + ("" if len(areas) == 1 else "s")
                + f" in {touched} of its {files(total)}: "
                + "; ".join(f"{area} ({files(len(paths))})" for area, paths in areas) + ".")
    if level == "routine":
        return f"None of this pull request's {files(total)} is in a high-risk area."
    return f"The changed files couldn't be read ({clean(why)}), so the risk level wasn't worked out."


def summary_markdown(level, areas, total, why):
    lines = ["## Synqa risk level", "", f"**Risk level: {level}.** {sentence(level, areas, total, why)} {REPORT_ONLY}"]
    if areas:
        lines += ["", "| High-risk area | Files | Examples |", "|---|---|---|"]
        left = MAX_EXAMPLES
        for area, paths in areas:
            shown = paths[:min(EXAMPLES_PER_AREA, left)]
            left -= len(shown)
            more = len(paths) - len(shown)
            examples = ", ".join(clean(p) for p in shown)
            if more:
                examples = f"{examples}, and {more} more" if shown else f"{more} not listed here"
            lines.append(f"| {area} | {len(paths)} | {examples} |")
        lines += ["", "High means a file name matches a high-risk area, so the change deserves a close look. "
                  "The areas and their patterns are `RISK_AREAS` in `.github/actions/safety/risk.py` of synqa-inc/.github."]
    return "\n".join(lines) + "\n\n"


def emit(level, areas, total, why, local):
    print(PHRASE + level)
    if local:
        print(sentence(level, areas, total, why) + " " + REPORT_ONLY)
        for area, paths in areas:
            print(f"  {area}: " + ", ".join(clean(p) for p in paths[:EXAMPLES_PER_AREA])
                  + (f", and {len(paths) - EXAMPLES_PER_AREA} more" if len(paths) > EXAMPLES_PER_AREA else ""))
        return
    # Our own words, plus the reason when the files couldn't be read (escaped as a command value).
    notice = f"Risk level: {level}. {sentence(level, areas, total, why)} {REPORT_ONLY}"
    print("::notice title=Synqa risk level::" + notice.replace("%", "%25"))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary, "a", encoding="utf-8") as f:
                f.write(summary_markdown(level, areas, total, why))
        except OSError:
            print("The job summary couldn't be written; the lines above are the whole report.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--local", action="store_true", help="report on your own branch, without GitHub")
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()
    level, areas, total, why = "unknown", [], 0, ""
    try:
        base, head = args.base, args.head
        if not args.local:
            if os.environ.get("GITHUB_EVENT_NAME") == "merge_group":
                print("::notice title=Synqa risk level::Merge queue run: the risk level was reported on the pull request.")
                return 0
            with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
                pr = json.load(f).get("pull_request") or {}
            if not pr:
                print("::notice title=Synqa risk level::Not a pull request event; nothing to report.")
                return 0
            base, head = pr["base"]["sha"], pr["head"]["sha"]
        paths = changed_paths(base, head)
        level, areas = assess(paths)
        total = len(paths)
    except Exception as exc:  # whatever goes wrong, this report says so and never fails the job
        level, areas, total, why = "unknown", [], 0, f"{type(exc).__name__}: {exc}"
    emit(level, areas, total, why, args.local)
    return 0


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a report that can't even print still doesn't fail the job
        pass
    sys.exit(0)
