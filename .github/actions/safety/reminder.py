#!/usr/bin/env python3
"""Synqa push reminder: one line on every pull request, and a warning after many pushes. It only reports.

1. Always: one line at the top of the job summary, and in the log. It says that this repo follows
   the Synqa standards, links them, and asks two things: run the checks on your machine before you
   push, and push once per finished round of work, not once per fix, because Actions minutes are
   shared by the whole organization.
2. From the 6th push to the pull request in 24 hours (WARN_FROM_PUSHES): a warning on the pull
   request's checks page and in the job summary, with the number of pushes and about how many
   minutes its workflow runs took. Dependabot's pull requests get no warning and aren't counted.

How it counts. It asks GitHub for the workflow runs created in the last 24 hours on the pull
request's branch: one read, three at most when the list is long. Several workflows run on every
push, so pushes are counted from the runs of one workflow only: the one this check is part of
(Synqa safety), which runs once for each push to a pull request. Those runs are grouped by the
commit they ran on, so a reopen, which runs the checks again without a push, adds nothing. The
minutes are clock time: from the start to the end of each finished run of any workflow on that
branch, added up, cancelled runs included. That is not what GitHub bills. Jobs that run side by
side are billed one by one and each is rounded up to a whole minute, so the bill is usually
higher. Runs that are still going, this one included, add nothing yet.

It never blocks a merge and never fails the job: it ends with exit code 0 whatever it finds and
whatever goes wrong. When GitHub refuses the read (HTTP 403 where the job's token may not read
Actions), doesn't answer, or answers something unexpected, one line says that the pushes couldn't
be counted, and the job goes on.

It only reads. Nothing is sent but GET requests for the list of runs, nothing in the answer is
run, and the token is never printed. From GitHub's answer only numbers reach the log and the
summary; the branch name goes only into the request's address, encoded. Standard library only.
"""

import datetime
import json
import os
import re
import signal
import sys
import urllib.error
import urllib.parse
import urllib.request

from risk import clean  # the escaping helper of the risk report, next to this file

WARN_FROM_PUSHES = 6      # the warning appears from this many pushes inside the window
WINDOW_HOURS = 24
PER_PAGE = 100            # runs in one read: the most GitHub gives
MAX_PAGES = 3             # reads at most; with more runs than that the count says "at least"
API_TIMEOUT = 10          # seconds for one read
DEADLINE = 45             # seconds for all the reads together
API_MAX_BYTES = 8_000_000
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
STANDARDS = "https://github.com/synqa-inc/synqa-internal-standards#readme"
ASKS = ("Run the checks on your machine before you push, and push once per finished round of work, not once "
        "per fix: Actions minutes are shared by the whole organization.")
NOT_A_BLOCK = "An urgent fix is fine: this is a reminder, not a block."


class TooLong(Exception):
    """All the reads together took longer than DEADLINE."""


# ---------------------------------------------------------------------------
# The words and the counting, as plain functions (tested in test_reminder.py)
# ---------------------------------------------------------------------------

def standards_line(markdown=False):
    """The line every pull request gets. In the job summary the standards are a link."""
    name = f"[Synqa standards]({STANDARDS})" if markdown else f"Synqa standards ({STANDARDS})"
    return f"This repo follows the {name}. {ASKS}"


def warning_text(pushes, minutes, complete=True):
    """The warning, in our own words. The two numbers are the only things in it that vary."""
    times = ("" if complete else "at least ") + f"{pushes:,} times"
    spent = ""
    if minutes >= 1:
        spent = (f", about {minutes:,} minute" + ("" if minutes == 1 else "s")
                 + " of test time (clock time of its workflow runs, not billed minutes)")
    return (f"This pull request has been pushed to {times} in the last {WINDOW_HOURS} hours{spent}. "
            "Each push runs every check again. Run the checks on your machine and push finished rounds. "
            + NOT_A_BLOCK)


def parse_time(text):
    """A time as GitHub writes it (2026-11-24T15:34:30Z), or None."""
    try:
        return datetime.datetime.strptime(text, TIME_FORMAT).replace(tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return None


def is_run(run):
    return (isinstance(run, dict) and isinstance(run.get("id"), int) and isinstance(run.get("head_sha"), str)
            and isinstance(run.get("event"), str) and isinstance(run.get("created_at"), str))


def tally(runs, head_repo, head_sha, since, run_id="", workflow=""):
    """(pushes, minutes) from the workflow runs on the pull request's branch.

    Only runs created since then count, and only those of the pull request's own repo (the same
    branch name in someone's fork is another branch).

    Pushes: the commits that one workflow's pull request runs ran on. That workflow is the one
    this check is part of: the runs with the same workflow ID as the run with our own run_id or,
    when GitHub's list doesn't have this run yet, the runs named like our workflow. The commit
    this run is for always counts.

    Minutes: the clock time of every finished run, whatever its workflow or its result. A
    cancelled run counts for the time it ran, as it does on the bill."""
    mine = []
    for run in runs:
        created = parse_time(run.get("created_at"))
        if created is None or created < since:
            continue
        if head_repo and (run.get("head_repository") or {}).get("full_name") != head_repo:
            continue
        mine.append(run)
    this = next((run for run in mine if str(run["id"]) == str(run_id)), None)
    this_workflow = this.get("workflow_id") if this else None
    commits = {head_sha} if head_sha else set()
    seconds = 0.0
    for run in mine:
        same = (run.get("workflow_id") == this_workflow if isinstance(this_workflow, int)
                else bool(workflow) and run.get("name") == workflow)
        if same and run["event"] == "pull_request":
            commits.add(run["head_sha"])
        if run.get("status") == "completed":
            start, end = parse_time(run.get("run_started_at")), parse_time(run.get("updated_at"))
            if start and end and end > start:
                seconds += min((end - start).total_seconds(), WINDOW_HOURS * 3600)
    return len(commits), round(seconds / 60)


# ---------------------------------------------------------------------------
# Reading the list of workflow runs from GitHub
# ---------------------------------------------------------------------------

def read_runs(env, branch, since):
    """(the workflow runs created on this branch since then, True when that is all of them, None),
    or (None, False, why) when GitHub can't be asked or its answer can't be used.

    GET requests only, with the job's read-only token, which is never printed: a failure reports
    the HTTP status or the kind of error and nothing else."""
    token = env.get("REMINDER_TOKEN") or ""
    repo = env.get("GITHUB_REPOSITORY") or ""
    api = (env.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
    if not token:
        return None, False, "this run was given no token to read with"
    if (not isinstance(branch, str) or not 0 < len(branch) <= 255
            or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo)
            or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._/-]*)?", api)):
        return None, False, "this run doesn't say which pull request it is for"
    runs = {}
    for page in range(1, MAX_PAGES + 1):
        query = urllib.parse.urlencode({"branch": branch, "created": ">=" + since.strftime(TIME_FORMAT),
                                        "per_page": PER_PAGE, "page": page})
        request = urllib.request.Request(f"{api}/repos/{repo}/actions/runs?{query}", method="GET", headers={
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "synqa-push-reminder"})
        # Unredirected: if the answer is a redirect, the token isn't sent on to the new address.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=API_TIMEOUT) as response:
                data = json.loads(response.read(API_MAX_BYTES).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            return None, False, f"GitHub answered HTTP {code}"
        except TooLong:
            raise
        except Exception as exc:  # no connection, a timeout, a cut-off answer or one that isn't JSON
            return None, False, f"the request failed ({type(exc).__name__})"
        batch = data.get("workflow_runs") if isinstance(data, dict) else None
        total = data.get("total_count") if isinstance(data, dict) else None
        if (not isinstance(batch, list) or not isinstance(total, int) or isinstance(total, bool)
                or not all(is_run(run) for run in batch)):
            return None, False, "GitHub's answer wasn't a list of workflow runs"
        for run in batch:
            runs[run["id"]] = run  # by ID, so a run that moved to the next page isn't counted twice
        if len(batch) < PER_PAGE or len(runs) >= total:
            return list(runs.values()), True, None
    return list(runs.values()), False, None


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def _too_long(signum, frame):
    raise TooLong()


def count_pushes(env, pr):
    """(pushes, minutes, True when every run was read, None), or (None, None, False, why)."""
    head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
    head_sha = head.get("sha") if isinstance(head.get("sha"), str) else ""
    head_repo = (head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), dict) else None
    since = now() - datetime.timedelta(hours=WINDOW_HOURS)
    timed = hasattr(signal, "SIGALRM")
    if timed:
        signal.signal(signal.SIGALRM, _too_long)
        signal.alarm(DEADLINE)
    try:
        runs, complete, why = read_runs(env, head.get("ref"), since)
        if why:
            return None, None, False, why
        pushes, minutes = tally(runs, head_repo, head_sha, since, env.get("GITHUB_RUN_ID") or "",
                                env.get("GITHUB_WORKFLOW") or "")
        return pushes, minutes, complete, None
    except TooLong:
        return None, None, False, "GitHub took too long to answer"
    finally:
        if timed:
            signal.alarm(0)


# ---------------------------------------------------------------------------
# Output. Our own words and numbers only; a reason is escaped before it is shown.
# ---------------------------------------------------------------------------

def escape_command(text):
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def to_summary(env, line):
    """One more paragraph of the job summary. A summary that can't be written stops nothing."""
    path = env.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n\n")
    except OSError:
        print("The job summary couldn't be written; the lines here are the whole report.")


def couldnt_count(env, why):
    line = (f"The pushes to this pull request in the last {WINDOW_HOURS} hours couldn't be counted ({clean(why)}). "
            "Nothing is blocked by that.")
    print(line)
    to_summary(env, line)


def main():
    env = os.environ
    # First and whatever happens next: the line every pull request gets.
    print(standards_line())
    to_summary(env, standards_line(markdown=True))
    if env.get("GITHUB_EVENT_NAME") == "merge_group":
        return 0  # the pull request got its count when it was pushed
    try:
        with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
            pr = json.load(f).get("pull_request")
        if pr is None:
            return 0  # not a pull request: nothing to count
        if not isinstance(pr, dict):
            raise ValueError("the event's pull request isn't an object")
        # Only Dependabot itself opens a pull request as dependabot[bot]; a branch name proves nothing.
        if (pr.get("user") or {}).get("login", "") == "dependabot[bot]":
            print("Dependabot's pull request: its pushes aren't counted.")
            return 0
        pushes, minutes, complete, why = count_pushes(env, pr)
    except Exception as exc:  # whatever goes wrong, one line says so and the job goes on
        pushes, minutes, complete, why = None, None, False, f"the count failed ({type(exc).__name__})"
    if why:
        couldnt_count(env, why)
    elif pushes >= WARN_FROM_PUSHES:
        text = warning_text(pushes, minutes, complete)
        print("::warning title=Synqa standards: many pushes::" + escape_command(text))
        to_summary(env, "**Many pushes.** " + text)
    else:
        print(f"Pushes to this pull request in the last {WINDOW_HOURS} hours: "
              + ("" if complete else "at least ") + f"{pushes}. The warning appears from {WARN_FROM_PUSHES}.")
    return 0


if __name__ == "__main__":
    try:
        main()
    except Exception:  # a reminder that can't even print still doesn't fail the job
        pass
    sys.exit(0)
