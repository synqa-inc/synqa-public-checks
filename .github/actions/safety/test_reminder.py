"""Tests for reminder.py. Run: python3 -m unittest discover -s .github/actions/safety

The reminder only reports: every test that runs it also checks that it ends with exit code 0,
because nothing it finds, and nothing that goes wrong, may fail the job. GitHub is faked: nothing
here uses the network or a real token."""

import contextlib
import datetime
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reminder  # noqa: E402
import risk  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "reminder.py")
TOKEN = "tok-not-a-real-one-123"
REPO = "synqa-inc/example"
BRANCH = "feature/csv-export"
HEAD = "a" * 40
NOW = datetime.datetime(2026, 11, 24, 16, 0, 0, tzinfo=datetime.timezone.utc)
SINCE = NOW - datetime.timedelta(hours=24)
# The line every pull request gets, as the job summary and the log show it.
ALWAYS = ("This repo follows the [Synqa standards](https://github.com/synqa-inc/synqa-internal-standards#readme). "
          "Run the checks on your machine before you push, and push once per finished round of work, not once "
          "per fix: Actions minutes are shared by the whole organization.")
ALWAYS_LOG = ("This repo follows the Synqa standards (https://github.com/synqa-inc/synqa-internal-standards#readme). "
              "Run the checks on your machine before you push, and push once per finished round of work, not once "
              "per fix: Actions minutes are shared by the whole organization.")
ADVICE = ("Each push runs every check again. Run the checks on your machine and push finished rounds. "
          "An urgent fix is fine: this is a reminder, not a block.")
ANNOTATION = "::warning title=Synqa standards: many pushes::"


def stamp(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


# The workflows a push starts in a repo. The first is the one the reminder is part of.
WORKFLOWS = ["Synqa safety", "Secret scan", "AI review", "PR hygiene", "ci"]
THIS_RUN = "1"  # GITHUB_RUN_ID: in pushes() below, run 1 is the Synqa safety run of the latest push


def run(number, sha, minutes_ago=60, took=10, event="pull_request", status="completed", repo=REPO, workflow=0):
    """One workflow run as GitHub lists it (the parts the reminder reads, and a few it must not show)."""
    created = NOW - datetime.timedelta(minutes=minutes_ago)
    return {"id": number, "name": WORKFLOWS[workflow], "workflow_id": 4100 + workflow, "event": event,
            "head_branch": BRANCH, "head_sha": sha, "status": status,
            "conclusion": "success" if status == "completed" else None,
            "created_at": stamp(created), "run_started_at": stamp(created),
            "updated_at": stamp(created + datetime.timedelta(minutes=took)),
            "head_repository": {"full_name": repo}}


def pushes(count, took=10, workflows=1):
    """The runs that this many pushes leave behind. The latest push is the one this run is for, and
    its runs are still going; each earlier push started the same workflows, which have finished."""
    runs = []
    for push in range(count):
        for workflow in range(workflows):
            runs.append(run(len(runs) + 1, HEAD if push == 0 else f"{push:040x}", minutes_ago=1 + push * 60, took=took,
                            status="in_progress" if push == 0 else "completed", workflow=workflow))
    return runs


def answer(runs, total=None):
    return {"total_count": len(runs) if total is None else total, "workflow_runs": runs}


def pull_request(login="someone", ref=BRANCH, sha=HEAD, repo=REPO):
    return {"pull_request": {"number": 7, "user": {"login": login},
                             "head": {"ref": ref, "sha": sha, "repo": {"full_name": repo}}}}


class FakeResponse:
    """What urlopen gives back: something to read, usable in a with block."""

    def __init__(self, body):
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, limit=-1):
        return self.body if limit is None or limit < 0 else self.body[:limit]


def http_error(code):
    return urllib.error.HTTPError("https://api.github.com/x", code, "refused", {}, io.BytesIO(b"{}"))


def fake_github(answers, calls):
    """One answer for each read: an exception is raised, anything else is what GitHub sends back."""
    def fake_urlopen(request, timeout=None):
        calls.append((request, timeout))
        reply = answers[len(calls) - 1]
        if isinstance(reply, BaseException):
            raise reply
        return FakeResponse(reply)
    return fake_urlopen


class WordsTests(unittest.TestCase):
    def test_the_line_every_pull_request_gets(self):
        self.assertEqual(reminder.standards_line(markdown=True), ALWAYS)
        self.assertEqual(reminder.standards_line(), ALWAYS_LOG)
        for line in (ALWAYS, ALWAYS_LOG):
            self.assertNotIn("\n", line)
            self.assertIn("https://github.com/synqa-inc/synqa-internal-standards#readme", line)

    def test_the_warning_says_how_many_pushes_and_about_how_many_minutes(self):
        self.assertEqual(
            reminder.warning_text(12, 1200),
            "This pull request has been pushed to 12 times in the last 24 hours, about 1,200 minutes of test time "
            "(clock time of its workflow runs, not billed minutes). " + ADVICE)
        self.assertEqual(reminder.warning_text(6, 1),
                         "This pull request has been pushed to 6 times in the last 24 hours, about 1 minute of test "
                         "time (clock time of its workflow runs, not billed minutes). " + ADVICE)
        # No finished run yet: the minutes are left out instead of saying 0.
        self.assertEqual(reminder.warning_text(6, 0),
                         "This pull request has been pushed to 6 times in the last 24 hours. " + ADVICE)
        # More runs than were read: the count is a lower bound, and says so.
        self.assertTrue(reminder.warning_text(40, 900, complete=False).startswith(
            "This pull request has been pushed to at least 40 times in the last 24 hours, about 900 minutes"))

    def test_the_threshold_is_the_6th_push(self):
        self.assertEqual((reminder.WARN_FROM_PUSHES, reminder.WINDOW_HOURS), (6, 24))


class TallyTests(unittest.TestCase):
    def tally(self, runs, head_repo=REPO, head_sha=HEAD):
        return reminder.tally(runs, head_repo, head_sha, SINCE, THIS_RUN, WORKFLOWS[0])

    def test_the_checks_one_push_starts_count_once(self):
        self.assertEqual(self.tally(pushes(1, workflows=5))[0], 1)
        self.assertEqual(self.tally(pushes(4, workflows=5))[0], 4)
        # A reopen runs the checks again on the same commit: no push, so nothing is added.
        self.assertEqual(self.tally(pushes(3) + [run(90, f"{1:040x}"), run(91, HEAD)])[0], 3)

    def test_pushes_are_counted_from_this_checks_own_workflow_only(self):
        # Runs of other workflows on commits that Synqa safety never ran on (a workflow someone
        # started by hand on an older commit, say) add no push. Their time still counts.
        others = [run(50, "e" * 40, workflow=4, took=30), run(51, "f" * 40, workflow=2, took=5)]
        self.assertEqual(self.tally(pushes(3, workflows=5) + others), (3, 2 * 5 * 10 + 35))
        # The run with our own run ID says which workflow that is, whatever the runs are named.
        renamed = [dict(item, name="Renamed") for item in pushes(4, workflows=5)] + others
        self.assertEqual(self.tally(renamed)[0], 4)

    def test_without_this_run_in_the_list_the_workflows_name_is_used(self):
        runs = pushes(4, workflows=5)[5:]  # GitHub's list doesn't have the latest push's runs yet
        self.assertEqual(reminder.tally(runs, REPO, HEAD, SINCE, THIS_RUN, "Synqa safety")[0], 4)
        self.assertEqual(reminder.tally(runs, REPO, HEAD, SINCE, "", "Synqa safety")[0], 4)
        # Neither this run nor a run of that name: only the commit this run is for counts.
        self.assertEqual(reminder.tally(runs, REPO, HEAD, SINCE, THIS_RUN, "")[0], 1)
        self.assertEqual(reminder.tally(runs, REPO, HEAD, SINCE, THIS_RUN, "Another workflow")[0], 1)
        # A run ID is matched whole, as a number or as text.
        self.assertEqual(reminder.tally(pushes(4, workflows=5), REPO, HEAD, SINCE, 1, "")[0], 4)
        self.assertEqual(reminder.tally(pushes(4, workflows=5)[5:], REPO, HEAD, SINCE, "1", "")[0], 1)

    def test_a_cancelled_run_counts_for_the_time_it_ran(self):
        cancelled = dict(run(2, "b" * 40, took=12), conclusion="cancelled")
        self.assertEqual(self.tally([cancelled, run(3, "b" * 40, took=3, workflow=4)]), (2, 15))

    def test_the_commit_this_run_is_for_always_counts(self):
        self.assertEqual(self.tally([]), (1, 0))
        self.assertEqual(self.tally([run(1, "b" * 40)])[0], 2)
        self.assertEqual(reminder.tally([run(1, "b" * 40)], REPO, "", SINCE, THIS_RUN, WORKFLOWS[0])[0], 1)
        self.assertEqual(reminder.tally([run(1, "b" * 40)], REPO, HEAD, SINCE), (1, 10))

    def test_only_pull_request_runs_are_pushes_but_every_run_takes_time(self):
        runs = [run(1, "b" * 40, event="push", took=30), run(2, "c" * 40, event="workflow_dispatch", took=5),
                run(3, "d" * 40, event="schedule", took=5)]
        self.assertEqual(self.tally(runs), (1, 40))

    def test_another_repos_branch_of_the_same_name_and_older_runs_dont_count(self):
        runs = [run(1, "b" * 40, repo="someone/example", took=50),      # the same branch name in a fork
                run(2, "c" * 40, minutes_ago=24 * 60 + 1, took=50),     # just outside the 24 hours
                run(3, "d" * 40, minutes_ago=24 * 60 - 1, took=7)]      # just inside
        self.assertEqual(self.tally(runs), (2, 7))
        # A pull request from a fork: its runs name the fork as their repo.
        self.assertEqual(self.tally(runs, head_repo="someone/example"), (2, 50))
        # The event doesn't name the head repo (a deleted fork): every run on the branch counts.
        self.assertEqual(self.tally(runs, head_repo=None), (3, 57))

    def test_minutes_are_the_clock_time_of_finished_runs(self):
        self.assertEqual(self.tally([run(1, HEAD, took=100), run(2, HEAD, took=20, workflow=4)])[1], 120)
        self.assertEqual(self.tally([run(1, HEAD, took=100, status="in_progress"),
                                     run(2, HEAD, took=100, status="queued")])[1], 0)
        broken = [dict(run(1, HEAD), updated_at="soon"), dict(run(2, HEAD), run_started_at=None),
                  dict(run(3, HEAD), updated_at=stamp(SINCE)), dict(run(4, HEAD), created_at="yesterday")]
        self.assertEqual(self.tally(broken), (1, 0))
        # Seconds are added up before they are rounded to minutes.
        short = [dict(run(n, HEAD), updated_at=stamp(NOW - datetime.timedelta(minutes=60) + datetime.timedelta(seconds=20)))
                 for n in range(1, 7)]
        self.assertEqual(self.tally(short)[1], 2)


class ReadTests(unittest.TestCase):
    """Asking GitHub for the list of runs."""

    ENV = {"REMINDER_TOKEN": TOKEN, "GITHUB_REPOSITORY": REPO, "GITHUB_API_URL": "https://api.github.com"}

    def read(self, answers, branch=BRANCH, env=None):
        calls = []
        with mock.patch.object(reminder.urllib.request, "urlopen", fake_github(answers, calls)):
            runs, complete, why = reminder.read_runs(self.ENV if env is None else env, branch, SINCE)
        return runs, complete, why, calls

    def test_one_get_of_the_runs_on_the_branch_in_the_last_24_hours(self):
        runs, complete, why, calls = self.read([answer(pushes(3))])
        self.assertEqual((len(runs), complete, why), (3, True, None))
        ((request, timeout),) = calls
        self.assertEqual(request.full_url, "https://api.github.com/repos/synqa-inc/example/actions/runs"
                         "?branch=feature%2Fcsv-export&created=%3E%3D2026-11-23T16%3A00%3A00Z&per_page=100&page=1")
        self.assertEqual(request.get_method(), "GET")
        self.assertIsNone(request.data)
        self.assertEqual(timeout, reminder.API_TIMEOUT)
        # The token goes only to the address asked, never on to one a redirect names.
        self.assertEqual(request.unredirected_hdrs, {"Authorization": f"Bearer {TOKEN}"})
        self.assertNotIn(TOKEN, json.dumps(dict(request.headers)))

    def test_a_branch_name_cant_change_the_request(self):
        _, _, why, calls = self.read([answer([])], branch="x&per_page=1#y z/../é")
        self.assertIsNone(why)
        self.assertEqual(calls[0][0].full_url, "https://api.github.com/repos/synqa-inc/example/actions/runs"
                         "?branch=x%26per_page%3D1%23y+z%2F..%2F%C3%A9&created=%3E%3D2026-11-23T16%3A00%3A00Z"
                         "&per_page=100&page=1")

    def test_a_long_list_is_read_in_up_to_three_parts(self):
        many = pushes(250)
        runs, complete, why, calls = self.read([answer(many[:100], 250), answer(many[100:200], 250),
                                                answer(many[200:], 250)])
        self.assertEqual((len(runs), complete, why, len(calls)), (250, True, None, 3))
        self.assertEqual([c[0].full_url.rsplit("&", 1)[1] for c in calls], ["page=1", "page=2", "page=3"])
        # More than three parts: what was read is returned, marked as not all of it.
        many = pushes(300)
        runs, complete, why, calls = self.read([answer(many[:100], 900), answer(many[100:200], 900),
                                                answer(many[200:], 900)])
        self.assertEqual((len(runs), complete, why, len(calls)), (300, False, None, 3))
        # A run that slid onto the next part while the list grew is kept once.
        runs, complete, _, _ = self.read([answer(many[:100], 150), answer(many[99:150], 150)])
        self.assertEqual((len(runs), complete), (150, True))

    def test_a_refusal_or_a_failure_is_a_reason_and_is_asked_once(self):
        class Leaky(Exception):
            def __str__(self):
                return f"could not send Bearer {TOKEN}"

        for reply, expected in [
            (http_error(403), "GitHub answered HTTP 403"),
            (http_error(404), "GitHub answered HTTP 404"),
            (http_error(500), "GitHub answered HTTP 500"),
            (urllib.error.URLError("no route"), "the request failed (URLError)"),
            (TimeoutError("timed out"), "the request failed (TimeoutError)"),
            (Leaky(), "the request failed (Leaky)"),
            (b"<html>Bad gateway</html>", "the request failed (JSONDecodeError)"),
            (b"\xff\xfe", "the request failed (UnicodeDecodeError)"),
            ([], "GitHub's answer wasn't a list of workflow runs"),
            ({"message": "Not Found"}, "GitHub's answer wasn't a list of workflow runs"),
            ({"total_count": "3", "workflow_runs": []}, "GitHub's answer wasn't a list of workflow runs"),
            ({"total_count": True, "workflow_runs": []}, "GitHub's answer wasn't a list of workflow runs"),
            ({"total_count": 1, "workflow_runs": {"id": 1}}, "GitHub's answer wasn't a list of workflow runs"),
            (answer(["run"]), "GitHub's answer wasn't a list of workflow runs"),
            (answer([{k: v for k, v in run(1, HEAD).items() if k != "head_sha"}]),
             "GitHub's answer wasn't a list of workflow runs"),
            (answer([dict(run(1, HEAD), id="1")]), "GitHub's answer wasn't a list of workflow runs"),
        ]:
            runs, complete, why, calls = self.read([reply])
            self.assertEqual((runs, complete, why, len(calls)), (None, False, expected, 1), repr(reply)[:60])
            self.assertNotIn(TOKEN, why)

    def test_nothing_is_asked_without_a_token_or_without_knowing_where(self):
        for env, branch, expected in [
            (dict(self.ENV, REMINDER_TOKEN=""), BRANCH, "this run was given no token to read with"),
            ({k: v for k, v in self.ENV.items() if k != "REMINDER_TOKEN"}, BRANCH,
             "this run was given no token to read with"),
            (dict(self.ENV, GITHUB_REPOSITORY="synqa-inc/example/../other"), BRANCH,
             "this run doesn't say which pull request it is for"),
            (dict(self.ENV, GITHUB_REPOSITORY=""), BRANCH, "this run doesn't say which pull request it is for"),
            (dict(self.ENV, GITHUB_API_URL="http://api.github.com"), BRANCH,
             "this run doesn't say which pull request it is for"),
            (dict(self.ENV, GITHUB_API_URL="https://api.github.com/?x="), BRANCH,
             "this run doesn't say which pull request it is for"),
            (self.ENV, "", "this run doesn't say which pull request it is for"),
            (self.ENV, None, "this run doesn't say which pull request it is for"),
            (self.ENV, "x" * 256, "this run doesn't say which pull request it is for"),
        ]:
            self.assertEqual(self.read([], branch=branch, env=env), (None, False, expected, []))


class EndToEndTests(unittest.TestCase):
    """The whole script, as the Synqa safety job runs it, with GitHub faked."""

    def go(self, answers, event=None, event_name="pull_request", env=None, summary_path=None, warn_from=None):
        calls, log = [], io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            event_path = os.path.join(tmp, "event.json")
            with open(event_path, "w", encoding="utf-8") as f:
                f.write(event if isinstance(event, str) else json.dumps(pull_request() if event is None else event))
            summary_path = summary_path or os.path.join(tmp, "summary.md")
            full_env = {"GITHUB_EVENT_NAME": event_name, "GITHUB_EVENT_PATH": event_path,
                        "GITHUB_STEP_SUMMARY": summary_path, "GITHUB_REPOSITORY": REPO,
                        "GITHUB_API_URL": "https://api.github.com", "REMINDER_TOKEN": TOKEN,
                        "GITHUB_RUN_ID": THIS_RUN, "GITHUB_WORKFLOW": WORKFLOWS[0], **(env or {})}
            with mock.patch.dict(os.environ, full_env, clear=True), \
                    mock.patch.object(reminder.urllib.request, "urlopen", fake_github(answers, calls)), \
                    mock.patch.object(reminder, "now", lambda: NOW), \
                    mock.patch.object(reminder, "WARN_FROM_PUSHES", warn_from or reminder.WARN_FROM_PUSHES), \
                    contextlib.redirect_stdout(log):
                code = reminder.main()
            summary = ""
            if os.path.isfile(summary_path):
                with open(summary_path, encoding="utf-8") as f:
                    summary = f.read()
        return code, log.getvalue(), summary, calls

    def assert_only_reports(self, code, log, summary):
        self.assertEqual(code, 0, log)
        self.assertEqual(log.split("\n")[0], ALWAYS_LOG)
        for text in (log, summary):
            for word in ("::error", "Traceback", TOKEN):
                self.assertNotIn(word, text)

    def test_under_the_threshold_there_is_only_the_line_every_pull_request_gets(self):
        for count in (1, 2, 5):
            code, log, summary, calls = self.go([answer(pushes(count, workflows=5))])
            self.assert_only_reports(code, log, summary)
            self.assertEqual(summary, ALWAYS + "\n\n", count)
            self.assertNotIn("::warning", log)
            self.assertIn(f"Pushes to this pull request in the last 24 hours: {count}. The warning appears from 6.",
                          log)
            self.assertEqual(len(calls), 1)

    def test_at_the_threshold_the_warning_is_in_the_summary_and_on_the_checks_page(self):
        code, log, summary, _ = self.go([answer(pushes(6, took=10, workflows=5))])
        self.assert_only_reports(code, log, summary)
        text = ("This pull request has been pushed to 6 times in the last 24 hours, about 250 minutes of test time "
                "(clock time of its workflow runs, not billed minutes). " + ADVICE)
        self.assertEqual(summary, ALWAYS + "\n\n**Many pushes.** " + text + "\n\n")
        self.assertEqual([line for line in log.split("\n") if "::" in line], [ANNOTATION + text])

    def test_over_the_threshold(self):
        code, log, summary, _ = self.go([answer(pushes(13, took=100))])
        self.assert_only_reports(code, log, summary)
        text = ("This pull request has been pushed to 13 times in the last 24 hours, about 1,200 minutes of test time "
                "(clock time of its workflow runs, not billed minutes). " + ADVICE)
        self.assertEqual(summary, ALWAYS + "\n\n**Many pushes.** " + text + "\n\n")
        self.assertEqual(log.count(ANNOTATION), 1)
        self.assertIn(ANNOTATION + text, log)

    def test_the_threshold_is_one_named_constant(self):
        code, log, summary, _ = self.go([answer(pushes(2))], warn_from=2)
        self.assert_only_reports(code, log, summary)
        self.assertIn(ANNOTATION + "This pull request has been pushed to 2 times in the last 24 hours, about 10 "
                      "minutes of test time", log)
        code, log, summary, _ = self.go([answer(pushes(1))], warn_from=2)
        self.assertEqual((code, summary), (0, ALWAYS + "\n\n"))
        self.assertIn("Pushes to this pull request in the last 24 hours: 1. The warning appears from 2.", log)

    def test_several_workflows_on_each_push_still_count_once_a_push(self):
        # Five pushes with five workflows each are 25 runs, and still under the threshold.
        code, log, summary, _ = self.go([answer(pushes(5, workflows=5) + [run(90, "e" * 40, workflow=4)])])
        self.assert_only_reports(code, log, summary)
        self.assertEqual(summary, ALWAYS + "\n\n")
        self.assertIn("Pushes to this pull request in the last 24 hours: 5. The warning appears from 6.", log)
        # Without the run's own ID and name nothing but this commit counts, so nothing is warned about.
        code, log, summary, _ = self.go([answer(pushes(9, workflows=5)[5:])],
                                        env={"GITHUB_RUN_ID": "", "GITHUB_WORKFLOW": ""})
        self.assertEqual((code, summary), (0, ALWAYS + "\n\n"))
        self.assertIn("Pushes to this pull request in the last 24 hours: 1.", log)

    def test_more_runs_than_were_read_says_at_least(self):
        many = pushes(300)
        code, log, summary, calls = self.go([answer(many[:100], 900), answer(many[100:200], 900),
                                             answer(many[200:], 900)])
        self.assert_only_reports(code, log, summary)
        self.assertEqual(len(calls), 3)
        self.assertIn("**Many pushes.** This pull request has been pushed to at least 24 times in the last 24 hours",
                      summary)

    def test_dependabots_pull_requests_are_exempt_and_not_counted(self):
        code, log, summary, calls = self.go([answer(pushes(12))], event=pull_request(login="dependabot[bot]"))
        self.assert_only_reports(code, log, summary)
        self.assertEqual((summary, calls), (ALWAYS + "\n\n", []))
        self.assertNotIn("::warning", log)
        self.assertIn("Dependabot's pull request: its pushes aren't counted.", log)
        # A branch named like Dependabot's proves nothing: only the author counts.
        code, log, summary, calls = self.go([answer(pushes(12))], event=pull_request(ref="dependabot/npm/left-pad"))
        self.assertEqual((code, len(calls), log.count(ANNOTATION)), (0, 1, 1))

    def test_when_github_cant_be_read_one_line_says_so_and_nothing_fails(self):
        for reply, why in [
            (http_error(403), "GitHub answered HTTP 403"),
            (http_error(404), "GitHub answered HTTP 404"),
            (http_error(502), "GitHub answered HTTP 502"),
            (urllib.error.URLError("no route"), "the request failed (URLError)"),
            (TimeoutError("timed out"), "the request failed (TimeoutError)"),
            (reminder.TooLong(), "GitHub took too long to answer"),
            (b"not json", "the request failed (JSONDecodeError)"),
            ({"message": "Resource not accessible by integration"}, "GitHub's answer wasn't a list of workflow runs"),
        ]:
            code, log, summary, calls = self.go([reply])
            self.assert_only_reports(code, log, summary)
            line = (f"The pushes to this pull request in the last 24 hours couldn't be counted ({why}). "
                    "Nothing is blocked by that.")
            self.assertEqual(summary, ALWAYS + "\n\n" + line + "\n\n", why)
            self.assertEqual(log, ALWAYS_LOG + "\n" + line + "\n", why)
            self.assertEqual(len(calls), 1, why)
        code, log, summary, calls = self.go([], env={"REMINDER_TOKEN": ""})
        self.assert_only_reports(code, log, summary)
        self.assertIn("couldn't be counted (this run was given no token to read with). Nothing is blocked", summary)
        self.assertEqual(calls, [])

    def test_the_line_is_there_on_every_kind_of_run(self):
        for name, (kwargs, more) in {
            "a merge queue run": ({"event_name": "merge_group", "event": {"merge_group": {}}}, ""),
            "a run that isn't for a pull request": ({"event_name": "push", "event": {"ref": "refs/heads/main"}}, ""),
            "an event that isn't JSON": ({"event": "{not json"}, "the count failed (JSONDecodeError)"),
            "an event that is a list": ({"event": []}, "the count failed (AttributeError)"),
            "a pull request that isn't an object": ({"event": {"pull_request": "7"}}, "the count failed (ValueError)"),
            "a pull request with no branch": ({"event": {"pull_request": {"number": 7}}},
                                              "this run doesn't say which pull request it is for"),
            "no event file": ({"env": {"GITHUB_EVENT_PATH": "/no/such/file.json"}},
                              "the count failed (FileNotFoundError)"),
        }.items():
            code, log, summary, calls = self.go([], **kwargs)
            self.assert_only_reports(code, log, summary)
            self.assertTrue(summary.startswith(ALWAYS + "\n\n"), name)
            self.assertEqual(calls, [], name)
            self.assertNotIn("::warning", log, name)
            if more:
                self.assertEqual(summary, ALWAYS + f"\n\nThe pushes to this pull request in the last 24 hours "
                                 f"couldn't be counted ({more}). Nothing is blocked by that.\n\n", name)
            else:
                self.assertEqual(summary, ALWAYS + "\n\n", name)

    def test_it_exits_0_when_the_summary_cant_be_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, log, summary, _ = self.go([answer(pushes(8))],
                                            summary_path=os.path.join(tmp, "no-such-folder", "summary.md"))
        self.assert_only_reports(code, log, summary)
        self.assertEqual(log.count(ANNOTATION), 1)
        self.assertIn("The job summary couldn't be written", log)

    def test_only_numbers_from_githubs_answer_reach_the_log_and_the_summary(self):
        runs = pushes(7)
        for item in runs:
            item.update(name="x\n::error::fake", head_branch="[link](https://example.com) @someone",
                        display_title="<details>hidden</details>", conclusion="::warning::fake")
        code, log, summary, _ = self.go([answer(runs)])
        self.assert_only_reports(code, log, summary)
        for word in ("fake", "example.com", "someone", "details", "hidden"):
            self.assertNotIn(word, log + summary)
        self.assertEqual(log.count("::"), 2)  # the one annotation: "::warning title=...::"
        # A reason is escaped with the risk report's helper before it is shown.
        self.assertIs(reminder.clean, risk.clean)
        with mock.patch.object(reminder, "count_pushes", lambda env, pr: (None, None, False, "a | b <c> `d` @e")):
            code, log, summary, _ = self.go([])
        self.assertIn("couldn't be counted (a \\| b &lt;c&gt; 'd' @​e). Nothing", summary)

    def test_the_script_itself_always_exits_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            event_path, summary_path = os.path.join(tmp, "event.json"), os.path.join(tmp, "summary.md")
            with open(event_path, "w", encoding="utf-8") as f:
                json.dump(pull_request(), f)
            for name, env in {
                "nothing set at all": {},
                "no token": {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": event_path,
                             "GITHUB_STEP_SUMMARY": summary_path, "GITHUB_REPOSITORY": REPO},
                "an address that isn't GitHub's API": {
                    "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": event_path, "GITHUB_REPOSITORY": REPO,
                    "REMINDER_TOKEN": TOKEN, "GITHUB_API_URL": "http://127.0.0.1:9"},
            }.items():
                result = subprocess.run([sys.executable, SCRIPT], env={"PATH": os.environ.get("PATH", ""), **env},
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual((result.returncode, result.stderr), (0, ""), name)
                self.assertEqual(result.stdout.split("\n")[0], ALWAYS_LOG, name)
                self.assertNotIn(TOKEN, result.stdout, name)
            with open(summary_path, encoding="utf-8") as f:
                self.assertEqual(f.read(), ALWAYS + "\n\nThe pushes to this pull request in the last 24 hours couldn't "
                                 "be counted (this run was given no token to read with). Nothing is blocked by that.\n\n")


class WiringTests(unittest.TestCase):
    """Where the reminder runs, what its token may do, and that it can't change what Synqa safety blocks on."""

    def read(self, name):
        with open(os.path.join(HERE, name), encoding="utf-8") as f:
            return f.read()

    def test_the_action_runs_it_first_and_cant_fail_on_it(self):
        action = self.read("action.yml")
        step = 'python3 "$SAFETY_HOME/reminder.py" || printf'
        self.assertEqual(action.count(step), 1)
        # Before every other step, so its line is at the top of the job summary.
        for later in ('python3 "$SAFETY_HOME/risk.py"', "Install OSV-Scanner and zizmor",
                      'python3 "$SAFETY_HOME/safety.py"'):
            self.assertLess(action.index(step), action.index(later), later)
        self.assertEqual(action.count("github.token"), 1)
        self.assertIn("        REMINDER_TOKEN: ${{ github.token }}\n", action)

    def test_the_token_can_only_read_and_the_script_only_gets(self):
        workflow, action, code = self.read("../../workflows/safety.yml"), self.read("action.yml"), self.read("reminder.py")
        # Two read permissions and no others: contents for the checkout, actions for the list of runs.
        self.assertIn("\npermissions:\n  contents: read\n  actions: read\n\n", workflow)
        self.assertEqual(workflow.count("permissions:"), 1)
        self.assertEqual((workflow.count("contents:"), workflow.count("actions:")), (1, 1))
        for source in (workflow, action):
            for word in ("GH_TOKEN", "github-token", "GITHUB_TOKEN", "secrets.", ": write", "write-all", "read-all",
                         "pull-requests:", "issues:", "checks:", "statuses:", "deployments:", "packages:", "id-token:",
                         "security-events:", "repository-projects:", "discussions:", "pages:", "attestations:",
                         "models:"):
                self.assertFalse(word in source, word)
        self.assertEqual((code.count("urlopen("), code.count("urllib.request.Request("), code.count('method="GET"')),
                         (1, 1, 1))
        self.assertEqual(code.count("REMINDER_TOKEN"), 1)
        for word in ('"POST"', '"PATCH"', '"PUT"', '"DELETE"', "data=", "GH_TOKEN", "GITHUB_TOKEN", "gh api", "gh pr",
                     "subprocess", "sys.exit(1)", "::error"):
            self.assertFalse(word in code, word)

    def test_synqa_safety_and_the_risk_report_dont_use_it(self):
        # Neither reads the count, so neither can block or change its level because of it.
        for name in ("safety.py", "risk.py"):
            for word in ("import reminder", "reminder.py", "WARN_FROM_PUSHES", "count_pushes", "REMINDER_TOKEN"):
                self.assertFalse(word in self.read(name), f"{word} in {name}")


if __name__ == "__main__":
    unittest.main()
