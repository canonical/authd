import base64
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError


spec = importlib.util.spec_from_file_location(
    "watch", Path(__file__).with_name("competitor-watch.py")
)
watch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watch)

SINCE = "2026-09-21T09:00:00Z"
UNTIL = "2026-09-28T09:00:00Z"
SOURCE = "https://github.com/SSSD/sssd/issues/1"


def state(since=SINCE, sha="checkpoint-sha"):
    return {
        "sha": sha,
        "content": base64.b64encode(json.dumps({"since": since}).encode()).decode(),
    }


def document(dry_run=False):
    return {
        "since": SINCE,
        "until": UNTIL,
        "state_sha": "checkpoint-sha",
        "dry_run": dry_run,
        "freeipa_head": "a" * 40,
        "projects": {"SSSD/sssd": {"issues": [{"url": SOURCE}]}},
    }


def output(message="No significant news."):
    return {"items": [{"type": "mattermost_notify", "message": message}]}


class CompetitorWatchTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.environment = patch.dict(os.environ, {
            "GITHUB_REPOSITORY": "canonical/authd-private",
            "GITHUB_RUN_ID": "123",
            "GITHUB_SHA": "base-sha",
            "GH_TOKEN": "test-token",
            "DRY_RUN": "false",
            "GH_AW_SAFE_OUTPUTS_STAGED": "false",
            "GH_AW_AGENT_OUTPUT": str(self.path / "agent.json"),
            "GITHUB_STEP_SUMMARY": str(self.path / "summary.md"),
            "MATTERMOST_WEBHOOK_URL": "https://chat.example.com/hooks/secret",
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.github = MagicMock()
        self.freeipa = patch.object(watch, "collect_freeipa", return_value=({}, "a" * 40))
        self.freeipa.start()
        self.addCleanup(self.freeipa.stop)
        self.github.state.return_value = state()
        (self.path / "agent.json").write_text(json.dumps(output()))
        (self.path / "input.json").write_text(json.dumps(document()))

    def test_window_boundaries(self):
        since, until = watch.timestamp(SINCE), watch.timestamp(UNTIL)
        self.assertFalse(watch.within(SINCE, since, until))
        self.assertTrue(watch.within(UNTIL, since, until))
        self.assertFalse(watch.within("2026-09-28T09:00:01Z", since, until))
        self.assertFalse(watch.within(None, since, until))
        with self.assertRaises(watch.WatchError):
            watch.timestamp("2026-09-21")

    def test_api_pagination(self):
        github = watch.GitHub()
        github.api = MagicMock(side_effect=[list(range(100)), [100]])
        pages = list(github.pages("SSSD/sssd", "issues", state="all"))
        self.assertEqual([len(page) for page in pages], [100, 1])
        self.assertIn("page=2", github.api.call_args.args[0])

    def test_collection_filters_and_reads_all_pages(self):
        def issue(number, updated=UNTIL, **extra):
            return {
                "number": number, "html_url": f"{SOURCE}{number}",
                "title": "Example", "body": "Details", "updated_at": updated,
                "labels": [], **extra,
            }

        def pages(repository, endpoint, **params):
            if endpoint == "releases":
                return [
                    [issue(1, draft=False, published_at=SINCE)],
                    [issue(2, draft=False, published_at=UNTIL),
                     issue(3, draft=True, published_at=UNTIL)],
                ]
            if endpoint == "pulls":
                return [[issue(4, merged_at=UNTIL), issue(5, merged_at=None)],
                        [issue(6, SINCE, merged_at=SINCE)]]
            if endpoint == "issues":
                return [[issue(7), issue(8, pull_request={}), issue(9, SINCE)],
                        [issue(10)]]
            if endpoint == "issues/comments":
                return [[{
                    "issue_url": "https://api.github.com/repos/SSSD/sssd/issues/7",
                    "html_url": f"{SOURCE}#issuecomment-1",
                    "body": "New comment", "created_at": UNTIL, "updated_at": UNTIL,
                }]]
            self.fail(endpoint)

        self.github.pages.side_effect = pages
        result = watch.collect_activity(self.github, watch.timestamp(SINCE), watch.timestamp(UNTIL))
        self.assertEqual(set(result), set(watch.REPOSITORIES))
        for activity in result.values():
            self.assertEqual([item["number"] for item in activity["releases"]], [2])
            self.assertEqual([item["number"] for item in activity["merged_pull_requests"]], [4])
            self.assertEqual([item["number"] for item in activity["issues"]], [7, 10])
            self.assertEqual(activity["issues"][0]["comments"][0]["body"], "New comment")

    @patch.object(watch, "collect_activity", return_value={})
    def test_first_run_persists_seven_day_baseline(self, activity):
        self.github.state.return_value = None
        self.github.initialize.return_value = "initial-sha"
        watch.collect(self.github, self.path / "input.json", watch.timestamp(UNTIL))
        self.github.initialize.assert_called_once_with(SINCE)
        self.github.save.assert_not_called()
        data = json.loads((self.path / "input.json").read_text())
        self.assertEqual(data["state_sha"], "initial-sha")

    @patch.object(watch, "collect_activity", side_effect=watch.WatchError("API failure"))
    def test_failed_collection_preserves_initial_baseline(self, activity):
        self.github.state.return_value = None
        with self.assertRaises(watch.WatchError):
            watch.collect(self.github, self.path / "new.json", watch.timestamp(UNTIL))
        self.github.initialize.assert_called_once_with(SINCE)
        self.github.save.assert_not_called()
        self.assertFalse((self.path / "new.json").exists())

    @patch.object(watch, "collect_activity", return_value={})
    def test_collection_uses_old_checkpoint_not_last_week(self, activity):
        self.github.state.return_value = state("2026-01-01T00:00:00Z")
        watch.collect(self.github, self.path / "input.json", watch.timestamp(UNTIL))
        self.assertEqual(activity.call_args.args[1], datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.github.save.assert_not_called()

    @patch.object(watch, "collect_activity", return_value={})
    def test_first_dry_run_does_not_create_state(self, activity):
        os.environ["DRY_RUN"] = "true"
        self.github.state.return_value = None
        watch.collect(self.github, self.path / "input.json", watch.timestamp(UNTIL))
        self.github.initialize.assert_not_called()

    @patch.object(watch, "collect_activity", return_value={"large": "x" * watch.MAX_INPUT_BYTES})
    def test_large_input_fails_without_advancing(self, activity):
        with self.assertRaisesRegex(watch.WatchError, "input limit"):
            watch.collect(self.github, self.path / "input.json", watch.timestamp(UNTIL))
        self.github.save.assert_not_called()

    def test_output_validation_and_mentions(self):
        text = watch.digest_message(output(f"[Source]({SOURCE}) @channel"), document())
        self.assertIn("@\u200bchannel", text)
        self.assertNotIn("@channel", text)
        for message in ("", " " * 10, "x" * 10001, "@" * 5001, "https://evil.example",
                        f"![image]({SOURCE})", "<b>html</b>"):
            with self.subTest(message=message[:30]), self.assertRaises(watch.WatchError):
                watch.digest_message(output(message), document())
        watch.digest_message(output("x" * 10000), document())
        for items in ([], output()["items"] * 2):
            with self.assertRaises(watch.WatchError):
                watch.digest_message({"items": items}, document())

    @patch.object(watch, "post_mattermost")
    def test_delivery_precedes_checkpoint_save(self, post):
        calls = MagicMock()
        calls.attach_mock(post, "post")
        calls.attach_mock(self.github.save, "save")
        watch.deliver(self.github, self.path / "input.json")
        self.assertEqual([call[0] for call in calls.mock_calls], ["post", "save"])
        self.github.save.assert_called_once_with(UNTIL, "checkpoint-sha", "a" * 40)

    @patch.object(watch, "post_mattermost", side_effect=watch.WatchError("HTTP 500"))
    def test_failed_delivery_does_not_advance_checkpoint(self, post):
        with self.assertRaises(watch.WatchError):
            watch.deliver(self.github, self.path / "input.json")
        self.github.save.assert_not_called()

    @patch.object(watch, "post_mattermost")
    def test_stale_checkpoint_blocks_delivery(self, post):
        self.github.state.return_value = state(sha="new-sha")
        with self.assertRaisesRegex(watch.WatchError, "Checkpoint changed"):
            watch.deliver(self.github, self.path / "input.json")
        post.assert_not_called()
        self.github.save.assert_not_called()

    @patch.object(watch, "post_mattermost")
    def test_checkpoint_save_failure_is_reported_after_delivery(self, post):
        self.github.save.side_effect = watch.WatchError("State write failed")
        with self.assertRaisesRegex(watch.WatchError, "State write failed"):
            watch.deliver(self.github, self.path / "input.json")
        post.assert_called_once()

    @patch.object(watch, "post_mattermost")
    def test_dry_and_staged_delivery_have_no_side_effects(self, post):
        for dry_run, staged in ((True, "false"), (False, "true")):
            os.environ["GH_AW_SAFE_OUTPUTS_STAGED"] = staged
            (self.path / "input.json").write_text(json.dumps(document(dry_run)))
            watch.deliver(self.github, self.path / "input.json")
        post.assert_not_called()
        self.github.state.assert_not_called()
        self.github.save.assert_not_called()
        self.assertIn("No significant news.", (self.path / "summary.md").read_text())

    @patch.object(watch, "build_opener")
    def test_mattermost_acknowledgment_and_safe_errors(self, build_opener):
        opener = build_opener.return_value
        response = opener.open.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b"ok"
        watch.post_mattermost("Digest")
        request = opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data), {"text": "Digest"})
        response.read.return_value = b"unexpected"
        with self.assertRaises(watch.WatchError):
            watch.post_mattermost("Digest")
        for error in (
            HTTPError(os.environ["MATTERMOST_WEBHOOK_URL"], 302, "secret", {}, None),
            URLError("secret"),
            TimeoutError("secret"),
        ):
            opener.open.side_effect = error
            with self.assertRaises(watch.WatchError) as raised:
                watch.post_mattermost("Digest")
            self.assertNotIn("secret", str(raised.exception))

    @patch.object(watch, "build_opener")
    def test_webhook_requires_https(self, build_opener):
        os.environ["MATTERMOST_WEBHOOK_URL"] = "http://chat.example/hooks/secret"
        with self.assertRaises(watch.WatchError):
            watch.post_mattermost("Digest")
        build_opener.assert_not_called()

    def test_checkpoint_keeps_freeipa_snapshot(self):
        github = watch.GitHub()
        github.api = MagicMock(return_value={"content": {"sha": "new-sha"}})
        github.save(UNTIL, "old-sha", "a" * 40)
        saved = github.api.call_args.args[2]
        self.assertEqual(saved["branch"], watch.STATE_BRANCH)
        self.assertEqual(saved["sha"], "old-sha")
        self.assertEqual(json.loads(base64.b64decode(saved["content"])), {
            "since": UNTIL, "freeipa_head": "a" * 40,
        })


class FreeIPATests(unittest.TestCase):
    @patch.object(watch, "public_get")
    def test_codeberg_pagination_does_not_assume_page_size(self, get):
        get.side_effect = [b'[{"number": 1}]', b'[{"number": 2}]', b'[]']
        self.assertEqual(len(list(watch.codeberg_pages("issues", state="all"))), 2)
        self.assertIn("page=3", get.call_args.args[0])
        self.assertTrue(all(
            call.args[0].startswith("https://codeberg.org/api/v1/repos/freeipa/freeipa/")
            for call in get.call_args_list
        ))

    @patch.object(watch, "freeipa_commits", return_value=([], "a" * 40))
    @patch.object(watch, "public_get", return_value=b"<h1>Release notes</h1>")
    @patch.object(watch, "codeberg_pages")
    def test_codeberg_activity_and_official_release_notes(self, pages, get, commits):
        issue_url = f"{watch.FREEIPA_URL}/issues/7"

        def responses(endpoint, **params):
            if endpoint == "releases":
                return [[{
                    "html_url": f"{watch.FREEIPA_URL}/releases/tag/release-4-13-4",
                    "name": "4.13.4", "draft": False, "published_at": UNTIL,
                    "body": "https://www.freeipa.org/release-notes/4-13-4.html",
                }]]
            if endpoint == "issues":
                return [[{
                    "html_url": issue_url, "number": 7, "title": "Bug",
                    "body": "Details", "updated_at": UNTIL, "labels": [],
                    "pull_request": None,
                }]]
            if endpoint == "issues/comments":
                return [[{
                    "issue_url": issue_url, "html_url": f"{issue_url}#issuecomment-1",
                    "body": "Updated", "created_at": SINCE, "updated_at": UNTIL,
                }]]
            self.fail(endpoint)

        pages.side_effect = responses
        activity, head = watch.collect_freeipa(watch.timestamp(SINCE), watch.timestamp(UNTIL), "b" * 40)
        self.assertEqual(head, "a" * 40)
        self.assertEqual(activity["issues"][0]["comments"][0]["body"], "Updated")
        self.assertEqual(activity["releases"][0]["release_notes"][0]["body"], "<h1>Release notes</h1>")
        get.assert_called_once_with("https://www.freeipa.org/release-notes/4-13-4.html")
        self.assertEqual(commits.call_args.args[1], "b" * 40)

    def test_commit_ranges_capture_old_dates_and_no_new_commits(self):
        with tempfile.TemporaryDirectory() as directory:
            repository = Path(directory) / "source"
            repository.mkdir()

            def git(*args, date=None):
                environment = os.environ.copy()
                if date:
                    environment.update(GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
                return subprocess.run(
                    ["git", "--no-pager", "-C", str(repository), *args],
                    env=environment, capture_output=True, text=True, check=True,
                ).stdout.strip()

            git("init", "--initial-branch=main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            git("commit", "--allow-empty", "-m", "Baseline", date=SINCE)
            baseline = git("rev-parse", "HEAD")
            git("commit", "--allow-empty", "-m", "Integrated old patch", date="2026-01-01T00:00:00Z")
            old_patch = git("rev-parse", "HEAD")
            git("commit", "--allow-empty", "-m", "Recent patch", date=UNTIL)
            head = git("rev-parse", "HEAD")
            run = subprocess.run

            def local_clone(command, **kwargs):
                command = [
                    str(repository) if arg == f"{watch.FREEIPA_URL}.git" else arg
                    for arg in command
                ]
                return run(command, **kwargs)

            with patch.object(watch.subprocess, "run", side_effect=local_clone):
                entries, snapshot = watch.freeipa_commits(watch.timestamp(SINCE), baseline)
                self.assertEqual(snapshot, head)
                self.assertEqual({entry["url"].rsplit("/", 1)[1] for entry in entries}, {old_patch, head})
                entries, snapshot = watch.freeipa_commits(watch.timestamp(SINCE), head)
                self.assertEqual(entries, [])
                entries, snapshot = watch.freeipa_commits(watch.timestamp(SINCE), None)
                self.assertIn(f"{watch.FREEIPA_URL}/commit/{head}", [entry["url"] for entry in entries])
                with self.assertRaises(watch.WatchError):
                    watch.freeipa_commits(watch.timestamp(SINCE), "f" * 40)


if __name__ == "__main__":
    unittest.main()
