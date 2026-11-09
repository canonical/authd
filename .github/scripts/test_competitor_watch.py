import base64
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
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
        self.environment = patch.dict(
            os.environ,
            {
                "GITHUB_REPOSITORY": "canonical/authd-private",
                "GITHUB_RUN_ID": "123",
                "GITHUB_SHA": "base-sha",
                "GH_TOKEN": "test-token",
                "GNOME_GITLAB_TOKEN": "test-gnome-token",
                "DRY_RUN": "false",
                "GH_AW_SAFE_OUTPUTS_STAGED": "false",
                "GH_AW_AGENT_OUTPUT": str(self.path / "agent.json"),
                "GITHUB_STEP_SUMMARY": str(self.path / "summary.md"),
                "MATTERMOST_WEBHOOK_URL": "https://chat.example.com/hooks/secret",
            },
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.github = MagicMock()
        self.freeipa = patch.object(
            watch, "collect_freeipa", return_value=({}, "a" * 40)
        )
        self.freeipa.start()
        self.addCleanup(self.freeipa.stop)
        self.gnome = patch.object(watch, "collect_gnome", return_value={})
        self.gnome.start()
        self.addCleanup(self.gnome.stop)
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
                "number": number,
                "html_url": f"{SOURCE}{number}",
                "title": "Example",
                "body": "Details",
                "updated_at": updated,
                "labels": [],
                **extra,
            }

        def pages(repository, endpoint, **params):
            if endpoint == "releases":
                return [
                    [issue(1, draft=False, published_at=SINCE)],
                    [
                        issue(2, draft=False, published_at=UNTIL),
                        issue(3, draft=True, published_at=UNTIL),
                    ],
                ]
            if endpoint == "pulls":
                return [
                    [issue(4, merged_at=UNTIL), issue(5, merged_at=None)],
                    [issue(6, SINCE, merged_at=SINCE)],
                ]
            if endpoint == "issues":
                return [
                    [issue(7), issue(8, pull_request={}), issue(9, SINCE)],
                    [issue(10)],
                ]
            if endpoint == "issues/comments":
                return [
                    [
                        {
                            "issue_url": "https://api.github.com/repos/SSSD/sssd/issues/7",
                            "html_url": f"{SOURCE}#issuecomment-1",
                            "body": "New comment",
                            "created_at": UNTIL,
                            "updated_at": UNTIL,
                        }
                    ]
                ]
            self.fail(endpoint)

        self.github.pages.side_effect = pages
        result = watch.collect_activity(
            self.github, watch.timestamp(SINCE), watch.timestamp(UNTIL), []
        )
        self.assertEqual(set(result), set(watch.REPOSITORIES))
        for activity in result.values():
            self.assertEqual([item["number"] for item in activity["releases"]], [2])
            self.assertEqual(
                [item["number"] for item in activity["merged_pull_requests"]], [4]
            )
            self.assertEqual([item["number"] for item in activity["issues"]], [7, 10])
            self.assertEqual(
                activity["issues"][0]["comments"][0]["body"], "New comment"
            )

    def test_unavailable_activity_is_skipped_independently(self):
        def pages(repository, endpoint, **params):
            if repository == watch.REPOSITORIES[0] and endpoint == "releases":
                raise watch.FetchError("temporary upstream failure")
            return []

        self.github.pages.side_effect = pages
        skipped = []
        result = watch.collect_activity(
            self.github,
            watch.timestamp(SINCE),
            watch.timestamp(UNTIL),
            skipped,
        )
        self.assertEqual(skipped, [f"{watch.REPOSITORIES[0]} releases"])
        self.assertEqual(result[watch.REPOSITORIES[0]]["releases"], [])
        self.assertEqual(result[watch.REPOSITORIES[0]]["merged_pull_requests"], [])
        self.assertEqual(result[watch.REPOSITORIES[1]]["releases"], [])

    @patch.object(watch, "collect_activity", return_value={})
    def test_first_run_persists_seven_day_baseline(self, activity):
        self.github.state.return_value = None
        self.github.initialize.return_value = "initial-sha"
        watch.collect(self.github, self.path / "input.json", watch.timestamp(UNTIL))
        self.github.initialize.assert_called_once_with(SINCE)
        self.github.save.assert_not_called()
        data = json.loads((self.path / "input.json").read_text())
        self.assertEqual(data["state_sha"], "initial-sha")

    def test_missing_gnome_token_is_reported_as_partial_collection(self):
        os.environ["GNOME_GITLAB_TOKEN"] = ""
        watch.collect(self.github, self.path / "new.json", watch.timestamp(UNTIL))
        data = json.loads((self.path / "new.json").read_text())
        self.assertEqual(data["skipped_activity"], ["GNOME GitLab discussions"])
        self.assertIn("GNOME/gnome-shell (GNOME GitLab)", data["projects"])
        self.github.state.assert_called_once()
        self.github.initialize.assert_not_called()

    @patch.object(watch, "collect_activity", return_value={})
    def test_gnome_failure_does_not_export_partial_digest(self, activity):
        watch.collect_gnome.side_effect = watch.WatchError("GNOME notes unavailable")
        with self.assertRaisesRegex(watch.WatchError, "GNOME notes"):
            watch.collect(self.github, self.path / "new.json", watch.timestamp(UNTIL))
        self.github.save.assert_not_called()
        self.assertFalse((self.path / "new.json").exists())

    @patch.object(watch, "collect_activity", return_value={})
    def test_gnome_sources_are_included_and_can_be_cited(self, activity):
        url = "https://gitlab.gnome.org/Teams/Design/os-mockups/-/work_items/220"
        note_url = f"{url}#note_1"
        watch.collect_gnome.return_value = {
            "Teams/Design/os-mockups (GNOME GitLab)": {
                "issues": [{"url": url, "comments": [{"url": note_url}]}],
            },
        }
        watch.collect(self.github, self.path / "input.json", watch.timestamp(UNTIL))
        data = json.loads((self.path / "input.json").read_text())
        message = watch.digest_message(
            output(f"[Design]({url}): [discussion]({note_url})"), data
        )
        self.assertIn(note_url, message)
        self.assertEqual(
            watch.collect_gnome.call_args.args[1:],
            (
                watch.timestamp(SINCE),
                watch.timestamp(UNTIL),
                [],
            ),
        )

    @patch.object(
        watch, "collect_activity", side_effect=watch.WatchError("API failure")
    )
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
        self.assertEqual(
            activity.call_args.args[1], datetime(2026, 1, 1, tzinfo=timezone.utc)
        )
        self.github.save.assert_not_called()

    @patch.object(watch, "collect_activity", return_value={})
    def test_first_dry_run_does_not_create_state(self, activity):
        os.environ["DRY_RUN"] = "true"
        self.github.state.return_value = None
        watch.collect(self.github, self.path / "input.json", watch.timestamp(UNTIL))
        self.github.initialize.assert_not_called()

    @patch.object(
        watch, "collect_activity", return_value={"large": "x" * watch.MAX_INPUT_BYTES}
    )
    def test_large_input_fails_without_advancing(self, activity):
        with self.assertRaisesRegex(watch.WatchError, "input limit"):
            watch.collect(self.github, self.path / "input.json", watch.timestamp(UNTIL))
        self.github.save.assert_not_called()

    def test_output_validation_and_mentions(self):
        text = watch.digest_message(output(f"[Source]({SOURCE}) @channel"), document())
        self.assertIn("@\u200bchannel", text)
        self.assertNotIn("@channel", text)
        for message in (
            "",
            " " * 10,
            "x" * 10001,
            "@" * 5001,
            "https://evil.example",
            "[FreeIPA](codeberg.org/redacted)",
            "[FreeIPA]((codeberg.org/redacted)",
            f"![image]({SOURCE})",
            "<b>html</b>",
        ):
            with (
                self.subTest(message=message[:30]),
                self.assertRaises(watch.WatchError),
            ):
                watch.digest_message(output(message), document())
        watch.digest_message(output("x" * 10000), document())
        for items in ([], output()["items"] * 2):
            with self.assertRaises(watch.WatchError):
                watch.digest_message({"items": items}, document())

    def test_digest_header_uses_a_human_readable_window(self):
        message = watch.digest_message(output(), document())

        self.assertIn("### Upstream and competitor digest", message)
        self.assertIn(
            "Reporting period: September 21, 2026 at 09:00 UTC to "
            "September 28, 2026 at 09:00 UTC",
            message,
        )
        self.assertNotIn("FreeIPA code:", message)
        self.assertNotIn("integrated commits through", message)

    def test_markdown_links_match_collected_source_urls(self):
        codeberg = "https://codeberg.org/freeipa/freeipa/commit/fce8d79844b7b2ec85dc30428001e334c4747932"
        gitlab = "https://gitlab.gnome.org/GNOME/gnome-shell/-/work_items/9448"
        upstream_document = document()
        upstream_document["projects"].update(
            {
                "freeipa/freeipa (Codeberg)": {
                    "integrated_commits": [{"url": codeberg}]
                },
                "GNOME/gnome-shell (GNOME GitLab)": {"issues": [{"url": gitlab}]},
            }
        )

        message = watch.digest_message(
            output(f"[FreeIPA commit]({codeberg}) [GNOME issue]({gitlab})"),
            upstream_document,
        )
        self.assertIn(codeberg, message)
        self.assertIn(gitlab, message)

        for link in (
            "[FreeIPA](https://codeberg.org/redacted)",
            "[GNOME](https://gitlab.gnome.org/redacted)",
            "[FreeIPA](codeberg.org/redacted)",
            "[GNOME]((gitlab.gnome.org/redacted)",
        ):
            with self.subTest(link=link), self.assertRaises(watch.WatchError):
                watch.digest_message(output(link), upstream_document)

    def test_watched_gnome_items_can_be_cited_without_activity(self):
        message = watch.digest_message(
            output(
                " ".join(f"[Watched item]({url})" for url in watch.GNOME_WATCHED_URLS)
            ),
            document(),
        )

        for url in watch.GNOME_WATCHED_URLS:
            self.assertIn(url, message)

    def test_release_notes_can_supply_same_repository_pr_citations(self):
        for project in watch.REPOSITORIES:
            with self.subTest(project=project):
                pr = f"https://github.com/{project}/pull/9403"
                release_document = document()
                release_document["projects"][project] = {
                    "releases": [
                        {
                            "url": f"https://github.com/{project}/releases/tag/2.14.0-beta2",
                            "body": f"* Packaging fix by @contributor in {pr}\n",
                        }
                    ]
                }

                message = watch.digest_message(
                    output(f"Release packaging fix ([PR]({pr}))."), release_document
                )
                self.assertIn(f"[PR]({pr})", message)

    def test_release_note_citations_do_not_allow_unrelated_links(self):
        pr = "https://github.com/SSSD/sssd/pull/9403"
        unrelated = (
            f"{pr}#discussion",
            "https://github.com/SSSD/sssd/issues/9403",
            "https://github.com/other/project/pull/9403",
            "https://evil.example/secret",
        )
        cases = [(pr, f"{pr}0"), (f"{pr}0", pr)]
        cases.extend((body, url) for url in unrelated for body in (pr, url))
        for body, url in cases:
            with self.subTest(url=url, body=body):
                release_document = document()
                release_document["projects"]["SSSD/sssd"]["releases"] = [
                    {
                        "url": "https://github.com/SSSD/sssd/releases/tag/2.14.0-beta2",
                        "body": body,
                    }
                ]
                with self.assertRaisesRegex(
                    watch.WatchError, "not in the collected sources"
                ):
                    watch.digest_message(output(f"[Link]({url})"), release_document)

        for kind in ("issues", "merged_pull_requests"):
            with self.subTest(kind=kind):
                issue_document = document()
                issue_document["projects"]["SSSD/sssd"][kind] = [
                    {"url": SOURCE, "body": pr}
                ]
                with self.assertRaisesRegex(
                    watch.WatchError, "not in the collected sources"
                ):
                    watch.digest_message(output(f"[PR]({pr})"), issue_document)

    def test_freeipa_github_issue_links_restore_collected_codeberg_urls(self):
        codeberg = f"{watch.FREEIPA_URL}/issues/10033"
        github = "https://github.com/freeipa/freeipa/issues/10033"
        upstream_document = document()
        upstream_document["projects"]["freeipa/freeipa (Codeberg)"] = {
            "issues": [{"url": codeberg}]
        }

        message = watch.digest_message(
            output(f"See also [#10033]({github})."),
            upstream_document,
        )
        self.assertIn(f"[#10033]({codeberg})", message)
        self.assertNotIn(github, message)

        for url in (
            "https://github.com/freeipa/freeipa/issues/10034",
            "https://github.com/freeipa/freeipa/issues/100330",
            f"{github}#issuecomment-1",
            "https://github.com/freeipa/freeipa/pull/10033",
            "https://github.com/other/freeipa/issues/10033",
        ):
            with (
                self.subTest(url=url),
                self.assertRaisesRegex(
                    watch.WatchError,
                    "not in the collected sources",
                ),
            ):
                watch.digest_message(output(f"[Issue]({url})"), upstream_document)

    def test_short_freeipa_commit_links_expand_only_when_unambiguous(self):
        suffix_sha = "483da17cdd33c67c6f90de447aa6adecba51530c"
        prefix_sha = "deadbeef" + "0" * 32
        suffix_url = f"{watch.FREEIPA_URL}/commit/{suffix_sha}"
        prefix_url = f"{watch.FREEIPA_URL}/commit/{prefix_sha}"
        upstream_document = document()
        upstream_document["projects"]["freeipa/freeipa (Codeberg)"] = {
            "integrated_commits": [{"url": suffix_url}, {"url": prefix_url}]
        }

        message = watch.digest_message(
            output(
                f"[Suffix]({watch.FREEIPA_URL}/commit/ba51530c) "
                f"[Prefix]({watch.FREEIPA_URL}/commit/deadbeef)"
            ),
            upstream_document,
        )
        self.assertIn(f"[Suffix]({suffix_url})", message)
        self.assertIn(f"[Prefix]({prefix_url})", message)

        ambiguous_document = document()
        ambiguous_document["projects"]["freeipa/freeipa (Codeberg)"] = {
            "integrated_commits": [
                {"url": f"{watch.FREEIPA_URL}/commit/{'1' * 32}ba51530c"},
                {"url": f"{watch.FREEIPA_URL}/commit/{'2' * 32}ba51530c"},
            ]
        }
        with self.assertRaisesRegex(watch.WatchError, "not in the collected sources"):
            watch.digest_message(
                output(f"[Ambiguous]({watch.FREEIPA_URL}/commit/ba51530c)"),
                ambiguous_document,
            )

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
    def test_partial_delivery_preserves_checkpoint_for_retry(self, post):
        partial = document()
        partial["freeipa_head"] = None
        partial["skipped_activity"] = ["FreeIPA integrated commits"]
        (self.path / "input.json").write_text(json.dumps(partial))

        message = watch.digest_message(output(), partial)
        self.assertIn("Partial collection", message)
        self.assertNotIn("FreeIPA code:", message)
        watch.deliver(self.github, self.path / "input.json")

        post.assert_called_once()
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
        self.assertEqual(
            json.loads(base64.b64decode(saved["content"])),
            {
                "since": UNTIL,
                "freeipa_head": "a" * 40,
            },
        )


class GNOMETests(unittest.TestCase):
    def item(self, iid, updated=UNTIL, **extra):
        return {
            "iid": iid,
            "web_url": f"https://gitlab.gnome.org/GNOME/gnome-shell/-/merge_requests/{iid}",
            "title": "Draft: Implement embedded webview",
            "description": "Login flow",
            "labels": [],
            "state": "opened",
            "created_at": SINCE,
            "updated_at": updated,
            "draft": True,
            "sha": "head",
            **extra,
        }

    def note(self, identifier, updated=UNTIL, **extra):
        return {
            "id": identifier,
            "body": "Review",
            "created_at": SINCE,
            "updated_at": updated,
            "system": False,
            **extra,
        }

    def test_missing_token_fails_explicitly(self):
        with patch.dict(os.environ, {"GNOME_GITLAB_TOKEN": ""}):
            with self.assertRaisesRegex(watch.WatchError, "GNOME_GITLAB_TOKEN"):
                watch.GNOME()

    @patch.object(
        watch, "public_get", side_effect=[b'[{"iid":1}]', b'[{"iid":2}]', b"[]"]
    )
    def test_api_auth_and_pagination(self, get):
        with patch.dict(os.environ, {"GNOME_GITLAB_TOKEN": "secret"}):
            gitlab = watch.GNOME()
        self.assertEqual(
            len(list(gitlab.pages("Teams/Design/os-mockups", "issues"))), 2
        )
        for call in get.call_args_list:
            self.assertTrue(
                call.args[0].startswith(
                    "https://gitlab.gnome.org/api/v4/projects/Teams%2FDesign%2Fos-mockups/issues?"
                )
            )
            self.assertEqual(call.kwargs["headers"], {"PRIVATE-TOKEN": "secret"})
            self.assertNotIn("secret", call.args[0])
        self.assertIn("page=3", get.call_args.args[0])

    def test_discussion_activity_and_watched_items(self):
        gitlab = MagicMock()
        gitlab.api.side_effect = lambda project, endpoint: self.item(
            int(endpoint.rsplit("/", 1)[1]), SINCE
        )

        def pages(project, endpoint, **params):
            if endpoint == "issues":
                return []
            if endpoint == "merge_requests":
                return [[self.item(10)], [self.item(11, "2026-09-29T09:00:00Z")]]
            if endpoint == "merge_requests/10/notes":
                return [[self.note(1, system=True)], [self.note(2)]]
            if endpoint == "merge_requests/11/notes":
                return [[self.note(3, "2026-09-29T09:00:00Z"), self.note(4, SINCE)]]
            if endpoint.endswith("/220/notes"):
                return [[self.note(5, internal=True), self.note(6)]]
            if endpoint.endswith("/4033/notes"):
                return [[self.note(7)]]
            self.fail(endpoint)

        gitlab.pages.side_effect = pages
        result = watch.collect_gnome(
            gitlab, watch.timestamp(SINCE), watch.timestamp(UNTIL), []
        )
        self.assertEqual(
            set(result),
            {f"{project} (GNOME GitLab)" for project in watch.GNOME_PROJECTS},
        )
        shell = result["GNOME/gnome-shell (GNOME GitLab)"]["merge_requests"]
        self.assertEqual([entry["number"] for entry in shell], [10, 4033])
        self.assertTrue(shell[0]["draft"])
        self.assertEqual(len(shell[0]["comments"]), 2)
        self.assertTrue(shell[0]["comments"][0]["system"])
        self.assertTrue(shell[1]["watched"])
        self.assertFalse(shell[1]["updated_in_window"])
        design = result["Teams/Design/os-mockups (GNOME GitLab)"]["issues"][0]
        self.assertEqual(len(design["comments"]), 1)
        self.assertTrue(design["comments"][0]["url"].endswith("#note_6"))
        self.assertEqual(design["comments"][0]["created_at"], SINCE)
        self.assertEqual(design["comments"][0]["updated_at"], UNTIL)
        for call in gitlab.pages.call_args_list:
            if call.args[1] in ("issues", "merge_requests"):
                self.assertEqual(call.kwargs["state"], "all")
                self.assertEqual(call.kwargs["updated_after"], SINCE)

    def test_unchanged_watched_items_are_not_news(self):
        gitlab = MagicMock()
        gitlab.pages.return_value = []
        gitlab.api.side_effect = lambda project, endpoint: self.item(
            int(endpoint.rsplit("/", 1)[1]), SINCE
        )
        result = watch.collect_gnome(
            gitlab, watch.timestamp(SINCE), watch.timestamp(UNTIL), []
        )
        self.assertTrue(
            all(
                not entries
                for activity in result.values()
                for entries in activity.values()
            )
        )
        self.assertEqual(gitlab.api.call_count, 2)

    def test_watched_item_already_in_list_is_not_duplicated(self):
        gitlab = MagicMock()

        def pages(project, endpoint, **params):
            if project == "GNOME/gnome-shell" and endpoint == "merge_requests":
                return [[self.item(4033)]]
            return []

        gitlab.pages.side_effect = pages
        gitlab.api.return_value = self.item(220, SINCE)
        result = watch.collect_gnome(
            gitlab, watch.timestamp(SINCE), watch.timestamp(UNTIL), []
        )
        self.assertEqual(
            len(result["GNOME/gnome-shell (GNOME GitLab)"]["merge_requests"]), 1
        )
        gitlab.api.assert_called_once_with("Teams/Design/os-mockups", "issues/220")

    def test_failed_note_fetch_skips_activity_group(self):
        gitlab = MagicMock()
        gitlab.pages.side_effect = lambda project, endpoint, **kwargs: (
            [] if endpoint in ("issues", "merge_requests") else self.fail_read()
        )
        gitlab.api.return_value = self.item(4033)
        skipped = []
        result = watch.collect_gnome(
            gitlab, watch.timestamp(SINCE), watch.timestamp(UNTIL), skipped
        )
        self.assertEqual(
            skipped,
            [
                "GNOME GitLab GNOME/gnome-shell merge requests",
                "GNOME GitLab Teams/Design/os-mockups issues",
            ],
        )
        self.assertTrue(
            all(
                not entries
                for activity in result.values()
                for entries in activity.values()
            )
        )

    def fail_read(self):
        raise watch.FetchError("HTTP 401")

    def test_confidential_item_is_not_exported(self):
        gitlab = MagicMock()
        gitlab.pages.return_value = [[self.item(10, confidential=True)]]
        with self.assertRaisesRegex(watch.WatchError, "confidential"):
            watch.collect_gnome(
                gitlab, watch.timestamp(SINCE), watch.timestamp(UNTIL), []
            )


class FreeIPATests(unittest.TestCase):
    @patch.object(watch, "public_get")
    def test_codeberg_pagination_does_not_assume_page_size(self, get):
        get.side_effect = [b'[{"number": 1}]', b'[{"number": 2}]', b"[]"]
        self.assertEqual(len(list(watch.codeberg_pages("issues", state="all"))), 2)
        self.assertIn("page=3", get.call_args.args[0])
        self.assertTrue(
            all(
                call.args[0].startswith(
                    "https://codeberg.org/api/v1/repos/freeipa/freeipa/"
                )
                for call in get.call_args_list
            )
        )

    @patch.object(watch, "freeipa_commits", return_value=([], "a" * 40))
    @patch.object(watch, "public_get", return_value=b"<h1>Release notes</h1>")
    @patch.object(watch, "codeberg_pages")
    def test_codeberg_activity_and_official_release_notes(self, pages, get, commits):
        issue_url = f"{watch.FREEIPA_URL}/issues/7"

        def responses(endpoint, **params):
            if endpoint == "releases":
                return [
                    [
                        {
                            "html_url": f"{watch.FREEIPA_URL}/releases/tag/release-4-13-4",
                            "name": "4.13.4",
                            "draft": False,
                            "published_at": UNTIL,
                            "body": "https://www.freeipa.org/release-notes/4-13-4.html",
                        }
                    ]
                ]
            if endpoint == "issues":
                return [
                    [
                        {
                            "html_url": issue_url,
                            "number": 7,
                            "title": "Bug",
                            "body": "Details",
                            "updated_at": UNTIL,
                            "labels": [],
                            "pull_request": None,
                        }
                    ]
                ]
            if endpoint == "issues/comments":
                return [
                    [
                        {
                            "issue_url": issue_url,
                            "html_url": f"{issue_url}#issuecomment-1",
                            "body": "Updated",
                            "created_at": SINCE,
                            "updated_at": UNTIL,
                        }
                    ]
                ]
            self.fail(endpoint)

        pages.side_effect = responses
        activity, head = watch.collect_freeipa(
            watch.timestamp(SINCE), watch.timestamp(UNTIL), "b" * 40, []
        )
        self.assertEqual(head, "a" * 40)
        self.assertEqual(activity["issues"][0]["comments"][0]["body"], "Updated")
        self.assertEqual(
            activity["releases"][0]["release_notes"][0]["body"],
            "<h1>Release notes</h1>",
        )
        get.assert_called_once_with("https://www.freeipa.org/release-notes/4-13-4.html")
        self.assertEqual(commits.call_args.args[1], "b" * 40)

    @patch.object(
        watch,
        "freeipa_commits",
        side_effect=watch.FetchError("Codeberg returned HTTP 504"),
    )
    @patch.object(watch, "codeberg_pages", return_value=iter(()))
    def test_unavailable_freeipa_commits_are_skipped_with_old_head(
        self, pages, commits
    ):
        previous_head = "b" * 40
        skipped = []
        activity, head = watch.collect_freeipa(
            watch.timestamp(SINCE),
            watch.timestamp(UNTIL),
            previous_head,
            skipped,
        )
        self.assertEqual(activity["integrated_commits"], [])
        self.assertEqual(head, previous_head)
        self.assertEqual(skipped, ["FreeIPA integrated commits"])

    def test_failed_freeipa_clone_is_a_fetch_error(self):
        result = subprocess.CompletedProcess(
            args=["git", "clone"],
            returncode=128,
            stdout="",
            stderr="The requested URL returned error: 504",
        )
        with patch.object(watch.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(watch.FetchError, "504"):
                watch.freeipa_commits(watch.timestamp(SINCE), None)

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
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()

            git("init", "--initial-branch=main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            git("commit", "--allow-empty", "-m", "Baseline", date=SINCE)
            baseline = git("rev-parse", "HEAD")
            git(
                "commit",
                "--allow-empty",
                "-m",
                "Integrated old patch",
                date="2026-01-01T00:00:00Z",
            )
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
                entries, snapshot = watch.freeipa_commits(
                    watch.timestamp(SINCE), baseline
                )
                self.assertEqual(snapshot, head)
                self.assertEqual(
                    {entry["url"].rsplit("/", 1)[1] for entry in entries},
                    {old_patch, head},
                )
                entries, snapshot = watch.freeipa_commits(watch.timestamp(SINCE), head)
                self.assertEqual(entries, [])
                entries, snapshot = watch.freeipa_commits(watch.timestamp(SINCE), None)
                self.assertIn(
                    f"{watch.FREEIPA_URL}/commit/{head}",
                    [entry["url"] for entry in entries],
                )
                with self.assertRaises(watch.WatchError):
                    watch.freeipa_commits(watch.timestamp(SINCE), "f" * 40)


if __name__ == "__main__":
    unittest.main()
