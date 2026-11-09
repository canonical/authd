#!/usr/bin/env python3
"""Collect public competitor activity and deliver a checkpointed digest."""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPOSITORIES = ("himmelblau-idm/himmelblau", "SSSD/sssd")
FREEIPA_URL = "https://codeberg.org/freeipa/freeipa"
GNOME_PROJECTS = {
    "GNOME/gnome-shell": {"issues": (), "merge_requests": (4033,)},
    "Teams/Design/os-mockups": {"issues": (220,), "merge_requests": ()},
}
GNOME_WATCHED_URLS = (
    "https://gitlab.gnome.org/GNOME/gnome-shell/-/merge_requests/4033",
    "https://gitlab.gnome.org/Teams/Design/os-mockups/-/work_items/220",
)
STATE_BRANCH = "automation/competitor-watch-state"
STATE_PATH = "competitor-watch-state.json"
MAX_INPUT_BYTES = 2_000_000


class WatchError(Exception):
    """An error that can be logged without disclosing credentials."""


class FetchError(WatchError):
    """A source activity could not be fetched."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise WatchError("Checkpoint timestamp must have a timezone")
    return parsed.astimezone(timezone.utc)


def iso(value):
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def human_timestamp(value):
    value = timestamp(value)
    return f"{value:%B} {value.day}, {value.year} at {value:%H:%M} UTC"


class GitHub:
    def __init__(self):
        self.repository = os.environ["GITHUB_REPOSITORY"]
        self.token = os.environ["GH_TOKEN"]
        self.opener = build_opener(NoRedirect)

    def api(self, path, method="GET", data=None, missing_ok=False):
        request = Request(
            f"https://api.github.com/repos/{path}",
            method=method,
            data=json.dumps(data).encode() if data is not None else None,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
        )
        try:
            with self.opener.open(request, timeout=60) as response:
                return json.load(response)
        except HTTPError as error:
            error.close()
            if error.code == 404 and missing_ok:
                return None
            raise FetchError(
                f"GitHub request failed (HTTP {error.code}): {method} {path}"
            ) from None
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            raise FetchError(f"GitHub request failed: {method} {path}") from None

    def pages(self, repository, endpoint, **params):
        page = 1
        while True:
            query = urlencode({**params, "per_page": 100, "page": page})
            items = self.api(f"{repository}/{endpoint}?{query}")
            if not isinstance(items, list):
                raise FetchError("Expected a GitHub list response")
            yield items
            if len(items) < 100:
                return
            page += 1

    def state(self):
        return self.api(
            f"{self.repository}/contents/{STATE_PATH}?{urlencode({'ref': STATE_BRANCH})}",
            missing_ok=True,
        )

    def save(self, cursor, sha=None, freeipa_head=None):
        checkpoint = {"since": cursor}
        if freeipa_head is not None:
            checkpoint["freeipa_head"] = freeipa_head
        data = {
            "message": f"Record competitor digest checkpoint at {cursor}",
            "branch": STATE_BRANCH,
            "content": base64.b64encode(json.dumps(checkpoint).encode()).decode(),
        }
        if sha is not None:
            data["sha"] = sha
        result = self.api(f"{self.repository}/contents/{STATE_PATH}", "PUT", data)
        return result["content"]["sha"]

    def initialize(self, since):
        branch = self.api(
            f"{self.repository}/git/ref/heads/{STATE_BRANCH}", missing_ok=True
        )
        if branch is not None:
            raise WatchError(
                "State branch exists but its checkpoint is missing; restore it before running"
            )
        self.api(
            f"{self.repository}/git/refs",
            "POST",
            {"ref": f"refs/heads/{STATE_BRANCH}", "sha": os.environ["GITHUB_SHA"]},
        )
        return self.save(since)


def state_data(state):
    return json.loads(base64.b64decode(state["content"], validate=False))


def within(value, since, until):
    return value is not None and since < timestamp(value) <= until


def summarize(item, kind):
    fields = {
        "url": item["html_url"],
        "title": item.get("title", item.get("name")),
        "body": item.get("body") or "",
    }
    for key in (
        "number",
        "state",
        "created_at",
        "updated_at",
        "published_at",
        "merged_at",
        "tag_name",
        "prerelease",
    ):
        if key in item:
            fields[key] = item[key]
    if kind == "issue":
        fields["labels"] = [label["name"] for label in item["labels"]]
    return fields


def record_skip(skipped, activity, error=None):
    if activity in skipped:
        return
    skipped.append(activity)
    if error is None:
        print(f"Skipping unavailable activity: {activity}", file=sys.stderr)
    else:
        print(f"Skipping {activity}: {error}", file=sys.stderr)


def collect_or_skip(skipped, activity, fetch):
    try:
        return fetch()
    except (FetchError, UnicodeDecodeError) as error:
        record_skip(skipped, activity, error)
        return []


def collect_github_releases(github, repository, since, until):
    releases = []
    for page in github.pages(repository, "releases"):
        for release in page:
            if not release["draft"] and within(release["published_at"], since, until):
                releases.append(summarize(release, "release"))
    return releases


def collect_github_merged_pull_requests(github, repository, since, until):
    pulls = []
    for page in github.pages(
        repository, "pulls", state="closed", sort="updated", direction="desc"
    ):
        for pull in page:
            if within(pull["merged_at"], since, until):
                pulls.append(summarize(pull, "pull"))
        if page and timestamp(page[-1]["updated_at"]) <= since:
            break
    return pulls


def collect_github_issues(github, repository, since, until):
    issues = {}
    for page in github.pages(
        repository,
        "issues",
        state="all",
        since=iso(since),
        sort="updated",
        direction="asc",
    ):
        for issue in page:
            if "pull_request" not in issue and within(
                issue["updated_at"], since, until
            ):
                entry = summarize(issue, "issue")
                entry["comments"] = []
                issues[issue["number"]] = entry
    for page in github.pages(
        repository, "issues/comments", since=iso(since), sort="updated", direction="asc"
    ):
        for comment in page:
            number = int(comment["issue_url"].rsplit("/", 1)[1])
            if number in issues and within(comment["updated_at"], since, until):
                issues[number]["comments"].append(
                    {
                        "url": comment["html_url"],
                        "body": comment["body"],
                        "created_at": comment["created_at"],
                        "updated_at": comment["updated_at"],
                    }
                )
    return list(issues.values())


def collect_activity(github, since, until, skipped):
    projects = {}
    for repository in REPOSITORIES:
        activity = {}
        collectors = (
            (
                "releases",
                lambda: collect_github_releases(github, repository, since, until),
            ),
            (
                "merged_pull_requests",
                lambda: collect_github_merged_pull_requests(
                    github, repository, since, until
                ),
            ),
            ("issues", lambda: collect_github_issues(github, repository, since, until)),
        )
        for kind, fetch in collectors:
            activity[kind] = collect_or_skip(
                skipped, f"{repository} {kind.replace('_', ' ')}", fetch
            )
        projects[repository] = activity
    return projects


def public_get(url, headers=None):
    try:
        with build_opener(NoRedirect).open(
            Request(url, headers=headers or {}), timeout=60
        ) as response:
            return response.read()
    except HTTPError as error:
        error.close()
        raise FetchError(
            f"Public source request failed (HTTP {error.code}): {url}"
        ) from None
    except OSError:
        raise FetchError(f"Public source request failed: {url}") from None


class GNOME:
    def __init__(self):
        self.token = os.environ.get("GNOME_GITLAB_TOKEN")
        if not self.token:
            raise FetchError(
                "GNOME_GITLAB_TOKEN with read_api scope is required for GNOME discussions"
            )

    def api(self, project, endpoint, **params):
        url = (
            f"https://gitlab.gnome.org/api/v4/projects/{quote(project, safe='')}/"
            f"{endpoint}?{urlencode(params)}"
        )
        try:
            return json.loads(public_get(url, headers={"PRIVATE-TOKEN": self.token}))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise FetchError("GNOME GitLab returned invalid JSON") from None

    def pages(self, project, endpoint, **params):
        page = 1
        while True:
            items = self.api(project, endpoint, per_page=100, page=page, **params)
            if not isinstance(items, list):
                raise FetchError("Expected a GNOME GitLab list response")
            if not items:
                return
            yield items
            page += 1


def collect_gnome_activity(gitlab, project, kind, pinned, since, until):
    candidates = {}
    for page in gitlab.pages(
        project,
        kind,
        scope="all",
        state="all",
        updated_after=iso(since),
        order_by="updated_at",
        sort="asc",
        **({"confidential": "false"} if kind == "issues" else {}),
    ):
        for item in page:
            candidates[item["iid"]] = item
    # Check notes on watched items even if their parent timestamp did not
    # change (for example, an edit to an older discussion comment).
    for iid in pinned:
        if iid not in candidates:
            candidates[iid] = gitlab.api(project, f"{kind}/{iid}")
    entries = []
    for iid, item in candidates.items():
        if item.get("confidential"):
            raise WatchError(
                "GNOME collection encountered a confidential item; refusing to export it"
            )
        comments = []
        for page in gitlab.pages(
            project,
            f"{kind}/{iid}/notes",
            order_by="updated_at",
            sort="desc",
        ):
            for note in page:
                if note.get("internal") or note.get("confidential"):
                    continue
                if within(note["updated_at"], since, until):
                    comments.append(
                        {
                            "url": f"{item['web_url']}#note_{note['id']}",
                            "body": note["body"],
                            "created_at": note["created_at"],
                            "updated_at": note["updated_at"],
                            "system": note["system"],
                        }
                    )
            if page and timestamp(page[-1]["updated_at"]) <= since:
                break
        updated = within(item["updated_at"], since, until)
        if not updated and not comments:
            continue
        entry = {
            "url": item["web_url"],
            "title": item["title"],
            "body": item["description"] or "",
            "number": iid,
            "labels": item["labels"],
            "state": item["state"],
            "created_at": item["created_at"],
            "updated_at": item["updated_at"],
            "updated_in_window": updated,
            "watched": iid in pinned,
            "comments": comments,
        }
        for key in ("draft", "merged_at", "closed_at", "sha"):
            if key in item:
                entry[key] = item[key]
        entries.append(entry)
    return entries


def collect_gnome(gitlab, since, until, skipped):
    projects = {}
    for project, watched in GNOME_PROJECTS.items():
        activity = {}
        for kind, pinned in watched.items():
            activity[kind] = collect_or_skip(
                skipped,
                f"GNOME GitLab {project} {kind.replace('_', ' ')}",
                lambda: collect_gnome_activity(
                    gitlab, project, kind, pinned, since, until
                ),
            )
        projects[f"{project} (GNOME GitLab)"] = activity
    return projects


def codeberg_pages(endpoint, **params):
    page = 1
    while True:
        # Codeberg may cap page sizes below GitHub's 100.
        query = urlencode({**params, "limit": 50, "page": page})
        try:
            items = json.loads(
                public_get(
                    f"https://codeberg.org/api/v1/repos/freeipa/freeipa/{endpoint}?{query}"
                )
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise FetchError("Codeberg returned invalid JSON") from None
        if not isinstance(items, list):
            raise FetchError("Expected a Codeberg list response")
        if not items:
            return
        yield items
        page += 1


def freeipa_commits(since, previous_head):
    with tempfile.TemporaryDirectory(prefix="competitor-watch-") as directory:
        repository = f"{directory}/freeipa.git"

        def git(*args, fetch=False):
            result = subprocess.run(
                ["git", "--no-pager", *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
            if result.returncode:
                error = f"FreeIPA git operation failed: {result.stderr.strip()}"
                if fetch:
                    raise FetchError(error)
                raise WatchError(error)
            return result.stdout.strip()

        git(
            "clone",
            "--quiet",
            "--bare",
            "--filter=blob:none",
            "--single-branch",
            f"{FREEIPA_URL}.git",
            repository,
            fetch=True,
        )
        head = git("--git-dir", repository, "rev-parse", "HEAD")
        if previous_head:
            if not re.fullmatch(r"[0-9a-f]{40}", previous_head):
                raise WatchError("Invalid FreeIPA commit checkpoint")
            git(
                "--git-dir",
                repository,
                "merge-base",
                "--is-ancestor",
                previous_head,
                head,
            )
            revision = f"{previous_head}..{head}"
            filters = []
        else:
            revision = head
            filters = [f"--since-as-filter={iso(since)}"]
        # After the first run, a commit range catches newly integrated commits
        # even if their author and committer dates precede the last digest.
        result = git(
            "--git-dir",
            repository,
            "log",
            "--format=%H%x00%cI%x00%B%x00",
            *filters,
            revision,
        )
        entries = []
        if result:
            fields = result.rstrip("\x00").split("\x00")
            for index in range(0, len(fields), 3):
                sha, date, body = fields[index : index + 3]
                entries.append(
                    {
                        "url": f"{FREEIPA_URL}/commit/{sha.strip()}",
                        "committed_at": date,
                        "body": body.strip(),
                    }
                )
        return entries, head


def collect_freeipa(since, until, previous_head, skipped):
    activity = {"releases": [], "issues": [], "integrated_commits": []}

    def collect_releases():
        releases = []
        for page in codeberg_pages("releases"):
            for release in page:
                if not release["draft"] and within(
                    release["published_at"], since, until
                ):
                    entry = summarize(release, "release")
                    entry["release_notes"] = []
                    for url in sorted(
                        set(
                            re.findall(
                                r"https://www\.freeipa\.org/release-notes/[0-9-]+\.html",
                                entry["body"],
                            )
                        )
                    ):
                        try:
                            body = public_get(url).decode("utf-8")
                        except (FetchError, UnicodeDecodeError) as error:
                            record_skip(skipped, "FreeIPA release notes", error)
                        else:
                            entry["release_notes"].append({"url": url, "body": body})
                    releases.append(entry)
        return releases

    def collect_issues():
        issues = {}
        for page in codeberg_pages(
            "issues", state="all", type="issues", since=iso(since)
        ):
            for issue in page:
                if within(issue["updated_at"], since, until):
                    entry = summarize(issue, "issue")
                    entry["comments"] = []
                    issues[issue["number"]] = entry
        for page in codeberg_pages("issues/comments", since=iso(since)):
            for comment in page:
                number = int(comment["issue_url"].rsplit("/", 1)[1])
                if number in issues and within(comment["updated_at"], since, until):
                    issues[number]["comments"].append(
                        {
                            "url": comment["html_url"],
                            "body": comment["body"],
                            "created_at": comment["created_at"],
                            "updated_at": comment["updated_at"],
                        }
                    )
        return list(issues.values())

    activity["releases"] = collect_or_skip(
        skipped, "FreeIPA releases", collect_releases
    )
    activity["issues"] = collect_or_skip(skipped, "FreeIPA issues", collect_issues)
    try:
        activity["integrated_commits"], head = freeipa_commits(since, previous_head)
    except FetchError as error:
        record_skip(skipped, "FreeIPA integrated commits", error)
        head = previous_head
    except (OSError, subprocess.TimeoutExpired) as error:
        record_skip(skipped, "FreeIPA integrated commits", error)
        head = previous_head
    return activity, head


def collect(github, output, now=None):
    until = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    dry_run = os.environ.get("DRY_RUN", "true") == "true"
    state = github.state()
    checkpoint = state_data(state) if state else {}
    since = timestamp(checkpoint["since"]) if state else until - timedelta(days=7)
    if since >= until:
        raise WatchError("Checkpoint must precede the current run")
    sha = state["sha"] if state else None
    # Save the initial baseline even if collection or delivery later fails.
    if state is None and not dry_run:
        sha = github.initialize(iso(since))
    skipped = []
    projects = collect_activity(github, since, until, skipped)
    freeipa, head = collect_freeipa(
        since, until, checkpoint.get("freeipa_head"), skipped
    )
    projects["freeipa/freeipa (Codeberg)"] = freeipa
    try:
        gitlab = GNOME()
    except FetchError as error:
        record_skip(skipped, "GNOME GitLab discussions", error)
        for project, watched in GNOME_PROJECTS.items():
            projects[f"{project} (GNOME GitLab)"] = {kind: [] for kind in watched}
    else:
        projects.update(collect_gnome(gitlab, since, until, skipped))
    document = {
        "since": iso(since),
        "until": iso(until),
        "state_sha": sha,
        "dry_run": dry_run,
        "projects": projects,
        "freeipa_head": head,
        "skipped_activity": skipped,
    }
    encoded = json.dumps(document, ensure_ascii=True, indent=2)
    if len(encoded.encode()) > MAX_INPUT_BYTES:
        raise WatchError(
            "Activity exceeds the 2 MB input limit; narrow the backlog in reviewed code, not by skipping it"
        )
    Path(output).write_text(encoded, encoding="utf-8")
    if skipped:
        print(f"Skipped activity that could not be fetched: {', '.join(skipped)}")
    print(f"Collected activity for {document['since']} < time <= {document['until']}")


def normalize_freeipa_links(message, allowed):
    prefix = f"{FREEIPA_URL}/commit/"
    commits = {
        url[len(prefix) :]: url
        for url in allowed
        if url.startswith(prefix) and re.fullmatch(r"[0-9a-f]{40}", url[len(prefix) :])
    }
    pattern = re.compile(re.escape(prefix) + r"([0-9a-fA-F]{7,39})(?![0-9a-fA-F])")

    def expand(match):
        short_sha = match.group(1).lower()
        # Restore a short hash only when the collected sources identify one commit.
        matches = [
            url
            for sha, url in commits.items()
            if sha.startswith(short_sha) or sha.endswith(short_sha)
        ]
        return matches[0] if len(matches) == 1 else match.group(0)

    message = pattern.sub(expand, message)

    def restore_issue(match):
        url = f"{FREEIPA_URL}/issues/{match.group(1)}"
        return url if url in allowed else match.group(0)

    return re.sub(
        r"https://github\.com/freeipa/freeipa/issues/([0-9]+)(?![0-9])",
        restore_issue,
        message,
    )


def digest_message(agent_output, document):
    items = [
        item
        for item in agent_output["items"]
        if item.get("type") == "mattermost_notify"
    ]
    if len(items) != 1:
        raise WatchError("Expected exactly one mattermost_notify output")
    message = items[0].get("message")
    if not isinstance(message, str) or not message.strip() or len(message) > 10000:
        raise WatchError("Digest must contain 1 to 10000 characters")
    if re.search(r"!\[|<[^>]+>", message):
        raise WatchError("Images and HTML are not allowed in the digest")
    url_pattern = r"https?://[^\s<>\"')\]]+"
    allowed = set()
    for project, activity in document["projects"].items():
        for kind, entries in activity.items():
            for entry in entries:
                allowed.add(entry["url"])
                allowed.update(comment["url"] for comment in entry.get("comments", []))
                allowed.update(note["url"] for note in entry.get("release_notes", []))
                if kind == "releases" and project in REPOSITORIES:
                    # Release notes can cite PRs merged before this reporting window.
                    allowed.update(
                        url
                        for url in re.findall(url_pattern, entry.get("body") or "")
                        if re.fullmatch(
                            rf"https://github\.com/{re.escape(project)}/pull/[0-9]+",
                            url,
                        )
                    )
    allowed.update(GNOME_WATCHED_URLS)
    message = normalize_freeipa_links(message, allowed)
    urls = re.findall(url_pattern, message)
    markdown_links = re.findall(r"\]\(([^)\s]*)", message)
    if any(url not in allowed for url in urls + markdown_links):
        raise WatchError("Digest contains a link that was not in the collected sources")
    # Mattermost mentions must not notify users or whole channels.
    message = message.replace("@", "@\u200b")
    if len(message) > 10000:
        raise WatchError("Digest exceeds 10000 characters after disabling mentions")
    skipped = document.get("skipped_activity", [])
    warning = ""
    if skipped:
        warning = (
            f"**Partial collection:** Could not fetch {', '.join(skipped)}. "
            "The report may omit or have incomplete data for these activity groups. "
            "The checkpoint was not advanced to retry them, so this digest may be repeated.\n\n"
        )
    return (
        f"### Upstream and competitor digest\n"
        f"Reporting period: {human_timestamp(document['since'])} to "
        f"{human_timestamp(document['until'])}\n\n"
        f"{warning}"
        f"{message.strip()}\n\n"
        f"_AI-generated analysis; verify linked sources._\n"
        f"[Workflow run](https://github.com/{os.environ['GITHUB_REPOSITORY']}"
        f"/actions/runs/{os.environ['GITHUB_RUN_ID']})"
    )


def post_mattermost(message):
    webhook = os.environ.get("MATTERMOST_WEBHOOK_URL", "")
    url = urlsplit(webhook)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username
        or url.password
        or not url.path.startswith("/hooks/")
    ):
        raise WatchError(
            "MATTERMOST_WEBHOOK_URL must be an HTTPS Mattermost incoming webhook"
        )
    request = Request(
        webhook,
        data=json.dumps({"text": message}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with build_opener(NoRedirect).open(request, timeout=30) as response:
            if response.status != 200 or response.read().strip() != b"ok":
                raise WatchError(
                    "Mattermost did not acknowledge the message; checkpoint unchanged"
                )
    except HTTPError as error:
        error.close()
        raise WatchError(
            f"Mattermost request failed (HTTP {error.code}); checkpoint unchanged"
        ) from None
    except (URLError, TimeoutError):
        raise WatchError(
            "Mattermost delivery is uncertain; checkpoint unchanged, retry may duplicate the message"
        ) from None


def deliver(github, input_path):
    document = json.loads(Path(input_path).read_text(encoding="utf-8"))
    agent_output = json.loads(
        Path(os.environ["GH_AW_AGENT_OUTPUT"]).read_text(encoding="utf-8")
    )
    message = digest_message(agent_output, document)
    if document["dry_run"] or os.environ.get("GH_AW_SAFE_OUTPUTS_STAGED") == "true":
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            status = (
                "Partial dry run" if document.get("skipped_activity") else "Dry run"
            )
            summary.write(
                f"## {status}: no message sent, checkpoint unchanged\n\n{message}\n"
            )
        return
    current = github.state()
    if (
        current is None
        or current["sha"] != document["state_sha"]
        or state_data(current)["since"] != document["since"]
    ):
        raise WatchError("Checkpoint changed during this run; refusing stale delivery")
    if timestamp(document["until"]) <= timestamp(document["since"]):
        raise WatchError("Invalid reporting window")
    post_mattermost(message)
    if document.get("skipped_activity"):
        print(
            "Mattermost accepted the partial digest; checkpoint unchanged so skipped activity can be retried"
        )
        return
    # A failed save may produce a duplicate next time, but must never lose news.
    github.save(document["until"], current["sha"], document["freeipa_head"])
    print("Mattermost accepted the digest and the checkpoint was advanced")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("collect").add_argument("--output", required=True)
    commands.add_parser("deliver").add_argument("--input", required=True)
    args = parser.parse_args()
    try:
        github = GitHub()
        if args.command == "collect":
            collect(github, args.output)
        else:
            deliver(github, args.input)
    except subprocess.TimeoutExpired:
        print(
            "Competitor watch failed: FreeIPA git operation timed out", file=sys.stderr
        )
        return 1
    except (WatchError, KeyError, ValueError, OSError) as error:
        # Network errors are sanitized at the request boundary.
        print(f"Competitor watch failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
