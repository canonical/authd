# GNOME Shell release watcher: agent guide

Use this guide when preparing a Salsa merge request from a watcher issue.
Use the [GNOME Shell release checklist](../RELEASE.md#release-the-gnome-shell-authd-integration)
for PPA testing and the release after the patch merge request lands.

- **Checkout:** Reuse the existing GNOME Shell checkout (for example,
  `~/projects/gnome-shell`). Create a topic branch there instead of a new clone
  or worktree.
- **Base:** Compare `ubuntu/noble-authd` with the latest published Noble authd
  PPA source, excluding test uploads, and check open Salsa merge requests
  before choosing a base. If the published packaging is ahead of Salsa, import
  the missing packaging from the published source as a separate commit. If an
  open merge request already has that baseline, or this update needs another
  pending fix, branch from that work instead of duplicating it. Still target
  `ubuntu/noble-authd`, link the dependency in the merge request description,
  and check the diff again after the dependency merges.
- **Merge request:** Cherry-pick the relevant commits from `ubuntu/noble`
  individually, resolve conflicts, and leave out their `debian/changelog`
  changes. Do not generate a changelog entry for the merge request.
- **Patch queue:** From the packaging branch, use `gbp pq import` to turn
  the quilt patches in `debian/patches` into commits on a patch-queue branch.
  If the packaging branch moves, run `gbp pq rebase` from that branch to
  replay the queue on the new base. After editing or rebasing the queue, run
  `gbp pq export` from the patch-queue branch and review the resulting
  `debian/patches` changes before committing them on the packaging branch.
  When backporting a patch, put the upstream commit or merge request URL in
  `Origin:`, not in a bug field. In GNOME Shell packaging, use `Bug-Ubuntu:`
  for Ubuntu bug reports and `Bug-GNOME:` for GNOME bug reports.
- **Test builds:** Use a temporary changelog entry with a `~wip` suffix. Do not
  commit it. Check that the test version sorts after earlier test uploads in
  `authd-dev`.
- **Commit messages:** Explain why the change is needed. Wrap the subject and
  body at 72 characters, except for URLs that cannot be split. Omit
  `Co-authored-by` trailers in GNOME Shell commits. By default, `gbp dch`
  uses only the commit subject as the changelog text. Add `Gbp-Dch: Full`
  to include the body or `Gbp-Dch: Ignore` to skip the commit. List any
  Launchpad bugs fixed at the end of the message on a line of their own:

  ```text
  Title

  Description

  LP: #XXXX
  ```
