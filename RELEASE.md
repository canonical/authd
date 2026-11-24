# Releasing authd and the brokers

This document describes the process of releasing stable and bugfix releases of
the authd Debian packages and the broker snaps.

## Pre-release

### Contact the support team

We use authd internally, and this means that authd’s releases can have a huge and immediate impact that can potentially lead to a lot of disruption.
Before releasing a new version, we should inform the support team that we have a new version coming, through the `corporate-laptop---operations` channel.

## Bugfix release - brokers

### Prepare release branch

1. Find the latest broker tag:

    ```shell
    git fetch --tags
    LATEST_BROKER_TAG=$(git tag -l 'broker-[0-9]*.[0-9]*.[0-9]*' --sort=-version:refname | head -n1)
    echo "Latest broker tag: $LATEST_BROKER_TAG"
    ```

2. Set the new version for the broker (increase the patch version):

    ```shell
    OLD_VERSION=${LATEST_BROKER_TAG#broker-}
    IFS='.' read -r MAJOR MINOR PATCH <<< "$OLD_VERSION"
    VERSION="$MAJOR.$MINOR.$((PATCH + 1))"
    echo "New version: $VERSION"
    ```

3. Check out a new branch from the latest broker tag:

    ```shell
    git checkout -b "release-brokers-$VERSION" "$LATEST_BROKER_TAG"
    ```

4. Cherry-pick the commits with the bug fixes to the release branch.

5. Create a tag for the new broker version:

    ```shell
    git tag -s "broker-${VERSION}" -m "Release broker version ${VERSION}"
    ```

6. Push the release branch and tag:

    ```shell
    git push --no-verify origin "release-brokers-$VERSION" "broker-${VERSION}"
    ```

7. Open a PR from the release branch to main, using the `e2e-tests` tag to
   trigger e2e-tests. Describe the changes in the PR description.

    ```shell
    gh pr create --base main --head "release-brokers-$VERSION" \
        --label "e2e-tests" \
        --title "Release broker version ${VERSION}"
    ```

### Prepare msentraid release branch

1. Check out the `msentraid` branch:

    ```shell
    git checkout msentraid
    ```

2. Check that there are no unexpected changes compared to the latest msentraid tag:

    ```shell
    LATEST_MSENTRAID_TAG=$(git tag -l 'msentraid-[0-9]*.[0-9]*.[0-9]*' --sort=-version:refname | head -n1)
    git log -p "${LATEST_MSENTRAID_TAG}"..HEAD
    ```

3. Merge the new broker tag into the `msentraid` branch:

    ```shell
    git merge --no-ff "broker-$VERSION"
    ```

4. Prepare the snapcraft.yaml for building this broker variant

    ```shell
    ./snap/scripts/prepare-variant --copy --broker msentraid
    ```

    * If this produced any changes to the snapcraft.yaml, commit them:

        ```shell
        git add snap/snapcraft.yaml
        git commit -m "Copy msentraid variant files for $VERSION"
        ```

5. Try building the snap locally (to reduce the chance that the launchpad build will fail):

    ```shell
    snapcraft pack
    ```

6. Create a tag for the new msentraid broker version:

    ```shell
    git tag -s "msentraid-${VERSION}" -m "Release authd-msentraid version ${VERSION}"
    ```

7. Push the branch and tag:

    ```shell
    git push --no-verify origin msentraid "msentraid-${VERSION}"
    ```

### Prepare google and oidc release branches

Repeat the same steps as for the msentraid release branch, but replace
`msentraid` with `google` and `oidc` respectively:

```shell
(
set -euxo pipefail

VARIANTS=("google" "oidc")
for VARIANT in "${VARIANTS[@]}"; do
    # Check out the branch
    git checkout "$VARIANT"

    # Check that there are no unexpected changes compared to the latest tag
    LATEST_TAG=$(git tag -l "${VARIANT}-[0-9]*.[0-9]*.[0-9]*" --sort=-version:refname | head -n1)
    echo "Latest $VARIANT tag: $LATEST_TAG"
    git log -p "$LATEST_TAG"..HEAD || true

    # Ask the user to confirm that the changes look good before proceeding
    printf "Do the changes for %s look good? (y/n) " "$VARIANT" >&2
    read REPLY < /dev/tty
    if [ "$REPLY" != "${REPLY#[Yy]}" ]; then
        :
    else
        echo "Aborting release process for $VARIANT. Please fix the issues and try again."
        exit 1
    fi

    # Merge the new broker tag into the branch
    git merge --no-ff "broker-$VERSION"

    # Prepare the snapcraft.yaml for building this broker variant
    ./snap/scripts/prepare-variant --copy --broker "$VARIANT"

    # If this produced any changes to the snapcraft.yaml, commit them
    if ! git diff --quiet snap/snapcraft.yaml; then
        git add snap/snapcraft.yaml
        git commit -m "Copy $VARIANT variant files for $VERSION"
    fi

    # Create a tag for the new broker version
    git tag -s "${VARIANT}-${VERSION}" -m "Release authd-${VARIANT} version ${VERSION}"

    # Push the branch and tag
    git push --no-verify origin "$VARIANT" "${VARIANT}-${VERSION}"
done
)
```

### Build and test the snaps

1. Wait for the CI jobs of the release branch PR to complete.

2. Manually trigger import of the git repo:
   * Go to https://code.launchpad.net/~ubuntu-enterprise-desktop/authd/+git/authd
   * Click "Import Now"

3. Wait until the import succeeds.

4. Request builds of the snaps by clicking "Request builds" at the bottom of the following pages.  Don’t fill out any fields, the defaults are fine.
   * https://launchpad.net/~ubuntu-enterprise-desktop/authd/+snap/authd-oidc
   * https://launchpad.net/~ubuntu-enterprise-desktop/authd/+snap/authd-msentraid
   * https://launchpad.net/~ubuntu-enterprise-desktop/authd/+snap/authd-google

5. Wait until the builds succeed.

6. Check that snapcraft.io lists the builds with the correct versions
   * https://dashboard.snapcraft.io/snaps/authd-oidc/
   * https://dashboard.snapcraft.io/snaps/authd-msentraid/
   * https://dashboard.snapcraft.io/snaps/authd-google/

7. Trigger the e2e-test workflow with the candidate build artifacts and wait for
   it to complete successfully. Note: This step might be unnecessary if the
   e2e-tests already succeded for the release branch.

   ```shell
   gh workflow run e2e-tests.yaml --ref main --field broker-snap-channel=candidate
   ```

### Promote snap from candidate to stable channel

1. Go to [https://snapcraft.io/authd-oidc/releases](https://snapcraft.io/authd-oidc/releases)
2. In the "0.x/candidate" row, drag-and-drop all releases to the "0.x/stable" row
   (do NOT use "Promote" to promote to latest/stable, we don't use that track).
3. Click "Save"
4. Repeat the same for:
   1. [https://snapcraft.io/authd-msentraid/releases](https://snapcraft.io/authd-msentraid/releases)
   2. [https://snapcraft.io/authd-google/releases](https://snapcraft.io/authd-google/releases)

### Merge release branch

Merge the release branch to main. This ensures that new releases to the edge
channel have a version greater than the stable release.

```shell
git checkout main
git merge --no-ff "release-brokers-$VERSION"
git push origin main
```

## Bugfix release - deb

Prepare Debian bugfix releases from `origin/stable`.

For an embargoed fix, review the release in `authd-private` and keep builds
and test artifacts private. Send the archive backports in step 9 to the
Ubuntu Security Team privately before disclosure. Push to public repositories
and upload to the public PPAs only at the agreed disclosure time, together
with the advisory.

1. Create a `release-X.Y.Z` branch from `origin/stable` and cherry-pick the fix
   commits. Resolve conflicts against `stable` without pulling unrelated changes
   from `main`.
2. Add a `debian/changelog` entry for `X.Y.Z` with distribution `UNRELEASED`:

    ```shell
    export DEBEMAIL="user@example.com"
    dch -v X.Y.Z -D UNRELEASED "Describe the bug fix"
    git commit -m "Add changelog entry for $(dpkg-parsechangelog -SVersion)" debian/changelog
    ```

3. Run the affected package tests and `scripts/golangci-lint run` locally.
   Push the branch and open a PR against `stable` in the appropriate
   repository. Use the changelog summary in the PR template.
4. Choose the PPA series that will get version `X.Y.Z` without a series
   suffix. If `debian/rules` on the release branch does not support it,
   backport the needed packaging changes and include them in the PR.
   Once the PR is approved, finalize the changelog and tag that commit:

    ```shell
    RELEASE=stonking  # Example: use the PPA series selected above.
    VERSION=$(dpkg-parsechangelog -SVersion)
    debchange -r "" --distribution "$RELEASE" &&
        git commit -m "Upload $VERSION to $RELEASE" debian/changelog &&
        gbp buildpackage --git-debian-branch="release-$VERSION" --git-tag-only --git-ignore-new --git-sign-tags
    ```

5. Build the current branch in a fresh scratch directory. Name the
   clone `authd` so the exclusions in `debian/source/options` apply.

    ```shell
    (
        set -e
        BUILD_BRANCH=$(git branch --show-current)
        PACKAGE_VERSION=$(dpkg-parsechangelog -SVersion)
        BUILD_DIR=$(mktemp -d)
        git clone --branch "$BUILD_BRANCH" . "$BUILD_DIR/authd"
        cd "$BUILD_DIR/authd"
        gbp buildpackage -S --git-debian-branch="$BUILD_BRANCH" --git-ignore-new -d
        printf '%s\n' "$BUILD_DIR/authd_${PACKAGE_VERSION}_source.changes"
    )
    ```

    The build prints the path to its `.changes` file on success. Upload that
    file to `authd-candidate` once the fix is public:

    ```shell
    dput ppa:ubuntu-enterprise-desktop/authd-candidate /path/to/authd_X.Y.Z_source.changes
    ```

6. For each other supported Ubuntu series in the PPA, create
   `release-X.Y.Z-ubuntuXX.YY` from `vX.Y.Z~1`. If the series has a packaging
   branch such as `origin/noble`, branch from it instead and merge `vX.Y.Z~1`.
   Keep the new `X.Y.Z` changelog entry above the series' existing history.
   If the merge stops for conflicts, stage the resolved files and run
   `git merge --continue` before updating the version below.

    On that branch, set the series and version suffix. Build and upload from
    this branch using step 5.

    ```shell
    VERSION=X.Y.Z  # Use the unsuffixed bugfix release version.
    DIST=resolute
    UBUNTU_VERSION=26.04
    debchange --force-bad-version --newversion "${VERSION}~ubuntu${UBUNTU_VERSION}" --distribution "$DIST" "" &&
        git commit -m "Upload $(dpkg-parsechangelog -SVersion) to $DIST" debian/changelog
    ```

7. Wait for the candidate packages to publish. On each target series, start
   with the current stable PPA package in a VM. Upgrade to the candidate
   without purging authd, check the installed version, and test login. Once
   all upgrades pass, copy the packages to the stable PPA with "Rebuild the
   copied sources".
8. From the original checkout, push the finalized release branch and signed
   tag:

    ```shell
    VERSION=X.Y.Z  # Use the unsuffixed bugfix release version.
    git checkout "release-$VERSION" &&
        gbp push --debian-branch="release-$VERSION" origin
    ```

    Merge the PR into `stable` with a merge commit so `stable` contains the
    tagged commit. Push each `release-X.Y.Z-ubuntuXX.YY` branch. If the series
    has a packaging branch such as `noble`, merge the variant into it and
    push that branch too.

    Fetch `stable` and merge it into `main`. The merge favors `main` for
    conflicts and brings in changes that do not conflict. Review the merge
    before pushing.

    ```shell
    git fetch origin stable &&
        git checkout main &&
        git pull --ff-only &&
        git merge -X ours origin/stable
    ```

    ```shell
    VERSION=X.Y.Z  # Use the unsuffixed bugfix release version.
    git merge-base --is-ancestor "v$VERSION" origin/stable &&
        git merge-base --is-ancestor "v$VERSION" main &&
        git push origin main
    ```

9. Prepare updates for the series that ship authd in the Ubuntu archive:
   - For the development series, check the current archive version and keep
     any archive packaging changes. Use a newer version for the upload. For
     example, bump `0.7.2ubuntu1` to `0.7.2ubuntu2` if the upstream version
     stays the same. Set the changelog distribution to the development series.
     Backport any needed `debian/rules` change, build the source package, and
     [ask a sponsor to upload it](https://ubuntu.com/project/docs/contributors/uploading/find-a-sponsor/).
   - For a security fix in a released series, start from the current archive
     source package and backport the fix. Bump the archive version (for
     example, from `0.6.1ubuntu0.2` to `0.6.1ubuntu0.3`) and build the fixed
     source package. Send a `debdiff` of the original and fixed `.dsc` files
     to the [Ubuntu Security Team](https://documentation.ubuntu.com/security-team/content/explanation/updating/),
     who publish to the `-security` pocket.
   - For a non-security fix on a released series, follow the
     [Ubuntu SRU process](https://ubuntu.com/project/docs/SRU/stable-release-updates)
     targeting `-proposed`.

## Stable release

### Prepare release branch

1. Ensure you’re on the main branch.
2. Create the changelog entry

    ```shell
    # Ensure your DEBEMAIL is set, for example:
    export DEBEMAIL="user@example.com"
    gbp dch --multimaint-merge --local "~pre"
    ```

   - This will generate a very verbose changelog with all the commits since last version, so clean it up so that only relevant changes are included.
   - Note that it is good practice to always include all the changes
     that are affecting debian/\* files.
   - To figure out the changes since the last release, it has proven useful to go through the merge commits since then:

       ```shell
       PREVIOUS_TAG=$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --sort=-version:refname | head -n1)
       echo $PREVIOUS_TAG
       PREVIOUS_VERSION=${PREVIOUS_TAG#v}
       git log ${PREVIOUS_TAG}..
       ```

     Search for "Merge: " to go through the merge commits.

   - Only consider changes that affect the Debian package (authd, authctl, PAM, NSS, or files in `debian/`).
   - Also add the updated Go and Rust dependencies. You can use the [updated-go-dependencies](https://github.com/adombeck/authd-scripts/blob/main/updated-go-dependencies) and [updated-rust-dependencies](https://github.com/adombeck/authd-scripts/blob/main/updated-rust-dependencies) scripts for that.

   - Based on the changes, decide which version to use for the next release (increase of major, minor or patch version) and set it in the changelog entry. Keep the `~preX` suffix.
   - Keep the target archive as UNRELEASED for now.

3. Create a release branch

    ```shell
    RELEASE_BRANCH="release-$(dpkg-parsechangelog -SVersion | sed 's/~.*//')"
    git checkout -b "${RELEASE_BRANCH}"
    ```

4. Commit the changelog entry

    ```shell
    git commit -m "Add changelog entry for $(dpkg-parsechangelog -SVersion)" debian/changelog
    ```

5. Push and open a PR against `stable`, not `main`, so CI builds the release with
   the stable branch contents. Use the changelog entry as the PR description.


### Download the source packages from the GitHub CI

1. Wait until the source packages from the "Build Debian package" CI jobs are available. This should take 2-3 minutes. Note that you don’t have to wait for the jobs to complete, the source package artifacts are available for download before that:

    ```shell
    RUN=$(gh run list --workflow "debian.yaml" --branch "${RELEASE_BRANCH}" --limit=1 --json databaseId --jq '.[] | .databaseId')
    [ -n "${RUN}" ] &&  watch -n 10 -x gh api /repos/ubuntu/authd/actions/runs/$RUN/artifacts \
      --jq '[.artifacts[] | select(.name | endswith("debian-source"))] | length'
    ```

2. Download the source packages:

    ```shell
    RUN=$(gh run list --workflow "debian.yaml" --branch "${RELEASE_BRANCH}" --json databaseId --jq '.[] | .databaseId' | head -n1)
    [ -n "${RUN}" ] && gh run download "${RUN}" -p "*debian-source" --dir ~/Downloads
    ```

3. Extract the artifacts into a temporary directory:

    ```shell
    cd ~/Downloads
    SOURCE_PKGS=~/tmp/authd-source
    rm -rf "${SOURCE_PKGS}"
    mkdir -p "${SOURCE_PKGS}"
    # This handles manually downloaded artifacts, which are downloaded as a zip archive
    test -n "$(find . -maxdepth 1 -name '*-debian-source.zip' -print -quit)" && for f in "authd_${VERSION}"*-debian-source.zip; do
        unzip -d "${SOURCE_PKGS}" "$f"
    done
    # The `gh run download` command stores the artifacts in a directory instead of a zip archive
    for d in "authd_${VERSION}"*-debian-source; do
        cp "$d"/* "${SOURCE_PKGS}"
    done
    ```

### Rebuild the source packages

The GitHub CI adds a changelog entry which we don’t want to be included in the release.

1. Extract the source packages:

    ```shell
    cd "${SOURCE_PKGS}"
    for f in "authd_${VERSION}"*.tar.*; do
        d="${f%.tar*}"
        rm -rf "$d"
        mkdir "$d"
        tar xaf "$f" -C "$d"
    done
    ```

2. Edit the last changelog entry:
   * Replace the `~pre1` suffix with `~ubuntu24.04~pre1` (or `~ubuntu25.04~pre1` etc.)
   * Remove the "Github build…" bullet point
   * Replace the `@users.noreply.github.com` email with your DEBEMAIL

       ```shell
       dirs -c
       for d in */authd; do
           pushd "$d"
       dch -r ''
       tmpfile=$(mktemp)
       sed \
         -e '1,/^ -- /{ /^  \[ .* \]$/d; }' \
         -e '1,/^ -- /{ /^\s*\* Github build\./d; }' \
         -e '1,/^ -- /s/\(authd (\)\([0-9]\+\.[0-9]\+\.[0-9]\+\)~pre\([0-9]\+\)+git[^~]\+~\(\([0-9]\+\.[0-9]\+\)\.[0-9]\+\)\().\)/\1\2~ubuntu\4~pre\3\6/' \
         debian/changelog \
         | awk '/^$/ { blank_run++; if (blank_run == 1) print; next } { blank_run=0; print }' \
      >    "${tmpfile}" && mv "${tmpfile}" debian/changelog
           popd
       done
       ```

3. Rebuild the source packages:

    ```shell
    for d in */authd; do
        pushd "$d"
        PREVIOUS_VERSION=$(dpkg-parsechangelog --count=2 --reverse -SVersion)
        dpkg-buildpackage --build=source --no-check-builddeps --no-sign -v"${PREVIOUS_VERSION}"
        popd
    done
    ```

4. Sign the source packages (we do that separately to avoid the first command to prompt for a gpg password after it built the first package, which we often missed)

    ```shell
    for f in authd*/authd_*_source.changes; do
        debsign -S --no-re-sign "$f"
    done
    ```

### Build the source package (obsolete if you download the source package from the GitHub CI)

Build the source package (and ensure that there are no lintian issues on the source package):

```shell
gbp buildpackage -S --git-ignore-new --git-export-dir=/tmp/authd-build
```

### Build the binary package (obsolete if you download the binary package from the GitHub CI)

Note that this should be performed for all the supported Ubuntu releases:

1. Create an unshare chroot for each release you need to test:

    ```shell
    sudo apt install sbuild mmdebstrap uidmap curl gnupg
    ```

   Unprivileged builds need subordinate UID and GID ranges. If your account
   does not have them, add them and log out and back in before continuing:

    ```shell
    sudo usermod --add-subuids 100000-165535 \
      --add-subgids 100000-165535 "${USER}"
    ```

   Then create the chroot tarball. Add the Go PPA as a second mirror because the
   archive might not include the required Go version for some Ubuntu releases:

    ```shell
    RELEASE=<release>  # Replace it with the actual release name
    mkdir -p "${HOME}/.cache/sbuild"
    curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xEFC46A527AC4309BAD980758155D766F2E771AED" \
      | gpg --dearmor --yes -o "${HOME}/.cache/sbuild/ued-golang.gpg"
    mmdebstrap --mode=unshare --include=ca-certificates --skip=output/dev \
      --setup-hook="copy-in ${HOME}/.cache/sbuild/ued-golang.gpg /etc/apt" \
      --variant=buildd \
      --components=main,universe \
      "$RELEASE" \
      "${HOME}/.cache/sbuild/${RELEASE}-amd64.tar" \
      https://archive.ubuntu.com/ubuntu \
      "deb [signed-by=/etc/apt/ued-golang.gpg] https://ppa.launchpadcontent.net/ubuntu-enterprise-desktop/golang/ubuntu $RELEASE main"
    ```

2. Build the binary package to ensure it builds and that there are no lintian issues to address on the binary package:

    ```shell
    sbuild --chroot-mode=unshare \
      --chroot="${HOME}/.cache/sbuild/<release>-amd64.tar" \
      -A -v -d <release> \
      "$(ls -t1 /tmp/authd-build/authd_*.dsc | head -n1)"
    ```

### Push the .changes file to the edge PPA

1. Push the files:

    ```shell
    for f in authd*/authd_*_source.changes; do
        dput ppa:ubuntu-enterprise-desktop/authd-edge "$f"
    done
    ```

2. Check that the builds are scheduled (usually takes \~2 minutes to show up): https://launchpad.net/~ubuntu-enterprise-desktop/+archive/ubuntu/authd-edge/+builds?build_text=&build_state=all

3. Wait for the builds to complete (should take around 15 minutes)

4. Wait for the packages to be published (usually takes \~1h, but can take up to several hours): https://launchpad.net/~ubuntu-enterprise-desktop/+archive/ubuntu/authd-edge/+packages?field.name_filter=&field.status_filter=&field.series_filter=

### Copy package from edge PPA to candidate PPA

1. Go to https://launchpad.net/~ubuntu-enterprise-desktop/+archive/ubuntu/authd-edge/+packages
2. Click "Copy packages" in the top right
3. Select the authd packages for all currently supported Ubuntu versions
4. Destination PPA: authd candidate
5. Destination series: The the same series
6. Copy options: Copy existing binaries

### Copy snap release from edge to candidate channel

1. Go to https://snapcraft.io/authd-oidc/releases
2. For all architectures, drag and drop the release from the edge channel to the candidate channel
3. Click "Review changes" in the top right and then "Save"
4. Repeat the same for:
   1. https://snapcraft.io/authd-msentraid/releases
   2. https://snapcraft.io/authd-google/releases

### Install authd in a VM

1. Clean up previous installs (if any):

    ```shell
    sudo apt purge -y authd
    sudo rm -rf /var/lib/authd /var/cache/authd /home/*@*

    sudo apt install -y ppa-purge
    sudo ppa-purge ppa:ubuntu-enterprise-desktop/authd
    sudo ppa-purge ppa:ubuntu-enterprise-desktop/authd-edge
    ```

2. Install Packages from the edge PPA

    ```shell
    sudo add-apt-repository ppa:ubuntu-enterprise-desktop/authd-edge
    sudo apt update -y
    sudo apt dist-upgrade -y
    sudo apt install -y authd
    ```

3. Install the new .deb (this should be not required if the deb from the edge PPA is already synchronized and installed in the previous step)

    ```shell
    sudo dpkg -i $(ls -t ~/tmp/authd_*.deb | head -n1)
    ```

### Build the authd-msentraid snap

```shell
git checkout msentraid
git pull
snapcraft pack
```

### Build the authd-google snap

```shell
git checkout google
git pull
snapcraft pack
```

### Install the snaps

1. Clean up previous installs:

    ```shell
    sudo snap remove authd-msentraid authd-google
    ```

2. Install the new snaps:

    ```shell
    sudo snap install --dangerous "$(ls -t ~/projects/brokers/authd-msentraid*.snap | head -n1)"
    sudo snap install --dangerous "$(ls -t ~/projects/brokers/authd-google*.snap | head -n1)"
    ```

3. Configure the msentraid broker. You can find the issuer ID and client ID in
   the [Bitwarden vault](https://vault.bitwarden.com/#/vault?collectionId=b390a2b0-c455-452e-82b5-b3e100cfbbcd&itemId=723fe763-416a-48f6-82e2-b3da00ccd6b7&action=view).

    ```shell
    # ubudev1.onmicrosoft.com
    ISSUER_ID=<issuer ID>
    CLIENT_ID=<client ID>
    sudo sed -i -e "s/<ISSUER_ID>/${ISSUER_ID}/g" -e "s/<CLIENT_ID>/${CLIENT_ID}/g" /var/snap/authd-msentraid/current/broker.conf
    ```

4. Configure the google broker. You can find the client ID and client secret in
   the [Bitwarden vault](https://vault.bitwarden.com/#/vault?collectionId=b390a2b0-c455-452e-82b5-b3e100cfbbcd&itemId=63fe96be-1eb4-4bc1-bb2b-b3da00cc253f&action=view).

    ```shell
    CLIENT_SECRET=<client secret>
    CLIENT_ID=<client ID>
    sudo sed -i -e "s/<CLIENT_SECRET>/${CLIENT_SECRET}/g" -e "s/<CLIENT_ID>/${CLIENT_ID}/g" /var/snap/authd-google/current/broker.conf
    ```

5. Restart the brokers:

    ```shell
    sudo snap restart authd-msentraid authd-google
    sudo journalctl -u snap.authd-msentraid.authd-msentraid.service -u snap.authd-google.authd-google.service -e -n10 -f
    ```

### Do the manual tests

Create a new tab in the [spreadsheet (internal)](https://docs.google.com/spreadsheets/d/1FV9r-e9M_Hm_Se2FAaVGHxnsfd-omsRozW43G0qeI8g) and go through the manual tests.

If you find and fix any bugs:

1. Amend the changelog to increase the number in the `~preX` suffix:

```shell
OLD_PRERELEASE_VERSION=$(dpkg-parsechangelog -SVersion)
debchange --local "~pre" ""
git commit -m "Change $OLD_PRERELEASE_VERSION to $(dpkg-parsechangelog -SVersion)"
```

1. Push the commit

2. Wait for the CI jobs to finish

3. Redo the relevant tests, depending on the contents of the changes:
   1. Either with the CI artifacts:
      1. Extract the artifacts into a temporary directory:

         ```shell
         cd ~/Downloads
         BINARY_PKGS=~/tmp/authd-packages
         rm -rf "${BINARY_PKGS}"
         mkdir -p "${BINARY_PKGS}"
         for f in "authd_${VERSION}"*-debian-packages.zip; do
             unzip -d "${BINARY_PKGS}" "$f"
         done
         ```
      2. Install the Debian package via `sudo apt install ./authd_*.deb` while the edge PPA is installed, to ensure that the dependencies like `gnome-shell` can be installed
   2. Or, to test with a package closer to the one that will be released, follow the "[Rebuild the source package](#rebuild-the-source-packages)" and "[Push the .changes file to the edge PPA](#push-the-changes-file-to-the-edge-ppa)" sections again.

### Finalize the release branch

1. If any changes were necessary after doing the manual tests, cherry-pick those
   from main - or, what is often easier, rebase onto main first and then do an
   interactive rebase with merge commits onto the commit that was tested, and
   drop those commits which are not relevant for the release:

   ```shell
   git rebase main
   git rebase -i --rebase-merges <commit-id-of-tested-commit>~1
   ```

2. Amend the changelog to remove the `~preX` suffix

3. Push the branch:

   ```shell
   git push --force-with-lease
   ```

4. Wait for the PR to be approved.

5. Create a separate commit which updates the changelog to target the next Ubuntu release instead of UNRELEASED:

    ```shell
    RELEASE=stonking  # Replace it with the actual release name
    debchange -r "" --distribution "$RELEASE"
    git commit -m "Upload $(dpkg-parsechangelog -SVersion) to $(dpkg-parsechangelog -SDistribution)" debian/changelog
    ```

6. Create a git tag:

    ```shell
    gbp buildpackage --git-debian-branch="release-$(dpkg-parsechangelog -SVersion)" --git-tag-only --git-ignore-new --git-sign-tags || git reset --hard HEAD^
    ```

7. Do a dry-run push:

    ```shell
    gbp push --dry-run --debian-branch="release-$(dpkg-parsechangelog -SVersion)"
    ```

8. Review the dry run, make sure that it's on the correct commit.

9. Generate the final Debian source files in a clean git repo:

    ```shell
    GIT_DIR=$PWD
    TMP_GIT_DIR=~/tmp/authd
    RELEASE_BRANCH="release-$(dpkg-parsechangelog -SVersion)"
    rm -rf "$TMP_GIT_DIR"
    git clone "$GIT_DIR" "$TMP_GIT_DIR"
    cd "$TMP_GIT_DIR"
    git checkout "${RELEASE_BRANCH}"
    gbp buildpackage -S --git-debian-branch="${RELEASE_BRANCH}" --git-ignore-new -d
    ```

10. Push the `.changes` file to the candidate PPA:

    ```shell
    dput ppa:ubuntu-enterprise-desktop/authd-candidate "../authd_$(dpkg-parsechangelog -SVersion)_source.changes"
    ```

11. Push the commits and tag to the release branch:

    ```shell
    cd "${GIT_DIR}"
    gbp push --debian-branch="${RELEASE_BRANCH}"
    ```

12. Check out a new branch for each still-supported Ubuntu release, starting
    with the previous release:

    ```shell
    DIST=resolute
    UBUNTU_VERSION=26.04
    BRANCH="release-$(dpkg-parsechangelog -SVersion)-ubuntu${UBUNTU_VERSION}"
    git checkout -b "${BRANCH}"
    ```
13. Reset to the previous commit and update the changelog entry:
    ```shell
    git reset --hard HEAD~1
    debchange --force-bad-version --newversion "$(dpkg-parsechangelog -SVersion)~ubuntu$UBUNTU_VERSION" --distribution $DIST ''
    git commit -m "Upload $(dpkg-parsechangelog -SVersion) to $(dpkg-parsechangelog -SDistribution)" debian/changelog
    ```
14. Generate the Debian source file in a clean git repo:

    ```shell
    GIT_DIR=$PWD
    TMP_GIT_DIR=~/tmp/authd
    RELEASE_BRANCH="release-$(dpkg-parsechangelog -SVersion | sed 's/~/-/')"
    rm -rf "$TMP_GIT_DIR"
    git clone "$GIT_DIR" "$TMP_GIT_DIR"
    cd "$TMP_GIT_DIR"
    git checkout "${RELEASE_BRANCH}"
    gbp buildpackage -S --git-debian-branch="${RELEASE_BRANCH}" --git-ignore-new -d
    ```

15. Push the `.changes` file to the candidate PPA:

    ```shell
    dput ppa:ubuntu-enterprise-desktop/authd-candidate "../authd_$(dpkg-parsechangelog -SVersion)_source.changes"
    ```

16. Return to the generic release branch with 
    `cd "${GIT_DIR}" && git checkout "release-$(dpkg-parsechangelog -SVersion | sed 's/~.*//')"`,
    then repeat steps 12 to 15 for all other still supported Ubuntu releases.

17. Merge the release branch into stable
18. Merge stable into main, so that the tag is included in main.
    In case of conflicts, keep the changes from main:

    ```shell
    cd "${GIT_DIR}"
    git checkout main
    git pull --ff-only
    git merge -X ours origin/stable
    ```
    
19. Push the main branch

    ```shell
    git push origin main
    ```

### Tag the broker branches with the version

1. Find the commit IDs which the [candidate release](https://snapcraft.io/authd-oidc/releases) of authd-oidc was built from.
   The first commit ID in the actual commit the release was built from, the second commit ID is the merge-base with the main branch.
   <br><br>
   ![image-find-commit-ids](https://github.com/user-attachments/assets/534281fa-f584-4491-824f-ae2c031f3e1e)

2. Check out the `oidc`  packaging branch and reset HEAD to the commit which the package was built from:

    ```shell
    git checkout oidc
    git reset --hard ea67d6c # Replace with the actual commit ID
    ```

3. Check that you’re on the correct commit. The commit message should be "Copy oidc variant files".

4. Get the merge-base with the `main` branch:

    ```shell
    BASE=$(git merge-base HEAD main)
    ```

5. Check that the merge-base is the same as the second commit ID from the candidate release version.

6. Tag the merge-base with `broker-x.y.z`:

    ```shell
    VERSION=x.y.z
    git tag -s "broker-${VERSION}" -m "Release broker version ${VERSION}" "${BASE}"
    ```

7. Tag the commit itself with oidc-x.y.z:

    ```shell
    git tag -s "oidc-${VERSION}" -m "Release authd-oidc version ${VERSION}"
    ```

8. Push the tag and force push the commit to the packaging branch:

    ```shell
    git push --tags
    git push --force
    ```

9. Repeat for the msentraid broker:
   1. Find the commit ID of the [candidate release](https://snapcraft.io/authd-msentraid/releases)
   2. Check out the branch, reset the commit, tag the commit, push tag and commit:

        ```shell
        COMMIT=a254a2c # Replace with the actual commit ID
        git checkout msentraid
        git reset --hard "${COMMIT}"
        git tag -s "msentraid-${VERSION}" -m "Release authd-msentraid version ${VERSION}"
        git push --tags
        git push --force
        ```

10. Repeat for the google broker:
     1. Find the commit ID of the [candidate release](https://snapcraft.io/authd-google/releases)
     2. Check out the branch, reset the commit, tag the commit, push tag and commit:

        ```shell
        COMMIT=3014df4 # Replace with the actual commit ID
        git checkout google
        git reset --hard "${COMMIT}"
        git tag -s "google-${VERSION}" -m "Release authd-google version ${VERSION}"
        git push --tags
        git push --force
        ```

11. Take a look at the [tags in the authd repo](https://github.com/canonical/authd/tags)
    and check that the expected tags are there.

### Release the broker snaps with the new version

1. Manually trigger import of the git repo:
   * Go to https://code.launchpad.net/~ubuntu-enterprise-desktop/authd/+git/authd
   * Click "Import Now"

2. Wait until the import succeeds.

3. Request builds of the snaps by clicking "Request builds" at the bottom of the following pages.  Don’t fill out any fields, the defaults are fine.
   * https://launchpad.net/~ubuntu-enterprise-desktop/authd/+snap/authd-oidc
   * https://launchpad.net/~ubuntu-enterprise-desktop/authd/+snap/authd-msentraid
   * https://launchpad.net/~ubuntu-enterprise-desktop/authd/+snap/authd-google

4. Wait until the builds succeed.

5. Check that snapcraft.io lists the builds with the correct versions
   * https://dashboard.snapcraft.io/snaps/authd-oidc/
   * https://dashboard.snapcraft.io/snaps/authd-msentraid/
   * https://dashboard.snapcraft.io/snaps/authd-google/

### Test the published packages

Install the authd package from the candidate PPA and the snaps from the candidate channel and try logging in via authd.

### Copy package from candidate PPA to stable PPA

1. Go to https://launchpad.net/~ubuntu-enterprise-desktop/+archive/ubuntu/authd-candidate/+packages
2. Click "Copy packages" in the top right
3. Select the authd packages for all currently supported Ubuntu versions
4. Destination PPA: `authd [~ubuntu-enterprise-desktop/ubuntu/authd]`
5. Destination series: The the same series
6. Copy options: Rebuild the copied sources (because we build for more architectures in the stable PPA than in the candidate PPA)

### Promote snap from candidate channel to stable

1. Go to https://snapcraft.io/authd-oidc/releases
2. In the "0.x/candidate" row, drag-and-drop both the AMD64 and the ARM64 releases to the "0.x/stable" row (do NOT use "Promote" to promote to latest/stable, we don't use that track).
3. Click "Save"
4. Repeat the same for:
   1. https://snapcraft.io/authd-msentraid/releases
   2. https://snapcraft.io/authd-google/releases

## Post release steps

### Update the stable-docs branch

Follow the reset below after a feature release from `main`. For a bugfix
release from `stable`, cherry-pick any new documentation commits from the
release branch into `stable-docs` instead. This keeps documentation backports
that are already on `stable-docs`.

1. Check out the `stable-docs` branch of the authd repo:

   ```shell
   git checkout stable-docs
   ```

2. Reset it to the index from the release (make sure there are no uncommitted changes which you don’t want to lose):

   ```shell
   git reset --hard "release-$VERSION"
   ```

3. Force push the branch:

   ```shell
   git push --force-with-lease origin stable-docs
   ```

### Check the documentation links

On `main`, check that the repository's links to the documentation site point at the released version (`stable-docs`), and change any that still point at `edge-docs`. Deliberate edge links, such as the README badge, stay as they are.

### Upload the source package to the Ubuntu archive

Since authd is also in the Ubuntu archive now, we also need to upload new releases there, targeting at least the next Ubuntu release, and maybe also existing ones, although that will require SRUs.

### Enable notifications for support channels

To be alerted about issues affecting the corporate laptops, enable notifications on the `canonical-support`, `is-corp-laptop` and `ubuntu-devs-overcoming-company-laptop-issues` channels for at least three days after the release.

## Release the GNOME Shell authd integration

The GNOME Shell source package is maintained separately from authd. This
section records the authd-side checklist for releasing a new Ubuntu Desktop
package with the authd GDM integration.

Since Ubuntu 26.04 (Resolute), the authd patches are included in the GNOME Shell
version in the Ubuntu archive. For earlier Ubuntu versions, the only remaining
supported one being Ubuntu 24.04 (Noble), patched GNOME Shell versions are
published in the authd PPA.

GNOME Shell is maintained in the [GNOME Shell packaging repository on Salsa](https://salsa.debian.org/gnome-team/gnome-shell).
New authd-specific patches to GNOME Shell should be added to:

* The `ubuntu/latest` branch when targeting the next Ubuntu release.
* The `ubuntu/$RELEASE-authd` branch when the new release should be published in
  the authd PPA (e.g., `ubuntu/noble-authd` for Ubuntu 24.04).
* The `ubuntu/$RELEASE` branch when the new release should be published in the
  Ubuntu archive (e.g., `ubuntu/resolute` for Ubuntu 26.04).

The steps below describe how to prepare a new release of the patched
GNOME Shell package for Ubuntu 24.04 (Noble) in the authd PPA.

### Prepare the GNOME Shell package

Before following the steps below, make sure you're familiar with the
[Ubuntu Desktop software maintenance workflow](https://ubuntu.com/project/docs/maintainers/niche-package-maintenance/desktop/maintain-ubuntu-desktop-software/).

1. Update the `ubuntu/noble-authd` branch with the required changes to the
   `ubuntu-authd` patches. If a change affects an existing patch, update that
   patch file under `debian/patches/ubuntu-authd/` instead of adding another
   patch for the same change. Add a new patch only when the change is not
   covered by an existing patch.
2. Add a Debian changelog entry describing the authd patch changes and any
   package adjustments.
3. Create the merge request(s) for the patch changes and the corresponding
   changelog entry.

### Test before merging

1. Use a versioned `~wip` suffix (for example, `~wip1`) in the Debian package
   version for the test build, then build the binary package in a clean Noble
   build environment and check it with lintian. Increment the suffix for
   subsequent test builds.
2. Publish the test package to the
   [authd-dev PPA](https://launchpad.net/~ubuntu-enterprise-desktop/+archive/ubuntu/authd-dev)
   and wait for the Noble builds and package publication to complete.
3. Run the `e2e-tests` workflow manually with `workflow_dispatch`, setting its
   `e2e-apt-source` input to `authd-dev`. Set the `e2e-tests` input to
   `login_gdm.robot` to run the GDM test (or leave it empty to run the full
   suite).
4. Wait for the e2e-tests workflow to complete and verify that it passes the
   authd GDM login flow.
5. Remove the `~wip` suffix from the Debian package version and commit the
   finalized changelog entry before merging.

### Release after merging

1. After the merge request(s) have been merged, build the merged version and
   publish it to the
   [authd-edge PPA](https://launchpad.net/~ubuntu-enterprise-desktop/+archive/ubuntu/authd-edge).
2. Wait for the Noble build and package publication to complete, then repeat
   the installation and GDM validation using the authd-edge PPA.
3. Once the edge package has been validated, copy it to the
   [authd stable PPA](https://launchpad.net/~ubuntu-enterprise-desktop/+archive/ubuntu/authd)
   and select **Rebuild the copied sources** so that Launchpad builds every
   architecture enabled in the stable PPA.
4. Wait for every enabled-architecture build and package publication to
   complete successfully in the stable PPA.
