# Releasing

You release by pushing a version tag. [GitHub Actions pipelines](GitHub-Action-Pipelines.md#release) explains what each
tag publishes.

## Branches

- `main` holds all development, including the docs and the website of the next release.
- `release/<major.minor>`, for example `release/0.19`, starts at the release commit of `v<major.minor>.0`. It holds the
  published docs of that release line and the fixes for its patch releases. The newest one also holds the published
  website.

## Developer builds

A build without a version gets `SNAPSHOT+<git short hash>`, so you can trace it to its commit:

```terminal
./gradlew :cli-app:run
```

To try `main` as a native binary on Linux x64, download it from the last successful CI run on `main`. CI keeps it for
7 days. You need `gh`, logged in:

```terminal
run=$(gh run list --repo vulnlog/vulnlog --workflow ci.yaml --branch main --event push \
  --status success --limit 1 --json databaseId -q '.[0].databaseId')
gh run download "$run" --repo vulnlog/vulnlog --name vulnlog-linux-amd64
chmod +x vulnlog
./vulnlog --version
```

## Release a minor version

The examples release `v0.20.0`.

### 1. Prepare the release

Check the findings for `main` in the Security tab. Fix or analyse the open ones first.

Create the preparation branch:

```terminal
git switch main
git pull
git switch -c release-prep/0.20.0
```

Then:

- In `docs/antora.yml`, remove the `prerelease` line and the `-SNAPSHOT` suffix of `vulnlog-version`. They then name
  `0.20` and `0.20.0`.
- In `antora-playbook.yml`, add `release/0.20` to the branches. Remove the oldest one if its docs shouldn't stay
  online.
- In `CHANGELOG.md`, write the section for `0.20.0`. Add the compare link at the top of the link block at the end:

  ```
  [0.20.0]: https://github.com/vulnlog/vulnlog/compare/v0.19.0...v0.20.0
  ```

Open the PR and merge it.

### 2. Optionally, test a release candidate

A release candidate publishes a GitHub pre-release with the binaries and a Docker image `:0.20.0-rc1`, and nothing
else:

```terminal
git switch main
git pull
git tag v0.20.0-rc1
git push origin v0.20.0-rc1
```

Test the artifacts. If you find a problem, fix it on `main` through a PR and tag `v0.20.0-rc2`. Delete the release
candidates once the final release is out.

### 3. Create the release branch and tag

Create the release branch first. The website deploy uses it.

```terminal
git switch main
git pull
git switch -c release/0.20
git push origin release/0.20
git tag v0.20.0
git push origin v0.20.0
```

### 4. Publish the GitHub release

The release starts as pre-release. Its body has GitHub's generated list of changes and a link to `CHANGELOG.md`.

- Write the release notes and replace the generated body with them.
- Untick "Set as a pre-release". For a patch of an older minor version, also untick "Set as the latest release".

### 5. Check the release

- The Homebrew tap opened and merged its bump PR in
  [vulnlog/homebrew-vulnlog](https://github.com/vulnlog/homebrew-vulnlog).
- https://vulnlog.dev shows the new version.
- The Docker image `:latest` and the [Gradle Plugin Portal](https://plugins.gradle.org/plugin/dev.vulnlog.plugin)
  have the new version.

### 6. Open `main` for the next version

Make these changes in one PR:

- In `build.gradle.kts`, set the version of `dev.vulnlog.plugin` to `0.20.0`.
- In `vulnlog.yaml`, set `published_at` of release `0.20.0` and replace the version in its container package URL
  (PURL) with the image digest. Add the release `0.21.0` without `published_at`. This command prints the digest:

  ```terminal
  docker buildx imagetools inspect ghcr.io/vulnlog/vulnlog:0.20.0 --format '{{.Manifest.Digest}}'
  ```

- Run `./gradlew updateVexDocuments`, which updates `.vex/`.
- In `docs/antora.yml`, set `version` to `0.21`, `prerelease` to `-SNAPSHOT`, and `vulnlog-version` to
  `0.21.0-SNAPSHOT`. https://staging.vulnlog.dev then shows the docs as `0.21-SNAPSHOT`.

## Release a patch version

The examples release `v0.19.1`. Fixes land on `main` first and reach the release branch by cherry-pick.

### 1. Prepare the patch

Add the release `0.19.1` to `vulnlog.yaml` on `main` through a PR. Put it after `0.19.0`, with its `purls` and without
`published_at`. A patch of the newest minor version deploys the website, and the deploy fails without this release.

Create the preparation branch:

```terminal
git switch release/0.19
git pull
git switch -c release-prep/0.19.1
git cherry-pick <commit>
```

Then:

- In `docs/antora.yml`, set `vulnlog-version` to `0.19.1`. Leave `version` at `0.19`.
- A tag runs the workflow files of its own branch. If `release.yaml` or `deploy-website.yml` changed on `main` since the
  last release, check whether the patch needs the change.
- In `CHANGELOG.md`, write the section for `0.19.1` and add the compare link
  `[0.19.1]: https://github.com/vulnlog/vulnlog/compare/v0.19.0...v0.19.1`.

Open the PR against `release/0.19` and merge it.

### 2. Tag the patch

```terminal
git switch release/0.19
git pull
git tag v0.19.1
git push origin v0.19.1
```

A release candidate, `v0.19.1-rc1`, works here too.

### 3. Finish

- Publish the GitHub release as in step 4 of a minor version.
- In `vulnlog.yaml` on `main`, set `published_at` and the image digest of `0.19.1`. Then run
  `./gradlew updateVexDocuments`. Step 6 of a minor version shows how.
- `CHANGELOG.md` on `main` records every release. Add the same section and compare link there through a PR.

## Fix the live site

The live docs and the live website come from the newest release branch.

1. Fix them on `main` through a PR. To see the change before you merge it, run
   [`deploy-stage.yaml`](../.github/workflows/deploy-stage.yaml) manually on your branch and check
   https://staging.vulnlog.dev.
2. Cherry-pick the fix to the newest release branch through a PR.
3. Run [`deploy-website.yml`](../.github/workflows/deploy-website.yml) manually in the Actions tab.
