# GitHub Actions pipelines

The workflow files in `.github/workflows/` are the source of truth. This page explains why they work the way they do,
and what you keep up by hand: repository settings, pinned versions, and conventions.

## Workflows

| Workflow                                                          | Runs on                                                    | Does                                                   |
|-------------------------------------------------------------------|------------------------------------------------------------|--------------------------------------------------------|
| [`ci.yaml`](../.github/workflows/ci.yaml)                         | Pull requests, pushes to `main`, manual                    | Checks the build, builds the docs and the native image |
| [`pr-title.yaml`](../.github/workflows/pr-title.yaml)             | Pull requests, also when you edit the title                | Checks the conventional commit prefix of the PR title  |
| [`lint-workflows.yaml`](../.github/workflows/lint-workflows.yaml) | Pull requests and pushes to `main` that change `.github/`  | Runs actionlint and zizmor                             |
| [`release.yaml`](../.github/workflows/release.yaml)               | Version tags                                               | Publishes a release                                    |
| [`deploy-website.yml`](../.github/workflows/deploy-website.yml)   | Releases, manual, `vulnlog.yaml` or `.vex/` changes        | Deploys https://vulnlog.dev                            |
| [`deploy-stage.yaml`](../.github/workflows/deploy-stage.yaml)     | Pushes to `main` that change the site, manual              | Deploys https://staging.vulnlog.dev                    |
| [`security.yml`](../.github/workflows/security.yml)               | Weekly, manual, `vulnlog.yaml` changes                     | Scans `main` and the latest release                    |

The diagram shows what starts them and where the results go. It leaves out manual runs and the PR title check.

```mermaid
flowchart LR
    pr([Pull request]) --> checks["ci.yaml<br>lint-workflows.yaml"]
    push([Push to main]) --> checks
    push -->|site changes| stage[deploy-stage.yaml]
    push -->|vulnlog.yaml or .vex/ changes| website[deploy-website.yml]
    tag([Version tag]) --> release[release.yaml]
    release -->|latest final version| website
    push -->|vulnlog.yaml changes| security[security.yml]
    week([Every Monday]) --> security

    checks --> result[Checks passed or failed]
    stage --> stagesite[staging.vulnlog.dev]
    website --> site[vulnlog.dev]
    release --> published["GitHub release<br>Docker image<br>Gradle plugin<br>Homebrew"]
    security --> alerts[Security tab]
```

The workflows share these parts:

- [`build-native.yaml`](../.github/workflows/build-native.yaml) builds the native image. CI and the release call it.
  On Linux it also runs the binary once, because a successful build doesn't prove that it runs.
- [`setup-jvm`](../.github/actions/setup-jvm/action.yml) installs Java 21 to run Gradle. The build itself compiles
  with the Java 25 toolchain.
- [`build-docs`](../.github/actions/build-docs/action.yml) builds the docs site and fails if the search is missing.
- [`fetch-native-binary`](../.github/actions/fetch-native-binary/action.yml) downloads the native binary of an
  earlier job.

## CI

CI never publishes anything.

- `ci-ok` is the required status check. It fails when another CI job failed or was cancelled. Skipped jobs count as
  passed. You can add or rename CI jobs without touching the branch rules.
- On pull requests, `native-image` and `docs` run only when the PR changes relevant files. The `detect-changes` job
  lists them.
- `native-image` builds for Linux x64 and Linux ARM64. The release doesn't publish the ARM64 binary yet.
- On pull requests, `docs` builds the PR's own docs with `antora-local-playbook.yml` and fails on errors such as a
  broken xref. On `main`, it builds the published site from the release branches with `antora-playbook.yml`.
- The DCO check skips Dependabot PRs, because bot commits carry no sign-off.
- `perf-test` fails when a command's mean runtime exceeds 1000 ms. To run it on demand, start CI manually. To try
  another threshold, run `perf/perf-test.sh` locally with `THRESHOLD_MS` set.
- `./gradlew check` also runs `checkVexDocuments`, which fails when `.vex/` doesn't match `vulnlog.yaml`.

## Release

A pushed version tag starts the release. See [Releasing](Releasing.md) for the steps. The stages run so that the
ones that are hardest to undo come last:

1. Gate: `./gradlew check :buildSrc:check` and the three native images. If one fails, nothing is published.
2. GitHub release, as pre-release, with the binaries, SBOMs, install scripts, `SHA256SUMS`, and their attestations.
   You can still edit or delete a release, but not an attestation.
3. Docker image, website deploy, and Homebrew bump, in parallel. The Docker stage adds the container SBOM to the
   release.
4. Gradle plugin, last, because you can't take back a Gradle Plugin Portal publication.
5. Announcement in GitHub Discussions.

The `version` job decides what a tag publishes. "Latest" means the highest final version tag.

| Stage                         | Latest final | Patch of an older minor | Release candidate |
|-------------------------------|--------------|-------------------------|-------------------|
| Gate and GitHub pre-release   | yes          | yes                     | yes               |
| Docker image `:<version>`     | yes          | yes                     | yes               |
| Docker image `:latest`        | yes          | no                      | no                |
| Website deploy, Homebrew bump | yes          | no                      | no                |
| Gradle plugin, announcement   | yes          | yes                     | no                |

The release never writes to the repository. You prepare `CHANGELOG.md` and the docs version in a PR before you tag.

The container SBOM combines what Syft finds in the image with the native image SBOM, because Syft can't read the
dependencies inside a native binary. Each Alpine package in it also names its source package in Trivy's own notation.
Alpine's advisories use that name, so Trivy misses findings without it.

The image attestations go to GHCR as OCI referrers, so the version tag stays a single manifest.

## Website deploy

Production shows the latest release. The docs, `website/`, `schema/`, and the install scripts come from its release
branch, for example `release/0.20`. The docs of older release lines come from the other branches in
`antora-playbook.yml`. Changes on `main` reach production with the next release. To publish one earlier, see
[Fix the live site](Releasing.md#fix-the-live-site).

Only `vulnlog.yaml` and `.vex/` come from `main`, because you analyse new findings there after the release. The deploy
generates the impact report and the changelog report from `vulnlog.yaml` with `--as-of` and the version of the release.
They leave out fixes that haven't shipped yet. The deploy fails if `vulnlog.yaml` doesn't have the release.

A release passes its version to the deploy. Every other deploy uses the version of the latest GitHub release, and fails
if GitHub doesn't return one.

## Staging site

`deploy-stage.yaml` deploys to https://staging.vulnlog.dev on every push to `main` that changes the site, and when you
run it manually, from any branch. A branch you deploy manually stays on staging until the next deploy. It calls the
same deploy with `stage`, which changes these things:

- The docs come from the deployed commit, built with `antora-local-playbook.yml`, so you see the docs of the next
  release.
- The rest of the site comes from the deployed commit too.
- The reports are generated without `--as-of`, so they include the next release.
- The install scripts stay off staging, so no untested install script runs from the vulnlog.dev domain.
- The deploy uses the `stage` environment and the secrets `BUNNY_STAGE_ACCESS_KEY` and
  `BUNNY_STAGE_STORAGE_ZONE_REGION_ENDPOINT`.

Like production, staging never deletes the files the site no longer has.

## Scans

`security.yml` scans two targets, `main` and the latest release:

| Scanner                | Target         | Scans                                                | Severities    |
|------------------------|----------------|------------------------------------------------------|---------------|
| Trivy                  | Latest release | SBOMs of the CLI, container image, and Gradle plugin | All           |
| Trivy                  | `main`         | Built jars of the CLI and Gradle plugin              | Medium and up |
| Snyk                   | `main`         | Gradle dependencies that ship in a release           | Medium and up |
| OWASP Dependency-Check | `main`         | Built jars of the CLI                                | All           |

`vulnlog.yaml` on `main` supplies the suppression files for both, generated with the latest Vulnlog release. For the
latest release, they're generated with `--as-of` and its version.

The scan runs on `main` every Monday, after a push that changes `vulnlog.yaml`, and when you start it manually. Each of
these runs scans both targets. The highlighted commits show what a run scans at that time:

```mermaid
gitGraph LR:
    commit id: "release" tag: "v0.20.0"
    branch release/0.20
    checkout main
    commit id: "scan: main, 0.20.0" type: HIGHLIGHT
    commit id: "fix"
    checkout release/0.20
    commit id: "same fix" tag: "v0.20.1"
    checkout main
    commit id: "scan: main, 0.20.1" type: HIGHLIGHT
    commit id: "next release" tag: "v0.21.0"
    commit id: "scan: main, 0.21.0" type: HIGHLIGHT
```

A manual run on a release branch scans only the latest release. It doesn't scan the commits on the branch, only what's
released. GitHub uses the workflow file of the branch you start it on, so cherry-pick changes of `security.yml` to the
newest release branch.

The latest release comes from GitHub, so you don't set a version after a release. All results go to code scanning in the
Security tab, filed under the branch they belong to. The tab shows `main` unless you change the filter:

- `is:open branch:main` shows what to fix or analyse before the next release.
- `is:open branch:release/0.20` shows what's in the version users have. Use the newest release branch.

Older releases aren't scanned.

Dependency-Check downloads its vulnerability data on each run from a mirror of the National Vulnerability Database (NVD)
that the project updates daily. So the scanner version stays pinned, the data stays current, and you don't need an API
key. The scan fails if the mirror is down.

Dependency-Check doesn't know the package URL (PURL) of every jar, such as `kotlin-reflect`. It ignores the suppression
of such a finding, so the finding stays open until you update the dependency.

## Conventions

zizmor checks most of these on every change to `.github/`:

- Pin every action to a full commit SHA with the version as a comment. Dependabot bumps both.
- Pass values to `run` blocks through `env`, never as `${{ }}`, so no value can turn into shell code.
- Check out with `persist-credentials: false`. No job pushes.
- Keep the permissions of each workflow read-only and let each job ask for more.
- When a zizmor finding is safe or deliberate, add `# zizmor: ignore[<audit>]` with the reason next to it.

Dependabot doesn't bump these versions, so bump them yourself:

- The Ubuntu version of the native builds, `ubuntu-26.04` in `ci.yaml` and `release.yaml`, and `ubuntu-26.04-arm` in
  `ci.yaml`, when a newer LTS is out. The binaries link against the glibc of the build system, so check that they
  still run on the systems you support.
- `owasp/dependency-check` in `security.yml`, the version and the digest, now and then.
- actionlint in `lint-workflows.yaml`, now and then.
- zizmor in `lint-workflows.yaml`, now and then. A new release can add audits, so expect new findings.

## Repository settings

Part of the security lives in the repository settings. Keep them as listed here.

Rulesets:

- `main` and `release/*` require a pull request and the status checks `ci-ok` and `PR title`.
- Only maintainers can create, update, or delete `v*` tags. A tag starts a release, so this decides who can publish.

Actions:

- Require actions to be pinned to a full-length commit SHA.
- Give `GITHUB_TOKEN` read permissions only by default.

Bunny, for the staging pull zone:

- An edge rule sends `X-Robots-Tag: noindex`, so search engines skip staging. Staging serves the same files as
  production, so a `robots.txt` in the repository can't do this.
- A short cache time, so a deploy shows within seconds.
