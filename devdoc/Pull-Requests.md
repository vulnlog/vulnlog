# Pull Requests

## Merge strategy

All PRs are **squash-merged**. Each PR becomes a single commit on `main`.

The PR title is used as the squash commit message and must follow the
[Conventional Commits](https://www.conventionalcommits.org) format:

```
feat: Add stdin support for validate command
fix: Correct release filter when no releases defined
docs: Update CLI examples in quickstart
```

This keeps the history linear.

## GitHub repository settings

Under Settings > General > Pull Requests:

- Only **"Allow squash merging"** is enabled (merge commits and rebase merging are disabled).
- Default commit message is set to **"Pull request title"**.

## PR title validation

PR titles are checked by CI to enforce the conventional commit format. A PR with a title like
"fixed stuff" will fail the check — use `fix: Correct ...` instead.
