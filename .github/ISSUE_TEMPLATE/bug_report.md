---
name: Bug report
about: Report a wrong finding, a crash, or other incorrect behavior
title: "[Bug] "
labels: bug
assignees: ""
---

<!--
Please do NOT paste secret values (API keys, tokens, passwords, private keys)
or your real Steam App ID / Depot ID into this issue. Replace them with
placeholders such as 1234560, and redact any file paths that reveal private
information. The tool itself never prints secret values; please keep it
that way in reports too.
-->

## Version

Output of `steam-release-doctor --version`:

```text

```

## Environment

- Operating system:
- Python version (`python3 --version`):
- How you run it (direct script, installed package, GitHub Action, pre-commit):

## Command

The exact command you ran (redact secrets and real App/Depot IDs):

```sh

```

## Expected result

What you expected the tool to report, and why. If this is about a check
rule, link the official Steamworks documentation page that supports your
expectation.

## Actual result

What the tool actually reported. Paste the relevant output (text or JSON),
with secret values and real App/Depot IDs removed:

```text

```

## Reproduction

Minimal steps or a small synthetic folder/script layout that reproduces the
problem. Do not attach your real game build.

## Additional context

Anything else that helps: config file contents (redacted), baseline file,
or whether `--fail-on` / `--format` options change the outcome.
