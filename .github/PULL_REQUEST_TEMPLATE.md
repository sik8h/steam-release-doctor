<!--
Thanks for contributing to steam-release-doctor.
Please do NOT include secret values or real Steam App/Depot IDs anywhere
in this pull request (code, tests, fixtures, or description). Use
placeholders such as 1234560.
-->

## Summary

What does this change do, and why? Link the related issue if there is one.

## Type of change

- [ ] Bug fix
- [ ] New check
- [ ] Existing check change (severity, message, or scope)
- [ ] Documentation
- [ ] Other:

## Official source (for check changes)

If this adds or changes a check, link the Valve Steamworks documentation
page that supports the rule or size.

## Checklist

- [ ] Python standard library only; no new third-party dependencies.
- [ ] The tool still never executes inspected binaries and never prints
      secret values.
- [ ] Tests added or updated, and the full test suite passes
      (`python3 -m unittest discover -s tests`).
- [ ] `CHANGELOG.md` updated under "Unreleased".
- [ ] All five READMEs kept in sync (same structure, facts, and numbers),
      or the languages I could not update are listed below.
- [ ] No secret values or real App/Depot IDs in code, tests, or fixtures.

## README languages not updated

List any of `README.md`, `README.ko.md`, `README.ja.md`,
`README.zh-CN.md`, `README.es.md` you could not update, or write "none".

## Notes for reviewers

Anything that needs a closer look: false-positive risk, severity choice,
or behavior that could not be verified (for example on Windows or macOS).
