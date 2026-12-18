# Contributing

Thanks for your interest in steam-release-doctor.

## Ground rules

- Python 3.9 or newer, standard library only. Please do not add third-party
  dependencies.
- The tool is a static checker: it must never execute the game or binaries it
  inspects, and it must never print secret values it finds.
- Asset sizes and survey wording follow Valve's official Steamworks
  documentation. If you change a size or a rule, link the official page that
  supports the change in your pull request.
- Keep the five READMEs (`README.md`, `README.ko.md`, `README.ja.md`,
  `README.zh-CN.md`, `README.es.md`) in sync: same structure, same facts,
  same numbers. If you cannot translate a change into every language, say so
  in the pull request instead of leaving silent drift.

## Making a change

1. Open an issue first for new checks, so the check's severity (error vs.
   warning) and false-positive risk can be discussed.
2. Add or update tests for the behavior you change, and make sure the full
   test suite passes.
3. Update `CHANGELOG.md` under an "Unreleased" heading, following the
   Keep a Changelog format already in the file.
4. Keep pull requests focused: one check or one fix per pull request is
   easier to review than a bundle.

## Reporting false positives

A check that fires on a legitimate build is a bug. When reporting one, please
include the finding output, the relevant file names (not file contents), and
why the file legitimately belongs in your depot. Never paste secret values,
App IDs you do not want public, or private build contents into an issue.

## License

By contributing, you agree that your contributions will be licensed under the
MIT License that covers this project. See [LICENSE](LICENSE).
