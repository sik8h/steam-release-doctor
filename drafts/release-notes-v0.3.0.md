# steam-release-doctor 0.3.0 release notes (draft, not published)

> Draft only. This file has not been published anywhere.

steam-release-doctor is a pre-release checklist CLI for Steam builds. It
statically checks the folder you are about to upload for the mechanical
mistakes that commonly slip into a depot. Python standard library only,
Python 3.9+, MIT license. Unofficial; not affiliated with or endorsed by
Valve.

## What's new in 0.3.0

- **`--format sarif`**: emit SARIF 2.1.0, which can be uploaded to GitHub
  code scanning (for example with `github/codeql-action/upload-sarif`) so
  findings appear in the repository Security tab alongside other scanners.
- **`--write-baseline FILE`**: record the current findings as baseline JSON.
  Use it once to capture the known findings you cannot fix yet:

  ```bash
  python3 steam_release_doctor.py check build/windows \
    --write-baseline baseline.json
  ```

- **`--baseline FILE`**: suppress findings whose check code and path match a
  baseline entry, so CI only fails on new problems:

  ```bash
  python3 steam_release_doctor.py check build/windows \
    --baseline baseline.json --format github
  ```

  Suppression is never silent: the number of suppressed findings is always
  shown. Baseline entries that no longer match any finding are reported as
  info, so stale entries can be pruned. A malformed baseline file is an
  error and exits with code 2.

## Limitations

- Static checks only; the tool never runs your game or SteamCMD.
- A baseline only suppresses findings by check code and path. It is a way to
  adopt the tool on an existing build, not a substitute for fixing the
  findings; review the suppressed count and prune stale entries regularly.
- Not yet verified on a real Windows machine.

## Documentation

README in English, Korean, Japanese, Simplified Chinese, and Spanish.
