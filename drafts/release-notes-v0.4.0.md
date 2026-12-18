# steam-release-doctor 0.4.0 release notes (draft, not published)

> Draft only. This file has not been published anywhere.

steam-release-doctor is a pre-release checklist CLI for Steam builds. It
statically checks the folder you are about to upload for the mechanical
mistakes that commonly slip into a depot. Python standard library only,
Python 3.9+, MIT license. Unofficial; not affiliated with or endorsed by
Valve.

## What's new in 0.4.0

- **`--format html`**: emit a single self-contained HTML report with no
  external resources. It contains a summary and a findings table, with
  baseline-suppressed findings shown in a collapsed section, so the report
  can be opened or shared as one file.
- **`--output FILE`**: write the report to a file in any output format
  (`text`, `json`, `github`, `sarif`, or `html`). If the file cannot be
  written, the tool exits with code 2.

  For example, save the HTML report as a CI artifact:

  ```yaml
  - name: Save HTML report
    if: always()
    run: |
      python3 steam_release_doctor.py check build/windows \
        --format html --output steam-report.html
  - uses: actions/upload-artifact@v4
    if: always()
    with:
      name: steam-release-report
      path: steam-report.html
  ```

## Limitations

- Static checks only; the tool never runs your game or SteamCMD.
- The HTML report is a snapshot of one run. It does not update itself when
  the build changes; re-run the check to refresh it.
- Not yet verified on a real Windows machine.

## Documentation

README in English, Korean, Japanese, Simplified Chinese, and Spanish.
