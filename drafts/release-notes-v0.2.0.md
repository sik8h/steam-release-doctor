# steam-release-doctor 0.2.0 release notes (draft, not published)

> Draft only. This file has not been published anywhere.

steam-release-doctor is a pre-release checklist CLI for Steam builds. It
statically checks the folder you are about to upload for the mechanical
mistakes that commonly slip into a depot. Python standard library only,
Python 3.9+, MIT license. Unofficial; not affiliated with or endorsed by
Valve.

## What's new in 0.2.0

- **`check-scripts <path>`**: statically check SteamPipe VDF build scripts
  before running SteamCMD. `<path>` is a single script file or a folder
  containing `app_build*.vdf` scripts.
- **`check --scripts <path>`**: run the script checks together with the
  build-folder checks in one pass. Output formats (`--format
  text|json|github`), `--fail-on`, and exit codes (0 pass, 1 findings,
  2 usage or I/O error) match the existing `check` command.
- VDF parsing preserves duplicate keys (`FileMapping`, `FileExclusion`, …)
  instead of silently dropping them, and reports syntax errors.
- `AppID` / `Depots` / `DepotID` consistency between app and depot scripts;
  `ContentRoot` existence, with relative paths resolved from the script
  folder (a depot-level `ContentRoot` override is resolved from the app
  script folder).
- `SetLive` set to `default` is an error; `Preview` and `Local` builds warn.
- `FileMapping` matching, `Recursive`, and `FileExclusion` checks, including
  mappings that match nothing and files under `ContentRoot` that no depot
  maps.
- The final file set of each depot is checked for leftovers that must not
  ship: `steam_appid.txt`, `*.pdb` debug symbols, secret files, and Unity
  `*_DoNotShip` folders.
- `InstallScript` checks (exists, included by a mapping, has a `Run Process`
  section), `FileProperties` checks, unknown-key typo warnings, and script
  file-name convention checks.
- Example scripts in `example/steam-scripts/`. The IDs `1234560` and
  `1234561` are placeholders, not real App or Depot IDs.

## Limitations

- Static checks only; the tool never runs your game or SteamCMD.
- Script checks are local only: App Admin depot registration, package
  inclusion, and `SetLive` branch existence cannot be verified locally.
- Not yet verified on a real Windows machine.

## Documentation

README in English, Korean, Japanese, Simplified Chinese, and Spanish.
Official references: https://partner.steamgames.com/doc/sdk/uploading and
https://partner.steamgames.com/doc/sdk/installscripts
