# steam-release-doctor v0.1.0 (draft — not published)

First release. A pre-flight checker for your Steam build folder: point
it at the folder you are about to upload and it flags the mechanical
mistakes that are easy to ship by accident.

Python standard library only, Python 3.9+, MIT license. Unofficial
tool, not affiliated with Valve.

## What it checks

- `steam_appid.txt` left in the build (Valve: do not ship it)
- Missing executable, or a missing expected executable (`--expect-exe`)
- Missing Steam API library (`--require-steam-api`) and architecture
  mismatch between the executable and the Steam API library
- Non-system DLLs referenced by PE import tables but absent from the
  build folder
- Debug symbols (`.pdb`, `.dSYM`, …) and Unity `DoNotShip` folders
- Development leftovers: logs, crash dumps, `.DS_Store`, VCS folders
- Secret and private files (`.env`, key files, credentials) and secret
  patterns inside small text files — matched values are never printed
- Oversized files, total build size, and duplicate files (`--duplicates`)
- Empty files and folders, case-only filename collisions, Windows
  reserved names, missing executable permission bits, and file names
  that look like development builds
- Store/library artwork sizes with `--assets`: header 920x430, small
  462x174, main 1232x706, vertical 748x896, library capsule 600x900,
  library header 920x430, hero 3840x1240, transparent PNG logo
  (1280 wide or 720 tall), and at least 5 screenshots at 1920x1080+
  in 16:9
- Whether an AI disclosure file is prepared (`--ai-disclosure`),
  covering the Content Survey's Pre-Generated / Live-Generated
  categories

## Usage

```sh
python3 steam_release_doctor.py check path/to/build
python3 steam_release_doctor.py check path/to/build --assets path/to/art --format github
python3 steam_release_doctor.py init-config
```

Exit codes: `0` pass, `1` findings, `2` usage or I/O error. Output
formats: `text`, `json`, and `github` (GitHub Actions annotations).

## Known limitations

- Static checks only; the game is never executed.
- DLL checks read PE import tables, so libraries loaded dynamically at
  runtime are not seen.
- Not yet verified on a real Windows machine.
- Steam asset sizes can change; re-check the official Steamworks
  documentation before submitting.
