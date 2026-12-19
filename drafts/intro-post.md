# Intro post draft (forum / itch.io — not published)

<!-- Posting note: the store/library mockups below are in the local
Unreleased section of CHANGELOG.md, not in public 1.4.0. Post this
draft only after a release that includes them, or remove that
paragraph first. -->

Title idea: steam-release-doctor 1.4 — a pre-flight check for your Steam build folder, store assets, and SteamPipe scripts

Hi everyone,

I made a small open-source CLI that checks a Steam build folder, its
store assets, and its SteamPipe scripts right before upload. It exists
because the mistakes that hurt at release are usually mechanical: a
`steam_appid.txt` that should never ship, a DLL that only exists on
the build machine, debug symbols in the depot, a capsule image
exported at last year's size, or a trailer in a format Steam will
struggle to convert.

Point it at your build folder:

```sh
python3 steam_release_doctor.py check path/to/build
python3 steam_release_doctor.py check-scripts path/to/steam-scripts
```

It runs 111 checks (stable codes `SRD001`–`SRD063` for builds and
assets, `SRD100`–`SRD147` for SteamPipe scripts) and reports, among
other things:

- `steam_appid.txt` left in the build or mapped into a depot
- Missing executable, missing Steam API library, or an architecture
  mismatch between them — including bundled DLLs whose architecture
  does not match the executable that imports them
- Non-system DLLs named in PE import tables (including delay-load
  imports) but missing from the folder, or present only where the
  loader will not look
- Debug CRT DLLs (`MSVCP*D.dll`, `VCRUNTIME*D.dll`, `ucrtbased.dll`),
  whether shipped in the folder or only imported, mismatched Unity
  `<name>.exe` / `<name>_Data` pairs, and 32-bit-only Mach-O
  binaries, which Steam no longer accepts on macOS
- Debug symbols, Unity `DoNotShip` folders, logs, crash dumps, source
  and project files, archives, editor folders, and other development
  leftovers
- Secret/private files (`.env`, key files, credential files) and
  secret patterns in file contents — JSON and prefixed key names,
  UTF-16 files, and common token formats included. It never prints
  the matched values, only the pattern type
- Oversized or duplicate files, empty files, case-only filename
  collisions, Windows reserved names
- With `--assets`, store/library artwork sizes (header 920x430, small
  462x174, main 1232x706, vertical 748x896, library capsule 600x900,
  hero 3840x1240, transparent logo, 5+ screenshots at 1920x1080 16:9),
  including truncated or corrupt images that only look right by name.
  Optional artwork is checked when present, without erroring when it
  is absent: Page Background 1438x810, Bundle Header 707x232, App
  Icon 184x184 JPG, Event Cover 800x450, and Event Header 1920x622
- Trailers in the assets folder: container (MP4/MOV/WMV), resolution,
  aspect ratio, frame rate, bitrate, video/audio codecs, and audio
  sample rate, parsed from the file headers — fragmented MP4 and
  WMV/ASF included
- Store description assets (`description` files or a `description/`
  folder): format, recommended 1170px width, per-image size, and the
  12-second animation limit for GIF, MP4, WebM, and animated WebP
- With `--ai-disclosure`, whether your Content Survey AI answers
  (Pre-Generated / Live-Generated, including the guardrails text for
  live generation) are actually written down
- In SteamPipe scripts: `SetLive` misuse, mappings that match nothing,
  unmapped files, InstallScript and FileProperties problems, and what
  actually ends up in the final depot file set — judged by destination
  path, so renaming a secret file into the depot does not hide it.
  Platform-conditional entries (`[$WIN32]` and friends) are reported
  as information instead of being silently applied or ignored

The HTML report doubles as an artwork preview. With `--assets`, it
shows a contact sheet with one card per artwork slot — the actual
image embedded, file name, actual and required dimensions, format,
size, and status — with empty placeholders for missing slots, the
Small capsule also shown at Steam's generated 184x69 and 120x45
sizes, and the logo on a transparency checkerboard. On top of that,
seven approximate store/library mockups show the artwork in context:
store page top, search/list row, home carousel, sale card, library
grid, recently played, and library detail with the logo overlaid on
the hero and a safe-area guide. These are approximations for
checking legibility and cropping, not a pixel-perfect copy of
Steam's UI. Only PNG/JPG images are embedded, up to 5 MiB per file
and 20 MiB in total, so treat the report as containing your original
artwork.

Output is `text`, `json`, `github` annotations, `sarif` (SARIF 2.1.0,
with rule metadata, fingerprints, and baseline suppressions for code
scanning), or a self-contained `html` report, with exit codes 0
(pass), 1 (findings), and 2 (usage/IO error). Baseline suppression
lets CI fail only on new findings. A JSON config file, shell
completion for bash/zsh/fish, a pre-commit hook, and a GitHub Action
are included. The 1.x interface is stable: command names, options,
exit codes, check codes, and JSON schema keys will not break within
1.x. It is Python standard library only (3.9+), MIT licensed, and
unofficial — not affiliated with Valve.

Honest limitations: it is a static checker and never runs your game;
DLL checks read import tables, so runtime-loaded libraries are not
seen; secret scanning skips binary files and only samples the head
and tail of very large files; it has not yet been verified on a real
Windows machine; GitHub code scanning upload of its SARIF output has
not been tried end to end; script checks are local only and have not
been compared against an actual `steamcmd` upload, so conditional
tokens and some wildcard semantics follow documented assumptions;
the HTML mockups approximate Steam's layout and cannot guarantee how
Steam will crop, recompress, or display artwork; and Steam's asset
sizes can change, so always confirm against the official Steamworks
documentation before submitting.

Feedback and false-positive reports are welcome — especially from
Unity, Unreal, and Godot export folders, since each engine leaves
different things behind.
