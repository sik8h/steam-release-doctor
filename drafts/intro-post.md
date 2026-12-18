# Intro post draft (forum / itch.io — not published)

Title idea: steam-release-doctor 1.0 — a pre-flight check for your Steam build folder and SteamPipe scripts

Hi everyone,

I made a small open-source CLI that checks a Steam build folder and its
SteamPipe scripts right before upload. It exists because the mistakes
that hurt at release are usually mechanical: a `steam_appid.txt` that
should never ship, a DLL that only exists on the build machine, debug
symbols in the depot, a capsule image exported at last year's size.

Point it at your build folder:

```sh
python3 steam_release_doctor.py check path/to/build
python3 steam_release_doctor.py check-scripts path/to/steam-scripts
```

It reports, among other things:

- `steam_appid.txt` left in the build
- Missing executable, missing Steam API library, or an architecture
  mismatch between them
- Non-system DLLs named in PE import tables but missing from the folder
- Debug symbols, Unity `DoNotShip` folders, logs, crash dumps, and
  other development leftovers
- Secret/private files (`.env`, key files) and secret patterns in file
  contents — it never prints the matched values
- Oversized or duplicate files, empty files, case-only filename
  collisions, Windows reserved names
- With `--assets`, store/library artwork sizes (header 920x430, small
  462x174, main 1232x706, vertical 748x896, library capsule 600x900,
  hero 3840x1240, transparent logo, 5+ screenshots at 1920x1080 16:9)
- With `--ai-disclosure`, whether your Content Survey AI answers
  (Pre-Generated / Live-Generated) are actually written down
- In SteamPipe scripts: `SetLive` misuse, mappings that match nothing,
  unmapped files, and what actually ends up in the final depot file set

Output is `text`, `json`, `github` annotations, `sarif`, or a
self-contained `html` report, with exit codes 0 (pass), 1 (findings),
and 2 (usage/IO error). Baseline suppression lets CI fail only on new
findings. Version 1.0.0 declares a stable 1.x interface: command names,
options, exit codes, check codes, and JSON schema keys will not break
within 1.x. It is Python standard library only (3.9+), MIT licensed,
and unofficial — not affiliated with Valve.

Honest limitations: it is a static checker and never runs your game;
DLL checks read import tables, so runtime-loaded libraries are not
seen; it has not yet been verified on a real Windows machine; script
checks are local only and have not been compared against an actual
`steamcmd` upload; and Steam's asset sizes can change, so always
confirm against the official Steamworks documentation before
submitting.

Feedback and false-positive reports are welcome — especially from
Unity, Unreal, and Godot export folders, since each engine leaves
different things behind.
