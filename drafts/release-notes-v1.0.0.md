# steam-release-doctor 1.0.1 release notes (draft, not published)

> Draft only. This file has not been published anywhere.

steam-release-doctor is a pre-release checklist CLI for Steam builds. It
statically checks the folder and the SteamPipe scripts you are about to
upload for the mechanical mistakes that commonly slip into a depot.
Python standard library only, Python 3.9+, MIT license. Unofficial; not
affiliated with or endorsed by Valve.

## What changed in 1.0.1

1.0.1 is a patch release. It fixes a crash when parsing a VDF build
script with very deep section nesting (around 1,000 levels): such input
is now reported as a parse error finding instead of raising
`RecursionError` with a traceback. The fix came out of fuzzing the VDF,
PE, and image-header parsers with mutated inputs; the PE and image
parsers showed no crashes. No commands, options, exit codes, check
codes, or JSON schema keys changed.

## What 1.0.0 means

1.0.0 declares a stable interface for the 1.x series. Command names,
options, exit codes (0 pass, 1 findings, 2 usage/IO error), check codes
(`SRDxxx`), and JSON schema keys will not change in a breaking way within
1.x. New checks and new options may be added in minor releases, and any
severity change to an existing check will be called out in the CHANGELOG.

Check code ranges at 1.0.0: build folder SRD001-SRD043, SteamPipe
scripts SRD100-SRD146 (including the baseline code SRD140).

## What it checks

- Build folder: `steam_appid.txt` left in the build, missing executable,
  missing Steam API library or architecture mismatch, non-system DLLs
  named in PE import tables but missing from the folder, debug symbols,
  Unity `DoNotShip` folders, logs and other development leftovers,
  secret/private files and secret patterns (matched values are never
  printed), oversized or duplicate files, empty files, case-only filename
  collisions, and Windows reserved names.
- Store/library artwork (`--assets`): header 920x430, small 462x174, main
  1232x706, vertical 748x896, library capsule 600x900, library header
  920x430, hero 3840x1240, transparent logo, and at least 5 screenshots at
  1920x1080 or larger in 16:9.
- AI disclosure (`--ai-disclosure`): whether the Content Survey
  generative-AI answers (Pre-Generated / Live-Generated) are written down.
  The tool does not submit the survey.
- SteamPipe scripts (`check-scripts`, `check --scripts`): VDF parsing
  with duplicate keys preserved, AppID/DepotID consistency, ContentRoot
  existence, `SetLive` misuse, FileMapping/Recursive/FileExclusion
  semantics, unmapped files, InstallScript checks, and what actually ends
  up in the final depot file set. `--scan-content` additionally scans the
  mapped files' contents for secret-looking patterns (opt-in, off by
  default).

## Output and CI

Formats: `text`, `json`, `github` annotations, `sarif` (2.1.0, for
GitHub code scanning), and a self-contained `html` report. `--output`
writes any format to a file. Baseline suppression
(`--write-baseline` / `--baseline`) lets CI fail only on new findings;
the suppressed count is always shown. Config files and shell completion
generation (`completion bash|zsh|fish`) are supported.

## Honest limitations

- Static checks only: the tool never runs your game.
- The DLL check reads the PE import table, so libraries loaded
  dynamically at runtime are not seen.
- Secret-pattern scanning of files larger than 4 MiB covers only the
  first and last 512 KiB.
- Script checks are local only. Depot registration in App Admin, package
  inclusion, and `SetLive` branch existence cannot be verified locally,
  and results have not been compared against an actual `steamcmd` upload.
- Not yet verified on a real Windows machine.
- Valve can change asset sizes and survey wording at any time. Re-check
  the official Steamworks documentation before submitting.
