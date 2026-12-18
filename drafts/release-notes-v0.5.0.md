# steam-release-doctor 0.5.0 release notes (draft, not published)

> Draft only. This file has not been published anywhere.

steam-release-doctor is a pre-release checklist CLI for Steam builds. It
statically checks the folder you are about to upload for the mechanical
mistakes that commonly slip into a depot. Python standard library only,
Python 3.9+, MIT license. Unofficial; not affiliated with or endorsed by
Valve.

## What's new in 0.5.0

- **`--scan-content`** for `check-scripts` (also usable as
  `check --scripts <path> --scan-content`): an opt-in, off-by-default scan
  of the final mapped depot files' contents for secret-looking patterns,
  using the same rules as the build-folder scan. Matched secret values are
  never printed. Large files are only partially scanned, and that partial
  scan is reported as info instead of passing silently.

  ```text
  steam-release-doctor check-scripts steam/scripts --scan-content
  steam-release-doctor check build/windows --scripts steam/scripts --scan-content
  ```

- **Final depot set warnings**: a warning when the final file set of a depot
  contains no executable at all (which can still be fine for a content-only
  depot, so it is a warning, not an error), and warnings when development
  leftovers or other debug symbols (`.ilk`, `.dSYM`, `.debug`) are mapped
  into a depot.

## Limitations

- Static checks only; the tool never runs your game or SteamCMD.
- `--scan-content` is a pattern scan, not a guarantee: secrets in large
  files outside the scanned ranges, or in formats the patterns do not
  recognize, can still slip through.
- Not yet verified on a real Windows machine.

## Documentation

README in English, Korean, Japanese, Simplified Chinese, and Spanish.
