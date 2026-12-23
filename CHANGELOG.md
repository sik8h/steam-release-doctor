# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Secret scanning, store-copy, AI disclosure, and Steam Cloud draft
  checks no longer take minutes to hours on certain long or malformed
  text (for example a long run of `-eyJ` or `a-a-a-`, or a draft full
  of unclosed `<!--`).
- This changelog lists 1.5.0, 1.6.0, and 1.7.0 separately; their
  entries had been left under Unreleased.

### Changed

- The GitHub Action uses `actions/setup-python@v7` (needs runner
  2.327.1 or newer on self-hosted runners).

### Added

- CI runs the tests on Linux and Windows with Python 3.9 and 3.13.

## [1.7.0] - 2026-12-21

### Added

- Added an artwork completeness profile (`--assets-profile
  default|release`, config key `assets_profile`). The default profile
  is unchanged: the Shortcut Icon, App Icon and Event Cover are checked
  only when present. The `release` profile additionally reports each
  of those three Valve-Required assets missing as an SRD025 error, on
  top of the capsules, library artwork and 5+ screenshots that are
  always required; Page Background, Bundle Header, Event Header and
  the Mac icon stay optional. `release` without `--assets` is a usage
  error, shell completion covers the new option and its values, and
  the HTML contact sheet drops the "(optional)" label and shows
  missing cards for the three slots under `release`. A corrupt or
  wrong-format Shortcut Icon (garbage PNG/ICO, a GIF, JPEG bytes
  under a `.png` name) does not count as present, so `release`
  reports it missing (SRD025) on top of the SRD032 warning.

- Added Steam review checklist checks (new check codes SRD087-SRD088):
  a single huge executable of around 2 GB or more (warning), and
  external installer/downloader traces such as setup, installer,
  downloader, bootstrap, patcher, or updater programs and `.msi`,
  `.pkg`, or `.dmg` packages (warning), in both the build folder and
  the final depot set. Known common redistributable installers and
  installers run by an InstallScript are excluded. 136 check codes in
  total.

- Added platform, architecture, and language declaration cross-checks
  to `--store-copy` (new check codes SRD089-SRD091): `Platforms`,
  `Languages`, and `System requirements` sections are checked against
  the executables in the build. A declared platform with no matching
  executable is a warning (an undeclared platform's executable is
  info), 64-bit, Apple Silicon, Intel Mac, or ARM64 claims that no
  executable satisfies are warnings, and unknown, duplicate, or
  English-missing language names are warnings while a declared
  language with no file-name evidence is info. 139 check codes in
  total.

- Extended the AI disclosure draft check (more SRD036 warnings): the
  kind of generated content is not named, a live external service does
  not say how its cost is charged, or live generation covers adult-only
  sexual content. A draft that only mentions coding or productivity
  tools counts as "none used".

## [1.6.0] - 2026-12-20

### Added

- Extended the HTML mockups: screenshot thumbnails switch the featured
  screenshot (up to five), the library detail offers five logo positions
  and a safe-area toggle, and a present Page Background is applied behind
  the store page top.
- Added store-copy draft checks (`--store-copy`, config key `store_copy`,
  new check codes SRD064-SRD071): missing/unreadable/empty draft (error),
  TODO/TBD placeholders, price/discount and date/release expressions,
  description links/contacts and support contact, tag count/duplicates,
  short-description and `About` problems, and missing game name or
  English copy (warnings).
- Added achievement icon checks, only when icons are present
  (`achievements/` subfolder or `_ACHIEVED` / `_UNACHIEVED` file names;
  new check codes SRD072-SRD075): pair
  mismatches, icon count, byte-identical icon reuse, and
  format/non-square/under-64px icons; corrupt icons reuse SRD032.
- Added Steam Cloud configuration draft checks (`--cloud-config`, config
  key `cloud_config`, new check codes SRD076-SRD081): missing, unreadable,
  or invalid JSON draft, byte quota and max files, root paths and
  subdirectories, file patterns, OS restrictions and root overrides, and
  expected save files.
- Added disclosure-section checks to `--store-copy` (new check codes
  SRD082-SRD085): undecided EULA / third-party account / DRM / anti-cheat
  disclosures, link-only or very short EULA, provider-less third-party
  account, service-less DRM/anti-cheat, and contradictions with
  anti-cheat/DRM files or `EULA*.txt` in the build.
- Added redistributable package estimation (new check code SRD086, info,
  one finding per package and architecture): VC++ 2005-2022, DirectX
  June 2010, .NET Framework, and modern .NET. Unshipped redistributable
  DLLs are reported as SRD086 info instead of missing-DLL errors, since
  declaring the package in Steamworks' Redistributables tab also
  resolves them. 134 check codes in total.

## [1.5.0] - 2026-12-19

### Added

- Added seven approximate store/library mockups to the HTML artwork
  preview: store page top, search/list row, home carousel, sale card,
  library grid, recently played, and library detail with the logo
  overlaid on the hero and a safe-area guide. Each slot's
  representative image is embedded once and shared between the contact
  sheet and the mockups.
- Added present-only checks for the Shortcut Icon (256x256 or 512x512
  ICO/PNG) and the Mac icon (256x256 or 512x512 ICNS): wrong sizes are
  SRD026 errors, wrong formats or corrupt containers SRD032 warnings.
- The GitHub Action publishes `errors`, `warnings`, `infos`, and
  `suppressed` counts as step outputs, also when the check fails.

## [1.4.0] - 2026-12-19

### Added

- Added an artwork preview contact sheet to the HTML report when
  `--assets` is given: one card per artwork slot with the actual image
  embedded, file name, actual and required dimensions, format, size,
  and status. Missing slots show an empty placeholder, the Small
  capsule is also shown at Steam's generated 184×69 and 120×45 sizes,
  and the logo sits on a transparency checkerboard. Only PNG/JPG
  images are embedded, up to 5 MiB per file and 20 MiB in total (at
  most 10 screenshots), with omissions explained.
- Added checks for optional artwork, only when present (a missing file
  is not an error): Page Background 1438×810, Bundle Header 707×232,
  App Icon 184×184 JPG, Event Cover 800×450, and Event Header
  1920×622. Wrong dimensions are an error (SRD026); a non-JPG App Icon
  is a warning (SRD032).
- Added build-folder checks SRD061-SRD063 (111 check codes in total;
  build-folder codes are now SRD001-SRD063 and SteamPipe codes
  SRD100-SRD147): debug CRT DLLs such as `MSVCP*D.dll`,
  `VCRUNTIME*D.dll`, and `ucrtbased.dll`, whether shipped or imported
  (warning); mismatched Unity `<name>.exe` / `<name>_Data` pairs
  (warning); and 32-bit-only Mach-O binaries (error).

### Changed

- Improved performance on large builds through narrower secret-scan
  pre-filters, pre-compiled depot-path checks, and cached path-segment
  classification.

### Fixed

- Fixed audit findings across build leftovers, InstallScript,
  FileProperties, and the final depot set, including destination-path
  classification and non-regular mapped files.

## [1.3.0] - 2026-12-19

### Added

- Added store description asset checks (new check codes SRD054-SRD060;
  build-folder codes are now SRD001-SRD060 and SteamPipe codes
  SRD100-SRD146, 107 check codes in total). Description assets (file
  names containing `description`, or files under a `description/`
  subfolder of the `--assets` folder) are checked against Valve's
  official description-asset rules, all as warnings: unsupported format
  (supported formats are PNG, JPG, GIF, WEBP, MP4, and WEBM), image
  width below the recommended 1170 px or above 4096 px, an individual
  image of 5 MB or more, an animation longer than 12 seconds,
  screenshots plus description GIFs totaling 15 MB or more, and
  unparseable files.

### Changed

- Improved the HTML report: long paths now wrap inside the findings
  table instead of widening it, and the table includes column scopes
  and a caption for screen readers.
- Improved shell completion for bash, zsh, and fish: `--format` and
  `--fail-on` values are completed in all three shells, `-h` is
  included, file paths complete where a path is expected, and shell
  names are only offered in the `completion` argument position.

## [1.2.1] - 2026-12-19

### Fixed

- Fixed a biased frame-rate estimate for long variable-frame-rate
  (VFR) WMV trailers. The estimate only sampled the first 10 seconds
  of packets, so a trailer whose frame rate changed later could get a
  false SRD049 warning or miss a real one.

## [1.2.0] - 2026-12-19

### Added

- WMV/ASF trailer files now get their internal specifications checked
  (resolution, aspect ratio, frame rate, bitrate, codecs, and audio
  sample rate), instead of only a magic-byte check. The same trailer
  warning codes (SRD044-SRD053) apply.

## [1.1.0] - 2026-12-19

### Added

- Added a [pre-commit](https://pre-commit.com/) hook
  (`.pre-commit-hooks.yaml`) that runs `steam-release-doctor check` on
  the build folder given in `args`.
- Extended the store-asset checks with trailer and screenshot checks
  based on Valve's official trailer and graphical-asset documentation
  (new check codes SRD044-SRD053; build-folder codes are now
  SRD001-SRD053 and SteamPipe codes SRD100-SRD146, 100 check codes in
  total). Most trailer rules are Valve recommendations and are reported
  as warnings; WMV files only get a magic-byte check.

## [1.0.2] - 2026-12-19

### Changed

- Improved check performance on large builds: the secret-content scan
  and depot file listing are faster on large builds with many files.

## [1.0.1] - 2026-12-19

### Fixed

- Fixed a crash when parsing a VDF build script with very deep section
  nesting (around 1,000 levels). Such input is now reported as a parse
  error finding instead of raising `RecursionError` with a traceback.
  Found by fuzzing the VDF, PE, and image-header parsers with mutated
  inputs; the PE and image parsers showed no crashes.

## [1.0.0] - 2026-12-19

### Changed

- Declared the 1.x stability contract: command names, options, exit codes
  (0/1/2), check codes (`SRDxxx`), and JSON schema keys will not change in
  a breaking way within 1.x. New checks and options may still be added,
  and any severity change to an existing check will be called out here.
- Check code ranges at 1.0.0: build folder SRD001-SRD043, SteamPipe
  scripts SRD100-SRD146 (including the baseline code SRD140).

### Summary of what 1.0.0 includes

- Build folder checks: `steam_appid.txt`, executable and Steam API library
  presence and architecture, PE import DLL dependencies, debug symbols and
  `DoNotShip` folders, development leftovers, secret/private files and
  secret patterns (values never printed), oversized and duplicate files,
  case-only filename collisions, and Windows reserved names.
- Store/library artwork size checks (`--assets`) and AI disclosure
  readiness checks (`--ai-disclosure`) against Valve's published specs.
- SteamPipe build script checks (`check-scripts`, `check --scripts`):
  VDF parsing with duplicate keys, AppID/DepotID consistency, `SetLive`,
  file mapping/exclusion semantics, and the final depot file set.
- Output formats `text`, `json`, `github`, `sarif`, and `html`, plus
  `--output`, baseline suppression (`--baseline` / `--write-baseline`),
  config files, and shell completion generation.

## [0.6.0] - 2026-12-19

### Added

- Extended config keys: `assets`, `ai_disclosure`, `require_ai_disclosure`,
  `scripts`, `scan_content`, and `duplicates`, in addition to the existing
  keys. Relative paths in a config file are resolved relative to the config
  file's folder, and command-line options override config values.
- `check-scripts --config FILE` support (the `scan_content` and `fail_on`
  keys apply).
- `completion bash|zsh|fish` command that prints a shell completion script
  to standard output.

## [0.5.0] - 2026-12-19

### Added

- `check-scripts --scan-content` (also usable as
  `check --scripts <path> --scan-content`): opt-in scan of the final mapped
  depot files' contents for secret-looking patterns. It is off by default,
  matched secret values are never printed, and large files are only
  partially scanned, which is reported as info.
- Warnings when the final depot file set contains no executable (which can
  still be fine for a content-only depot), and when development leftovers or
  other debug symbols (`.ilk`, `.dSYM`, `.debug`) are mapped into a depot.

## [0.4.0] - 2026-12-19

### Added

- `--format html` output: a single self-contained HTML report with no
  external resources, containing a summary and a findings table, with
  baseline-suppressed findings in a collapsed section.
- `--output FILE` to write the report to a file in any output format, for
  example to save the HTML report as a CI artifact. A file that cannot be
  written is an error and exits with code 2.

## [0.3.0] - 2026-12-19

### Added

- `--format sarif` output (SARIF 2.1.0), suitable for uploading to GitHub
  code scanning so findings appear in the repository Security tab.
- `--write-baseline FILE` to record the current findings as baseline JSON.
- `--baseline FILE` to suppress findings whose check code and path match a
  baseline entry, so CI only fails on new problems. The number of
  suppressed findings is always shown, baseline entries that no longer match
  any finding are reported as info, and a malformed baseline file exits
  with code 2.

## [0.2.0] - 2026-12-19

### Added

- `check-scripts <path>` command that statically checks SteamPipe VDF build
  scripts (a single script file, or a folder containing `app_build*.vdf`)
  before running SteamCMD, plus a `check --scripts <path>` option that runs
  the same script checks together with the build-folder checks. Output
  formats, `--fail-on`, and exit codes match `check`.
- VDF parsing that preserves duplicate keys (`FileMapping`, `FileExclusion`,
  and similar), with syntax errors reported instead of silently dropped.
- `AppID` / `Depots` / `DepotID` consistency checks between the app script
  and each depot script.
- `ContentRoot` existence checks; relative paths are resolved from the
  script folder, and a depot-level `ContentRoot` override is resolved from
  the app script folder.
- Error when `SetLive` is `default`; warnings for `Preview` and `Local`
  builds.
- `FileMapping` matching, `Recursive`, and `FileExclusion` checks, including
  mappings that match nothing and files under `ContentRoot` that no depot
  maps.
- Final per-depot file-set checks for leftovers that must not ship:
  `steam_appid.txt`, `*.pdb` debug symbols, secret files, and Unity
  `*_DoNotShip` folders.
- `InstallScript` checks (file exists, is included by a mapping, contains a
  `Run Process` section), `FileProperties` checks, unknown-key (possible
  typo) warnings, and script file-name convention checks
  (`app_build_<AppID>` / `depot_build_<DepotID>`).
- Example SteamPipe scripts under `example/steam-scripts/` (placeholder IDs
  `1234560` / `1234561`, not real App or Depot IDs).

## [0.1.0] - 2026-12-19

### Added

- `check` command that statically inspects a Steam build folder before upload.
- Error when `steam_appid.txt` is left in the build.
- Executable detection, including `--expect-exe` for a required executable name.
- Steam API library presence (`--require-steam-api`) and architecture match checks.
- Missing non-system DLL detection from the PE import table of Windows executables.
- Debug symbol and Unity `*_DoNotShip` /
  `*_BackUpThisFolder_ButDontShipItWithYourGame` folder detection.
- Development leftover detection (`.log`, `.dmp`, `.DS_Store`, and similar files).
- Secret file (`.env`, private key files) and secret-pattern detection in text
  files, without ever printing matched secret values.
- Oversized file (`--max-file-mb`), total build size (`--max-total-mb`), and
  duplicate file (`--duplicates`) checks.
- Empty file/folder, case-insensitive filename collision, Windows reserved
  name, executable permission bit, and development/debug build file-name checks.
- `--assets` artwork size checks for store and library capsules, hero, logo,
  and screenshots, following Valve's Steamworks documentation sizes current
  since August 2024.
- `--ai-disclosure` / `--require-ai-disclosure` checks that an AI disclosure
  draft (Pre-Generated / Live-Generated) is prepared for Steam's Content Survey.
- `--config` support and an `init-config` command that writes a config template.
- `--format text|json|github` output, `--fail-on error|warning|never`
  severity control, `--ignore` glob patterns, and `--version`.
- Exit codes: 0 (pass), 1 (findings), 2 (usage or I/O error).
- Documentation in English, Korean, Japanese, Simplified Chinese, and Spanish.
- Special-file, empty `.app`, DLL-location, and bounded secret-scan (4 MiB; 512 KiB head/tail) checks.
