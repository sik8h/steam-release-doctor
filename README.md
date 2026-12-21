# steam-release-doctor

[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md)

A pre-release checklist CLI for Steam builds. Point it at the folder you are
about to upload and it statically checks for the mechanical mistakes that
commonly slip into a depot: a leftover `steam_appid.txt`, missing DLLs, debug
symbols, secret files, wrong capsule sizes, and a missing AI disclosure draft.

This is an unofficial tool. It is not affiliated with or endorsed by Valve.

## Requirements

- Python 3.9 or newer
- No third-party dependencies (Python standard library only)

## Install and run

Clone the repository and run it directly:

```bash
python3 steam_release_doctor.py check <build_dir>
```

Or install it and use the console command:

```bash
pip install .
steam-release-doctor check <build_dir>
```

## Usage

```text
steam-release-doctor check <build_dir> [options]
steam-release-doctor check-scripts <path> [options]
steam-release-doctor init-config [path]
steam-release-doctor completion bash|zsh|fish
steam-release-doctor --version
```

`check` options:

| Option | Meaning |
| --- | --- |
| `--assets DIR` | Also check store/library artwork in `DIR` (see sizes below) |
| `--assets-profile default\|release` | Artwork completeness profile (default `default`); `release` also reports a missing Shortcut Icon, App Icon or Event Cover as an error (requires `--assets`) |
| `--ai-disclosure FILE` | Check that an AI disclosure draft file is prepared |
| `--require-ai-disclosure` | Treat a missing AI disclosure draft as an error |
| `--store-copy FILE` | Check a store-page copy draft file (see below) |
| `--cloud-config FILE` | Check a Steam Cloud configuration draft file (see below) |
| `--config FILE` | Read settings from a config file (see `init-config`) |
| `--format text\|json\|github\|sarif\|html` | Output format (default `text`) |
| `--fail-on error\|warning\|never` | Lowest severity that makes the exit code 1 |
| `--max-file-mb N` | Warn about individual files larger than `N` MB |
| `--max-total-mb N` | Warn when the whole build is larger than `N` MB |
| `--expect-exe NAME` | Require an executable with this name |
| `--require-steam-api` | Require the Steam API library to be present |
| `--ignore GLOB` | Ignore paths matching this glob pattern |
| `--duplicates` | Also report duplicate files wasting depot space |
| `--scripts PATH` | Also check SteamPipe VDF scripts at `PATH` (see below) |
| `--scan-content` | With `--scripts` (or `check-scripts`): scan mapped file contents for secret patterns (opt-in, see below) |
| `--baseline FILE` | Suppress known findings recorded in baseline `FILE` (see below) |
| `--write-baseline FILE` | Record the current findings as baseline JSON in `FILE` |
| `--output FILE` | Write the report to `FILE` instead of standard output (see below) |

`init-config [path]` writes a config template you can edit and pass back with
`--config`. Config keys are `ignore`, `expect_exe`, `max_file_mb`,
`max_total_mb`, `require_steam_api`, `fail_on`, `assets`, `assets_profile`, `ai_disclosure`,
`require_ai_disclosure`, `store_copy`, `cloud_config`, `scripts`, `scan_content`, and
`duplicates`.
Relative paths in a config file are resolved relative to the config file's
folder, and command-line options override config values. `check-scripts`
also accepts `--config` (the `scan_content` and `fail_on` keys apply).
Boolean config keys can also be turned off from the command line with
`--no-duplicates`, `--no-scan-content`, `--no-require-steam-api`, and
`--no-require-ai-disclosure`, even when the config file enables them.

`completion bash|zsh|fish` prints a shell completion script to standard
output, for example `source <(steam-release-doctor completion bash)`. The
scripts complete commands, options (including `-h`), `--format` and
`--fail-on` values, and file paths.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No findings at or above the `--fail-on` severity |
| 1 | Findings at or above the `--fail-on` severity |
| 2 | Usage or I/O error (for example, the build folder does not exist) |

## What it checks

### Build folder

- `steam_appid.txt` left in the build (error). Valve's documentation says not
  to ship this development file; it overrides the App ID Steam provides.
- No executable found, or the `--expect-exe` executable is missing. An
  empty `.app` bundle does not count as an executable: it needs an executable
  under `Contents/MacOS`.
- Steam API library missing (with `--require-steam-api`), or its architecture
  does not match the executable.
- Non-system DLLs imported by a Windows executable (PE import table): an
  error if the DLL is absent from the build entirely, and a warning if it is
  present only in a different folder than the executable (loader search-path
  problem).
- Redistributable packages your imports imply (SRD086, info, one finding
  per package and architecture): VC++ 2005-2022, DirectX June 2010,
  .NET Framework, and modern .NET. Unshipped redistributable DLLs are
  reported here instead of as missing-DLL errors, since declaring the
  package in Steamworks' Redistributables tab also resolves them;
  shipped copies and bundled installers are noted.
- A single huge executable of around 2 GB or more (SRD087, warning),
  and external installer/downloader traces such as setup, installer,
  downloader, bootstrap, patcher, or updater programs and `.msi`,
  `.pkg`, or `.dmg` packages (SRD088, warning). Known common
  redistributable installers and installers run by an InstallScript
  are excluded.
- Debug symbols and Unity `*_DoNotShip` / `*_BackUpThisFolder_ButDontShipItWithYourGame`
  folders.
- Debug CRT DLLs such as `MSVCP*D.dll`, `VCRUNTIME*D.dll`, and
  `ucrtbased.dll`, whether shipped or imported (SRD061, warning);
  mismatched Unity `<name>.exe` / `<name>_Data` pairs (SRD062, warning);
  and 32-bit-only Mach-O binaries, which macOS no longer runs
  (SRD063, error).
- Development leftovers such as `.log`, `.dmp`, `.DS_Store`, and similar files.
- Special files such as FIFOs and device files, reported as warnings and
  skipped without being opened.
- Secret files (`.env`, private key files) and secret-looking patterns in
  file contents. Files up to 4 MiB are scanned regardless of extension, except
  binary files containing NUL bytes, which are skipped. For larger files, only
  the first and last 512 KiB are scanned, and that partial scan is reported as
  info. Matched secret values are never printed.
- Oversized individual files, total build size, and (with `--duplicates`)
  duplicate files.
- Empty files and empty folders.
- Case-insensitive filename collisions and Windows reserved names
  (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- Missing executable permission bit on Linux/macOS binaries.
- File names that look like development or debug builds.

### Store and library artwork (`--assets`)

Artwork files are identified by file-name keywords: `header`, `small`,
`main`, `vertical`, `library_capsule`, `library_header`, `hero`, `logo`,
and `screenshot`. Expected sizes follow Valve's Steamworks documentation
(current since August 2024; older dimensions are no longer accepted):

| Asset | Size |
| --- | --- |
| Header capsule | 920×430 |
| Small capsule | 462×174 |
| Main capsule | 1232×706 |
| Vertical capsule | 748×896 |
| Library capsule | 600×900 |
| Library header | 920×430 |
| Library hero | 3840×1240 |
| Library logo | PNG, 1280 px wide and/or 720 px tall, with transparency |
| Screenshots | At least 5, each at least 1920×1080, 16:9 |

Trailers in the same folder (file names containing `trailer`, or
`.mp4`/`.mov`/`.wmv` files) are also checked (SRD044-SRD053). Most
trailer rules are Valve recommendations, so they are warnings: container
not `.mp4`/`.mov`/`.wmv`, unparseable metadata, resolution above
1920×1080, aspect ratio other than 16:9 or 4:3, frame rate outside the
30/60 fps families, average bitrate below 5,000 Kbps, video/audio codecs
other than H.264/AAC, and audio sample rates other than 44/44.1/48 kHz.
No trailer at all is reported as info, duplicate screenshots as a
warning. WMV/ASF files also get their internal specifications checked
(resolution, aspect ratio, frame rate, bitrate, codecs, and audio
sample rate).

Store description assets in the same folder (file names containing
`description`, or files under a `description/` subfolder) are also checked
(SRD054-SRD060), all as warnings: unsupported format (supported formats are
PNG, JPG, GIF, WEBP, MP4, and WEBM), image width below the recommended
1170 px or above 4096 px, an individual image of 5 MB or more, an animation
longer than 12 seconds, screenshots plus description GIFs totaling 15 MB or
more, and unparseable files. If there are no description assets, these checks
are skipped.

Optional artwork in the same folder is checked only when present, so a
missing file is not an error: Page Background 1438×810, Bundle Header
707×232, App Icon 184×184 JPG, Event Cover 800×450, and Event Header
1920×622. A present file with the wrong dimensions is an error
(SRD026); a non-JPG App Icon is a warning (SRD032).

With `--assets-profile release` (config key `assets_profile`), the
Shortcut Icon (256×256 or 512×512 ICO/PNG), App Icon and Event Cover
— all marked Required in Valve's graphical-assets overview — must also
be present: a missing one is an error (SRD025), on top of the capsules,
library artwork and 5+ screenshots that are always required. The
default profile keeps the present-only behaviour above, and Page
Background, Bundle Header, Event Header and the Mac icon stay optional
in both profiles. A corrupt or wrong-format Shortcut Icon does not
count as present. `release` without `--assets` is a usage error.

Achievement icons in the same folder are also checked only when present
(an `achievements/` subfolder, or file names ending in `_ACHIEVED` /
`_UNACHIEVED`); with no such icons, nothing is reported. Pair mismatches
are SRD072, the icon count is SRD073 (summary info, a warning above 100
achievements, and an error above 5,000), byte-identical icon reuse is
SRD074, and format, non-square, or under-64px icons are SRD075 warnings
(with size guidance as info); corrupt icons reuse SRD032.

### AI disclosure (`--ai-disclosure`)

Steam's Content Survey asks whether your game contains Pre-Generated AI
content (made with AI tools during development and shipped with the game) or
Live-Generated AI content (created by AI while the game runs). This tool only
checks that you have prepared a disclosure draft file describing that; it does
not submit the survey for you.

### Store copy (`--store-copy`)

`--store-copy FILE` checks a store-page copy draft (SRD064-SRD071).
Use labelled sections (`Name`, `Short description`, `About`, `Tags`,
`Support`; Korean labels and Markdown headings also work, and unlabelled
text counts as `About`). A missing, unreadable, or empty file is an
error (SRD064); the rest are warnings: TODO/TBD placeholders (SRD065),
price or discount expressions (SRD066), date or release expressions
(SRD067), links or contact details in the description and a support
section with no contact detail (SRD068), missing, too few, too many,
or duplicate tags (SRD069), a missing or overlong short description,
markup, or a missing `About` section (SRD070), and a missing game name
or no English copy (SRD071). These are heuristics, so in-game prices or
story dates can be false positives; suppress confirmed cases with a
baseline.

Disclosure sections (`EULA`, `Third-party account`, `DRM`, `Anti-cheat`,
`Legal lines`; Korean labels also work) are checked too (SRD082-SRD085):
undecided disclosures (info when all are absent, warning when some are
missing), an EULA that is only a link or very short or mentioned in the
legal lines, a third-party account with no provider name, and DRM or
anti-cheat with no service name. If the build contains anti-cheat/DRM
files or an `EULA*.txt` while the draft says `none`, that contradiction
is a warning.

Platform, architecture, and language declarations (`Platforms`,
`Languages`, and `System requirements` sections; Korean labels also
work) are cross-checked against the executables in the build
(SRD089-SRD091): a declared platform with no matching executable is a
warning (an undeclared platform's executable is info), 64-bit, Apple
Silicon, Intel Mac, or ARM64 claims that no executable satisfies are
warnings, and unknown, duplicate, or English-missing language names are
warnings while a declared language with no file-name evidence is info.

### Steam Cloud (`--cloud-config`)

`--cloud-config FILE` checks a Steam Cloud configuration draft in JSON
(SRD076-SRD081; config key `cloud_config`). It covers a
missing/unreadable/invalid draft (SRD076), byte quota and max files
(SRD077), root paths and subdirectories (SRD078), file patterns
(SRD079), OS restrictions and root overrides (SRD080), and expected
save files (SRD081). It does not read your Steamworks settings or sync
any files.

### SteamPipe build scripts (`check-scripts`, `--scripts`)

`check-scripts <path>` statically checks SteamPipe VDF build scripts before
you run SteamCMD. `<path>` is either a single script file or a folder
containing `app_build*.vdf` scripts. `check --scripts <path>` runs the same
script checks together with the build-folder checks. Output formats
(`--format`), `--fail-on`, and the exit-code contract are the same as for
`check`.

- VDF syntax errors, and duplicate keys (such as repeated `FileMapping` or
  `FileExclusion` entries) are preserved and checked, not silently dropped.
- `AppID`, `Depots`, and `DepotID` consistency between the app script and
  each depot script.
- `ContentRoot` must exist. Relative paths are resolved from the script
  folder; a depot-level `ContentRoot` override is also resolved from the app
  script folder.
- `SetLive` set to `default` is an error (the default branch cannot be set
  live from a script). `Preview` and `Local` builds produce warnings.
- `FileMapping` matching, `Recursive`, and `FileExclusion` patterns: mappings
  that match nothing, and files under `ContentRoot` that no depot maps, are
  reported.
- The final file set of each depot is checked for leftovers that must not
  ship: `steam_appid.txt`, `*.pdb` debug symbols, secret files, and Unity
  `*_DoNotShip` folders. Mapped development leftovers (such as `.log` and
  `.DS_Store`) and other debug symbols (`.ilk`, `.dSYM`, `.debug`) produce
  warnings, as does a final depot set that contains no executable at all
  (which can still be fine for a content-only depot).
- With `--scan-content` (opt-in, off by default), the contents of the final
  mapped files are also scanned for secret-looking patterns, using the same
  rules as the build-folder scan: matched secret values are never printed,
  and large files are only partially scanned, which is reported as info.
  It works with both `check-scripts --scan-content` and
  `check --scripts <path> --scan-content`.
- `InstallScript` files must exist, be included by a mapping, and contain a
  `Run Process` section. `FileProperties` entries and unknown keys (possible
  typos) are reported, as are script file names that break the
  `app_build_<AppID>` / `depot_build_<DepotID>` convention.

Example scripts are in `example/steam-scripts/`. The IDs `1234560` and
`1234561` there are placeholders, not real App or Depot IDs; replace them
with your own.

## CI example (GitHub Actions)

```yaml
- name: Check Steam build folder
  run: |
    python3 steam_release_doctor.py check build/windows \
      --assets marketing/steam \
      --ai-disclosure docs/ai-disclosure.md \
      --require-ai-disclosure \
      --format github
```

With `--format github`, findings are emitted as GitHub Actions annotations,
and the exit code fails the job when findings reach the `--fail-on` severity.

The repository also ships a composite GitHub Action that runs the same check:

```yaml
- name: Check Steam build folder
  uses: sik8h/steam-release-doctor@main
  with:
    build-dir: build/windows
    assets: marketing/steam
    ai-disclosure: docs/ai-disclosure.md
    fail-on: error
    extra-args: --require-ai-disclosure
```

Action inputs:

- `build-dir` (required): path to the build folder to check.
- `assets`: optional path to the Steam store/library artwork folder.
- `ai-disclosure`: optional path to the AI disclosure declaration file.
- `fail-on`: severity that fails the check (`error`, `warning`, or `never`;
  default `error`).
- `extra-args`: extra arguments appended to the check command, split on
  whitespace with glob patterns left unexpanded. Only pass values you
  control; arguments containing spaces are not supported here.

## pre-commit

This repository also provides a [pre-commit](https://pre-commit.com/) hook
that runs `steam-release-doctor check` on your build folder. Add it to your
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/sik8h/steam-release-doctor
    rev: <commit-or-tag> # pin to a revision that contains the hook
    hooks:
      - id: steam-release-doctor
        args: [build/windows]
```

The hook does not receive staged filenames (`pass_filenames: false`) and
runs on every commit (`always_run: true`), so the build folder must be
given in `args`. Any other `check` options can be added there too, for
example `args: [build/windows, --assets, marketing/steam,
--require-ai-disclosure]`. The hook fails the commit when findings reach
the `--fail-on` severity (exit code 1); see Exit codes above.

## Baseline, SARIF, and HTML output

If your build already has known findings you cannot fix yet, record them
once as a baseline:

```bash
python3 steam_release_doctor.py check build/windows \
  --write-baseline baseline.json
```

Then pass the baseline in CI so only new problems fail the job:

```bash
python3 steam_release_doctor.py check build/windows \
  --baseline baseline.json --format github
```

- `--baseline FILE` suppresses findings whose check code and path match an
  entry in the baseline. The number of suppressed findings is always shown;
  nothing is suppressed silently. Baseline entries that no longer match any
  finding are reported as info, so you can prune them.
- A malformed baseline file is an error and exits with code 2.
- `--format sarif` emits SARIF 2.1.0, which can be uploaded to GitHub code
  scanning (for example with `github/codeql-action/upload-sarif`) so findings
  appear in the repository Security tab.
- `--format html` emits a single self-contained HTML report with no external
  resources: a summary plus a findings table, with baseline-suppressed
  findings in a collapsed section. Long paths wrap inside the table, and
  the table includes column scopes and a caption for screen readers.
  With `--assets`, it also includes an artwork preview contact sheet:
  one card per artwork slot with the actual image embedded, file name,
  actual and required dimensions, format, size, and status; missing
  slots show an empty placeholder, the Small capsule is also shown at
  Steam's generated 184×69 and 120×45 sizes, and the logo sits on a
  transparency checkerboard. Only PNG/JPG images are embedded, up to
  5 MiB per file and 20 MiB in total (at most 10 screenshots), with
  omissions explained. It also shows seven approximate store/library
  mockups using each slot's representative image: store page top,
  search/list row, home carousel, sale card, library grid, recently
  played, and library detail (hero with logo overlay and safe-area
  guide). These are approximations, not Steam's exact layout. The
  screenshot thumbnails switch the featured screenshot (up to five),
  the library detail offers five logo positions and a safe-area toggle,
  and a present Page Background is applied behind the store page top.
  The report therefore contains your original artwork; treat it
  accordingly when sharing.
- `--output FILE` writes the report to `FILE` in any output format. If the
  file cannot be written, the tool exits with code 2.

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

## Stability contract (1.x)

Version 1.0.0 declares a stable interface for the 1.x series:

- Command names, options, exit codes (0 pass, 1 findings, 2 usage/IO
  error), check codes (`SRDxxx`), and JSON schema keys will not change in
  a breaking way within 1.x.
- New checks and new options may be added in minor releases.
- If the severity of an existing check ever changes, the change will be
  called out explicitly in the CHANGELOG.
- Check code ranges: build folder SRD001-SRD091, SteamPipe scripts
  SRD100-SRD147 (including the baseline code SRD140), 139 check codes
  in total. Platform conditionals such as `[$WIN32]` cannot be
  evaluated locally, so conditional entries are reported as
  SRD147 info and are not treated as unconditional.
- JSON output keys: top level `tool`, `version`, `build_dir`, `summary`,
  `findings`, `suppressed_findings`; `summary` has `files`, `total_bytes`,
  `errors`, `warnings`, `infos`, `suppressed`; each finding has `code`,
  `severity`, `path`, `message`, `hint`. For `check-scripts`, the
  `build_dir` value is the scripts folder path.

## Limitations

- Static checks only: the tool never runs your game.
- The DLL check reads the PE import table, so libraries loaded dynamically at
  runtime are not seen.
- Secret-pattern scanning of files larger than 4 MiB covers only the first and
  last 512 KiB, so a secret hidden in the middle of a large file may be
  missed.
- Script checks are local only: whether depots are registered in App Admin,
  included in packages, or whether a `SetLive` branch exists cannot be
  verified locally.
- Not yet verified on a real Windows machine.
- Valve can change asset sizes and survey wording at any time. Re-check the
  official documentation before submitting.

## Official documentation

- Graphical assets overview: https://partner.steamgames.com/doc/store/assets
- Content Survey (including AI disclosure): https://partner.steamgames.com/doc/gettingstarted/contentsurvey
- Steamworks API overview (including `steam_appid.txt`): https://partner.steamgames.com/doc/sdk/api
- Uploading to Steam (SteamPipe scripts): https://partner.steamgames.com/doc/sdk/uploading
- Install scripts: https://partner.steamgames.com/doc/sdk/installscripts

## License

MIT. See [LICENSE](LICENSE).
