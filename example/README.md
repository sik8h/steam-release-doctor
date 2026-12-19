# Example

This folder shows how to wire steam-release-doctor into a release
checklist. It contains no real game files, no real App ID, and no
secrets — replace every placeholder with your own values.

## Files

- `steam-release-doctor.json` — example configuration with all 12
  supported keys: `ignore` (list of glob patterns), `max_file_mb`,
  `max_total_mb` (`0` means no total-size limit), `expect_exe` (list of
  executable file names that must exist), `require_steam_api` (boolean),
  `fail_on` (`error`, `warning`, or `never`), `assets` (path to the
  store/library artwork folder, or `null`), `ai_disclosure` (path to
  the AI disclosure draft, or `null`), `require_ai_disclosure`
  (boolean), `scripts` (path to the SteamPipe scripts, or `null`),
  `scan_content` (boolean), and `duplicates` (boolean). Path keys set
  to `null` disable that check.
- `ai-disclosure.example.md` — template for preparing your Steamworks
  Content Survey answers about generative AI. It is an example, not a
  submission. Keep the section that applies (Pre-Generated,
  Live-Generated, or no generative AI content), delete the rest, and
  replace every `TODO`.
- `steam-scripts/` — example SteamPipe build scripts
  (`app_build_1234560.vdf` and `depot_build_1234561.vdf`). The App ID
  and Depot ID are placeholders; replace them with your own and rename
  the files to match.
- `build/game-data.txt` — placeholder so the example scripts have a
  real `ContentRoot` (`../build`) to map. Replace it with your actual
  game files before uploading anything to Steam.

## Try it

From the repository root:

```sh
# Basic build-folder check
python3 steam_release_doctor.py check path/to/your/build

# With this example configuration and AI disclosure template
python3 steam_release_doctor.py check path/to/your/build \
  --config example/steam-release-doctor.json \
  --ai-disclosure example/ai-disclosure.example.md

# Also check store/library artwork in a separate folder
python3 steam_release_doctor.py check path/to/your/build \
  --assets path/to/your/steam-assets \
  --require-steam-api --duplicates

# Machine-readable output for CI
python3 steam_release_doctor.py check path/to/your/build --format json
python3 steam_release_doctor.py check path/to/your/build --format github
python3 steam_release_doctor.py check path/to/your/build --format sarif \
  --output report.sarif

# HTML report with an artwork preview contact sheet
python3 steam_release_doctor.py check path/to/your/build \
  --assets path/to/your/steam-assets \
  --format html --output report.html

# Record current findings as a baseline, then suppress them next run
python3 steam_release_doctor.py check path/to/your/build \
  --write-baseline baseline.json
python3 steam_release_doctor.py check path/to/your/build \
  --baseline baseline.json

# Generate a fresh configuration file instead of copying this one
python3 steam_release_doctor.py init-config

# Check the example SteamPipe build scripts as-is (expected to pass
# with exit code 0; the placeholder build folder gives the scripts a
# ContentRoot to map. Three warnings are expected: two SRD124 because
# the example FileExclusion patterns match nothing in the placeholder
# build, and one SRD143 because the placeholder depot maps no
# executable. Plus one info note about App Admin registration.)
python3 steam_release_doctor.py check-scripts example/steam-scripts
```

Asset files in the `--assets` folder are identified by file-name
keywords (`header`, `small`, `main`, `vertical`, `library_capsule`,
`library_header`, `hero`, `logo`, `screenshot`, `trailer`,
`description`) and checked
against the current Steam sizes: header 920x430, small 462x174, main
1232x706, vertical 748x896, library capsule 600x900, library header
920x430, hero 3840x1240, logo PNG 1280 wide or 720 tall with
transparency, and at least 5 screenshots at 1920x1080 or larger in
16:9. Trailer files (`.mp4`, `.mov`, `.wmv`) are also checked
(SRD044-SRD053): container, resolution up to 1920x1080, aspect ratio,
frame rate, bitrate, codecs, and audio sample rate. Description
assets (files with the `description` keyword or in a `description/`
subfolder) are checked too (SRD054-SRD060): supported formats
(PNG/JPG/GIF/WEBP/MP4/WEBM), recommended width 1170px up to 4096px,
individual image size under 5MB, animation length at most 12 seconds,
and combined screenshot+GIF size under 15MB.

Exit codes: `0` = pass, `1` = findings at or above the `--fail-on`
level, `2` = usage or I/O error.

Note: the example AI disclosure still contains `TODO` placeholders and
keeps all three mutually exclusive sections, so checking it as-is is
expected to report SRD035 (TODO placeholders remain) and SRD036
(contradictory or insufficient declaration). That is the point — the
checker flags an unfinished disclosure before you submit.
