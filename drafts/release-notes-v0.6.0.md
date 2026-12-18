# steam-release-doctor 0.6.0 release notes (draft, not published)

> Draft only. This file has not been published anywhere.

steam-release-doctor is a pre-release checklist CLI for Steam builds. It
statically checks the folder you are about to upload for the mechanical
mistakes that commonly slip into a depot. Python standard library only,
Python 3.9+, MIT license. Unofficial; not affiliated with or endorsed by
Valve.

## What's new in 0.6.0

- **Extended config keys**: `assets`, `ai_disclosure`,
  `require_ai_disclosure`, `scripts`, `scan_content`, and `duplicates` can
  now be set in the config file, in addition to the existing keys. Relative
  paths in a config file are resolved relative to the config file's folder,
  so a config checked into your repository works from any working directory.
  Command-line options still override config values.

- **`check-scripts --config FILE`**: the script checker now reads the same
  config file; the `scan_content` and `fail_on` keys apply to it.

- **Shell completion**: `completion bash|zsh|fish` prints a completion
  script to standard output.

  ```text
  source <(steam-release-doctor completion bash)
  steam-release-doctor completion zsh > ~/.zfunc/_steam-release-doctor
  steam-release-doctor completion fish > ~/.config/fish/completions/steam-release-doctor.fish
  ```

## Limitations

- Static checks only; the tool never runs your game or SteamCMD.
- Not yet verified on a real Windows machine.

## Documentation

README in English, Korean, Japanese, Simplified Chinese, and Spanish.
