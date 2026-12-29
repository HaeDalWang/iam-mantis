# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.1] - 2026-12-29

### Fixed
- GitHub could not load the action of 0.1.0: `action.yml` was not valid YAML. The command line tool is unchanged.

## [0.1.0] - 2026-12-29

First public version.

### Added
- `diff`, `check` and `plan`
- Identity policies, SCPs and permissions boundaries, trust policies and resource policies
- `--forbid` with the built-in rules `public`, `secrets`, `escalation` and `data-read`
- `--with` for SCPs, permissions boundaries and resource control policies
- `--managed` for the content of AWS managed policies
- Text, Markdown and JSON output
- GitHub Action with a step summary and a pull request comment
