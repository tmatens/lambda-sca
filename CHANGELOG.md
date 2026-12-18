# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `lambda-sca version` and `lambda-sca help`.
- Safe archive ingestion (`internal/archive`): every limit in ADR-0006,
  extraction through `os.Root`, nested archives checked without extraction.
