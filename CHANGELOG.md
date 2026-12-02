# Changelog

All notable changes to **API Seatbelt** will be documented in this file.

## [1.0.2] - 2026-12-02

### Added
- Published to the Open VSX Registry (`poppe-dev.api-seatbelt`) for Cursor, VSCodium, Windsurf, and other VS Code forks.
- Added Open VSX install instructions and uninstall steps to `README.md`.
- Added `SECURITY.md` and a GitHub bug report issue template with leak-prevention reminders.

### Fixed
- Fixed an unclosed Markdown code block in `README.md` that trapped the Commands, Feedback, and License sections inside a code box.

## [1.0.1] - 2026-12-01

### Documentation & Cleanup
- Added beginner-friendly installation and uninstallation instructions (UI and terminal) to `README.md`.
- Added instructions for cleanly removing the optional Git pre-commit hook.
- Added `*.vsix` to `.gitignore` and untracked the local `.vsix` build file from the Git repository.

## [1.0.0] - 2026-11-30

### Initial Release
- **100% Offline Secret Scanner:** Detects exposed API keys, database URLs with embedded passwords, private key blocks, and frontend bundle traps (`NEXT_PUBLIC_`, `VITE_`, `dangerouslyAllowBrowser: true`).
- **Git-State-Aware Escalation:** Categorizes risks from **Clean** to **Medium**, **High**, **Critical**, and **Emergency** based on `.gitignore`, staging, commit history, and remote push status.
- **One-Click `.gitignore` Quick Fix:** Adds `.env` / `.env*` rules while keeping `.env.example`, plus copyable `git rm --cached` commands for already-staged files.
- **3-Step Emergency Panic Card:** Guided recovery checklist with direct links to revoke leaked keys and set provider billing caps.
- **Optional Local Pre-Commit Hook:** Standalone offline Git hook that blocks staged secrets even when your editor is closed.
- **Zero Telemetry & Masked Previews:** No network requests, and raw secrets are never logged or shown in the UI.