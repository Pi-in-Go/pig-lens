# `pig-lens`

Fast, zero-Node, pure-Go [PiG](https://github.com/MichaelKinsy/PiG) v0.9.0 port of [`pi-lens`](https://github.com/apmantza/pi-lens) (commit `2d0c9d55cf15ae25f084d5432eacfe6e14178248`, MIT License) compiled as a fused Piglet binary.

## Features
- **Read-only `.pi-lens.json` & `~/.pi-lens/config.json` drop-in**: walks up to `.git` root (capped below `$HOME`) with nearest-wins merge, unioned `ignore` globs, and `PI_LENS_CONFIG_PATH` override.
- **Read-Before-Edit Guard**: tracks per-file read evidence (SHA-256 + mtime + covered line ranges) across `read`, `read_symbol`, and `read_enclosing`; blocks unread or stale partial `edit` calls while exempting full-file `write`, `*.txt`/`*.log` (`allow`), `*.md` (`warn`), and one-shot `/lens-allow-edit <path>`.
- **Real-Time Post-Write Pipeline**: blocking secrets scan (AWS, OpenAI/Anthropic, GitHub, Bearer, private keys), pure-Go syntax/cyclomatic-complexity/import-fan-out rules, plus 3s-bounded external linters (`go vet`, `oxlint`/`eslint`, `ruff`, `cargo check`, `sg`).
- **Impact Cascade**: bounded BFS reverse-dependent neighbor discovery and cross-file breakage checks formatted under `📐 Cascade errors in <N> neighbor file(s) — fix before finishing turn:`.
- **`🔴 STOP` Inline Blocker Lifecycle**: monotonic write-ordering tokens, clean-check retirement, `EventTurnEnd` replay (`Unresolved from this turn — <path>:`), `EventContext` injection, and `pi-lens-issues` status (`●<N>E !<N>W` / `✓ clean`).
- **Tools**: `lens_diagnostics`, `symbol_search`, `effective_config`, `project_report` (TDI 0–100), `read_symbol`, `lens_diagnostic_mark`.
- **Slash Commands**: `/lens-toggle`, `/lens-context-toggle`, `/lens-widget-toggle`, `/lens-tdi`, `/lens-health`, `/lens-perf`, `/lens-tools`, `/lens-allow-edit <path>`.

## Verification
Verified with `pig-porter` v4.0 (`0 P0, 0 P1, 0 P2` static audit, 100% portmap parity, drop-in + E2E suite). See [`piglets/pig-lens/PARITY.md`](piglets/pig-lens/PARITY.md).
