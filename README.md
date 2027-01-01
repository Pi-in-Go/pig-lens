<p align="center">
  <img src="https://raw.githubusercontent.com/Pi-in-Go/pig-lens/main/assets/card.webp" alt="pig-lens — PiG Piglet" width="100%">
</p>

<h1 align="center">pig-lens</h1>

<p align="center">
  Go port of pi-lens for PiG 1.0.0: read-before-edit guard, post-write checks, and impact cascade.
</p>

<p align="center">
  <a href="https://github.com/Pi-in-Go/pig-lens/actions/workflows/ci.yml"><img src="https://github.com/Pi-in-Go/pig-lens/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <img src="https://img.shields.io/badge/Go-1.26+-00ADD8" alt="Go: 1.26+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="License: MIT"></a>
  <br>
  <a href="https://github.com/apmantza/pi-lens"><img src="https://img.shields.io/badge/Upstream-apmantza/pi--lens-8A2BE2" alt="Upstream: apmantza/pi-lens"></a>
  <a href="https://pi-in-go.dev"><img src="https://img.shields.io/badge/PiG-pi--in--go.dev-25c99b" alt="PiG: pi-in-go.dev"></a>
</p>

---

`pig-lens` ports [apmantza/pi-lens](https://github.com/apmantza/pi-lens) v4.9.1 (commit `b6dba1653d`, MIT) to [PiG](https://github.com/Pi-in-Go/PiG) 1.0.0 (`0bb694b8`) as a zero-Node Go extension and fused Piglet binary with read-only `.pi-lens.json` and `~/.pi-lens/config.json` drop-in support.

## Build and run

Requires Go 1.26+ and a matching `pig` binary.

```sh
mkdir -p dist/staged/piglets/pig-lens/packages
cp -R piglets/pig-lens/. dist/staged/piglets/pig-lens/
cp -R components/pig-lens dist/staged/piglets/pig-lens/packages/pig-lens
sed 's|local:\.\./\.\./components/pig-lens|local:./packages/pig-lens|g' \
  piglets/pig-lens/piglet.yaml > dist/staged/piglets/pig-lens/piglet.yaml

pig piglet validate dist/staged/piglets/pig-lens/piglet.yaml
pig piglet build dist/staged/piglets/pig-lens/piglet.yaml --format binary --out ./pig-lens
./pig-lens
```

## What is included

| Surface | Details |
| --- | --- |
| Guards & pipeline | Read-before-edit evidence tracking, post-write secrets scan (identifier-name filtering), generated-file (`linguist-generated`, lockfiles) detection, syntax/complexity checks, bounded BFS impact cascade (TS re-export chains, Dart, Vue, C#), inline blocker lifecycle with once-per-finding reporting, linter-coverage commit gate |
| Tools | `lens_diagnostics`, `symbol_search`, `effective_config`, `project_report`, `read_symbol`, `lens_diagnostic_mark` |
| Commands | `/lens-toggle`, `/lens-context-toggle`, `/lens-context-show-toggle`, `/lens-widget-toggle`, `/lens-tdi`, `/lens-health`, `/lens-perf`, `/lens-tools`, `/lens-allow-edit` |

## Layout

```text
components/pig-lens/   Go extension (guards, secrets scan, complexity checks, cascade, tools)
piglets/pig-lens/      Piglet manifest, terminal + Tern frontend, PARITY.md, proof/
```

## Test

```sh
go -C components/pig-lens/extensions/pig-lens test -count=1 ./...
go -C piglets/pig-lens/frontend test -count=1 ./...
```

## Upstream and license

Unofficial Go port of [apmantza/pi-lens](https://github.com/apmantza/pi-lens). Licensed under [MIT](LICENSE); see [`components/pig-lens/provenance.json`](components/pig-lens/provenance.json) and [`piglets/pig-lens/PARITY.md`](piglets/pig-lens/PARITY.md).
