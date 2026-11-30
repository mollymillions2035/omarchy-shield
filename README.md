# Omarchy Shield

Live security, capability, and permission-diff auditor for unsandboxed Omarchy Quattro plugins, local AI coding agents, and MCP servers.

## Why Omarchy Shield Exists
Omarchy plugins run inside the shell process with full user permissions, and modern developer workstations run local AI agents (Claude Code, Antigravity, Cursor, OpenCode, Gemini CLI) connected to MCP tool servers. **Omarchy Shield** gives you a native, zero-bloat bar indicator and audit panel that inspects every installed plugin and MCP configuration locally, tracks exact capability and SHA-256 hash diffs across updates, and lets you disable risky third-party plugins in one click.

## Features
- **Unsandboxed Plugin Auditing (`~/.config/omarchy/plugins/*`):** Detects remote shell pipes (remote download-to-shell pipes), credential/key path access (`~/.ssh`, `~/.aws`, `.env`, keyring), privilege escalation (`sudo`/`pkexec`), persistence hooks, recursive deletes, external network hosts, forbidden symlinks, and bundled ELF binaries with exact `file:line` citations.
- **AI Agent & MCP Capability Radar:** Audits local Claude Code, Antigravity, Cursor, OpenCode, and Gemini CLI configs for `bypassPermissions` modes, unencrypted remote MCP endpoints, unpinned `npx -y` servers, shell/filesystem capabilities, and mounted secret env-key names (**secret values are never read, logged, or displayed**).
- **Permission-Diff Baseline (`Pin Baseline`):** Freezes SHA-256 tree hashes and capability sets under `~/.local/state/omarchy-shield/baseline.json` so any plugin or MCP update that introduces new permissions or outbound hosts immediately alerts in your bar.
- **100% Native Quattro Theme Inheritance & Bar-Aware:** Built strictly on Omarchy's native `qs.Commons` (`Color`, `Style`) and `qs.Ui` primitives — automatically adapts to every Omarchy theme and both horizontal and vertical bars with zero external dependencies (100% Python 3 stdlib + QML).
- **1-Click Actions:** Rescan (`right-click` bar icon or panel button), pin baseline, disable/enable third-party plugins via official `omarchy plugin disable/enable`, and export a clean Markdown audit report.

## Install
```sh
omarchy plugin add https://github.com/realmpastai-web/omarchy-shield.git --enable
```

## Validate & Test
```sh
omarchy plugin validate ~/.config/omarchy/plugins/in.sanfire.shield
python3 -m unittest discover -s ~/.config/omarchy/plugins/in.sanfire.shield/tests -v
```

## Security & Privilege Boundary
- Runs strictly **locally and offline** (zero telemetry, zero outbound requests).
- Uses only Python 3 standard library (`json`, `pathlib`, `hashlib`, `re`, `subprocess`).
- Never prints, stores, or transmits API keys, tokens, or env var values.
- Plugin enable/disable actions strictly validate plugin IDs and refuse first-party `omarchy.*` IDs.

## Remove
```sh
omarchy plugin remove in.sanfire.shield
```

Built by [Santhosh Madhava — SanFire (OPC) Private Limited](https://sanfire.in/evals.html).
