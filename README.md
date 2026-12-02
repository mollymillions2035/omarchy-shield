# Omarchy Shield

Live security, capability, and permission-diff auditor for unsandboxed Omarchy Quattro plugins, local AI coding agents, and MCP servers.

## Why Omarchy Shield Exists
Omarchy plugins run inside the shell process with full user permissions, and modern developer workstations run local AI agents (Claude Code, Antigravity, Cursor, OpenCode, Gemini CLI) connected to MCP tool servers. **Omarchy Shield** gives you a native, zero-bloat bar indicator and audit panel that inspects every installed plugin and MCP configuration locally, tracks exact capability and SHA-256 hash diffs across updates, and lets you disable risky third-party plugins in one click.

## Features
- **Unsandboxed Plugin Auditing (`~/.config/omarchy/plugins/*`):** Detects remote shell pipes (remote download-to-shell pipes), credential/key path access (`~/.ssh`, `~/.aws`, `.env`, keyring), privilege escalation (`sudo`/`pkexec`), persistence hooks, recursive deletes, external network hosts, forbidden symlinks, and bundled ELF binaries with exact `file:line` citations.
- **AI Agent & MCP Capability Radar:** Audits local Claude Code, Antigravity, Cursor, OpenCode, and Gemini CLI configs for `bypassPermissions` modes, unencrypted remote MCP endpoints, unpinned `npx -y` servers, shell/filesystem capabilities, and mounted secret env-key names (**secret values are never read, logged, or displayed**).
- **Permission-Diff Baseline (`Pin Baseline`):** Freezes SHA-256 tree hashes and capability sets under `~/.local/state/omarchy-shield/baseline.json` so any plugin or MCP update that introduces new permissions or outbound hosts immediately alerts in your bar.
- **100% Native Quattro Theme Inheritance & Bar-Aware:** Built strictly on Omarchy's native `qs.Commons` (`Color`, `Style`) and `qs.Ui` primitives — automatically adapts to every Omarchy theme and both horizontal and vertical bars with zero external dependencies (100% Python 3 stdlib + QML).
- **Trusted Plugins (`Trust` / `Untrust`):** Mark a plugin you have reviewed as trusted. It stays listed with its findings and a **TRUSTED** badge, but no longer counts toward the overall status, high-risk or review counts. Trust is pinned to the plugin's SHA-256 tree hash in `~/.local/state/omarchy-shield/trusted.json`, so any file change ends it automatically and the plugin is graded normally again.
- **Fewer false positives:** URLs in metadata-only fields of data files (`website`, `homepage`, `repository`, …) are reported as `METADATA_URL` info findings and never scored; XML namespace URLs (`xmlns="http://www.w3.org/..."`) are ignored.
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

## Trusting Plugins
Use the **Trust** button on a plugin card in the panel, or the CLI:

```sh
ENGINE=~/.config/omarchy/plugins/in.sanfire.shield/shield_engine.py
python3 $ENGINE trust io.github.smoothpixels.cursor-accent --note "bibata.live is metadata only"
python3 $ENGINE trust some.plugin --code OUTBOUND_NETWORK   # ignore only these finding codes (repeatable)
python3 $ENGINE untrust io.github.smoothpixels.cursor-accent
```

`trusted.json` is plain JSON and safe to edit by hand:

```json
{
  "schemaVersion": 1,
  "plugins": {
    "io.github.smoothpixels.cursor-accent": {
      "treeHash": "<hash at time of trust>",
      "note": "bibata.live is metadata only",
      "codes": ["OUTBOUND_NETWORK"]
    }
  }
}
```

Omit `codes` to trust the whole plugin. Trust affects grading only; permission drift against a pinned baseline is still reported until you re-pin.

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
