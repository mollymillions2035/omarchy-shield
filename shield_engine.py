#!/usr/bin/env python3
"""Omarchy Shield — Deterministic Security, Capability & Permission-Diff Engine.

100% Python 3 standard library. Zero external dependencies. Strictly local & offline.
Audits unsandboxed Omarchy Quattro plugins and local AI coding-agent / MCP configs
without ever reading, storing, or printing secret values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCHEMA_VERSION = 1
SELF_PLUGIN_ID = "in.sanfire.shield"
TEXT_EXTS = {
    ".qml", ".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".bash", ".zsh",
    ".fish", ".rb", ".lua", ".json", ".toml", ".yaml", ".yml", ".desktop",
}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "tests", "test", "__tests__"}
VALID_PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+;=%-]+")
VERSION_PIN_RE = re.compile(r"@\d+\.\d+")

# High-precision security capability rules (compiled once, zero obfuscation)
RULES: list[dict[str, Any]] = [
    {
        "code": "REMOTE_PIPE_EXEC",
        "severity": "HIGH",
        "weight": 45,
        "label": "Remote script piped to shell",
        "pattern": re.compile(
            r"\b(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
            r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b"
            r"|\bpython3?\s+-c\s+[\"'][^\"']*(?:urllib|requests)[^\"']*(?:exec|eval)\b",
            re.IGNORECASE,
        ),
    },
    {
        "code": "CREDENTIAL_ACCESS",
        "severity": "HIGH",
        "weight": 35,
        "label": "Reads sensitive credential or key paths",
        "pattern": re.compile(
            r"(?:~|\$HOME|/home/[^/\s'\"]+)/\.(?:ssh|aws|gnupg|kube|netrc|npmrc|pypirc)\b"
            r"|\bid_(?:rsa|ed25519|ecdsa)\b"
            r"|\bsecret-tool\b|\bgnome-keyring\b|\bkwallet-query\b"
            r"|(?:open|read|cat|source|FileView)[^\n]{0,80}(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_(])",
            re.IGNORECASE,
        ),
    },
    {
        "code": "PRIVILEGE_ESCALATION",
        "severity": "HIGH",
        "weight": 30,
        "label": "Requests elevated or root privileges",
        "pattern": re.compile(
            r"\b(?:sudo|pkexec|doas)\s+[A-Za-z0-9_./-]"
            r"|\bchmod\s+[0-7]*[467][0-7]{2}\b|\bchmod\s+[ugoa]*\+s\b"
            r"|/etc/(?:sudoers|shadow|passwd)\b",
            re.IGNORECASE,
        ),
    },
    {
        "code": "PERSISTENCE_HOOK",
        "severity": "MEDIUM",
        "weight": 25,
        "label": "Modifies startup, cron, or shell rc files",
        "pattern": re.compile(
            r"(?:>|tee|cp|mv|ln|write)[^\n]{0,120}(?:\.bashrc|\.zshrc|\.profile|systemd/user/|/autostart/)"
            r"|\bcrontab\s+-(?:e|r|)\b|\bsystemctl\s+(?:--user\s+)?enable\b",
            re.IGNORECASE,
        ),
    },
    {
        "code": "DESTRUCTIVE_FS",
        "severity": "MEDIUM",
        "weight": 20,
        "label": "Recursive filesystem deletion",
        "pattern": re.compile(
            r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r|\bshutil\.rmtree\s*\(",
            re.IGNORECASE,
        ),
    },
    {
        "code": "OUTBOUND_NETWORK",
        "severity": "LOW",
        "weight": 12,
        "label": "Makes outbound network requests",
        "pattern": re.compile(
            r"\b(?:XMLHttpRequest|urllib\.request|http\.client|requests\.(?:get|post|put|delete)|curl\s+-|wget\s+|nc\s+-|socat\s+)"
            r"|(?<!def\s)(?<!function\s)\bfetch\s*\(\s*['\"`]?https?://",
            re.IGNORECASE,
        ),
    },
    {
        "code": "SHELL_EXEC",
        "severity": "INFO",
        "weight": 6,
        "label": "Spawns external OS subprocesses",
        "pattern": re.compile(
            r"\bProcess\s*\{|\bexecDetached\s*\(|\bsubprocess\.(?:run|Popen|check_output|call)\b|\bos\.(?:system|popen)\s*\(",
        ),
    },
]

BENIGN_HOST_ALLOWLIST = {
    "localhost", "127.0.0.1", "::1", "schemas.omarchy.org", "plugins.omarchy.org",
    "github.com", "omarchy.org", "qt.io",
}

SECRET_ENV_HINT_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASS|PWD|AUTH|CREDENTIAL|COOKIE|PRIVATE|BEARER|PAT)",
    re.IGNORECASE,
)


def _is_comment_line(line: str, ext: str) -> bool:
    s = line.strip()
    if not s:
        return True
    if ext in {".qml", ".js", ".mjs", ".cjs", ".ts"} and (s.startswith("//") or s.startswith("/*") or s.startswith("*")):
        return True
    if ext in {".py", ".sh", ".bash", ".zsh", ".toml", ".yaml", ".yml"} and s.startswith("#"):
        return True
    return False


def _is_elf_binary(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            head = f.read(4)
        return head == b"\x7fELF"
    except OSError:
        return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "unreadable"


def _read_git_origin(plugin_dir: Path) -> dict[str, str]:
    git_dir = plugin_dir / ".git"
    if not git_dir.exists():
        return {"remote": "", "commit": ""}
    remote = ""
    commit = ""
    cfg = git_dir / "config"
    if cfg.is_file():
        try:
            txt = cfg.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"^\s*url\s*=\s*(.+)$", txt, re.MULTILINE)
            if m:
                remote = m.group(1).strip()
        except OSError:
            pass
    head = git_dir / "HEAD"
    if head.is_file():
        try:
            hval = head.read_text(encoding="utf-8", errors="ignore").strip()
            if hval.startswith("ref: "):
                ref_path = git_dir / hval[5:].strip()
                if ref_path.is_file():
                    commit = ref_path.read_text(encoding="utf-8", errors="ignore").strip()[:12]
            else:
                commit = hval[:12]
        except OSError:
            pass
    return {"remote": remote, "commit": commit}


def _read_omarchy_disabled_set(home: Path) -> set[str]:
    disabled: set[str] = set()
    shell_json = home / ".config" / "omarchy" / "shell.json"
    if shell_json.is_file():
        try:
            data = json.loads(shell_json.read_text(encoding="utf-8", errors="ignore"))
            for item in data.get("disabledPlugins", []) or []:
                if isinstance(item, str):
                    disabled.add(item)
        except (OSError, ValueError):
            pass
    return disabled


def _grade_from_score(score: int) -> str:
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "REVIEW"
    if score >= 10:
        return "LOW"
    return "CLEAN"


def audit_plugin(plugin_dir: Path, disabled_set: set[str]) -> dict[str, Any]:
    manifest_path = plugin_dir / "manifest.json"
    manifest: dict[str, Any] = {}
    manifest_valid = False
    manifest_errors: list[str] = []

    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest.get("schemaVersion") != 1:
                manifest_errors.append("schemaVersion != 1")
            for req in ("id", "name", "version", "kinds", "entryPoints"):
                if req not in manifest:
                    manifest_errors.append(f"missing {req}")
            manifest_valid = len(manifest_errors) == 0
        except Exception as exc:
            manifest_errors.append(f"invalid JSON: {exc}")
    else:
        manifest_errors.append("missing manifest.json")

    plugin_id = str(manifest.get("id") or plugin_dir.name)
    is_self = plugin_id == SELF_PLUGIN_ID
    findings: list[dict[str, Any]] = []
    seen_rule_codes: set[str] = set()
    external_hosts: set[str] = set()
    file_hashes: dict[str, str] = {}
    symlink_paths: list[str] = []
    binary_paths: list[str] = []

    for root, dirs, files in os.walk(plugin_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        root_path = Path(root)

        # Check directory symlinks too
        for dname in list(dirs):
            dp = root_path / dname
            if dp.is_symlink():
                rel = dp.relative_to(plugin_dir).as_posix()
                symlink_paths.append(rel)
                dirs.remove(dname)

        for fname in sorted(files):
            fp = root_path / fname
            rel = fp.relative_to(plugin_dir).as_posix()
            if fp.is_symlink():
                symlink_paths.append(rel)
                continue

            file_hashes[rel] = _sha256_file(fp)

            if _is_elf_binary(fp):
                binary_paths.append(rel)
                continue

            ext = fp.suffix.lower()
            if ext not in TEXT_EXTS:
                continue
            if fp.stat().st_size > 1_500_000:
                continue
            # Do not flag regex definitions inside our own scanner file; still hash it!
            if is_self and rel == "shield_engine.py":
                continue

            try:
                content = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            for lineno, line in enumerate(content.splitlines(), start=1):
                if _is_comment_line(line, ext):
                    continue
                for u in URL_RE.findall(line):
                    try:
                        host = (urlparse(u).hostname or "").lower()
                    except ValueError:
                        host = ""
                    if host and host not in BENIGN_HOST_ALLOWLIST and not host.endswith(".local"):
                        external_hosts.add(host)

                for rule in RULES:
                    if rule["pattern"].search(line):
                        code = rule["code"]
                        seen_rule_codes.add(code)
                        if len([f for f in findings if f["code"] == code]) < 3:
                            findings.append({
                                "code": code,
                                "severity": rule["severity"],
                                "label": rule["label"],
                                "file": rel,
                                "line": lineno,
                                "snippet": line.strip()[:110],
                            })

    if symlink_paths:
        seen_rule_codes.add("SYMLINK_VIOLATION")
        findings.append({
            "code": "SYMLINK_VIOLATION",
            "severity": "HIGH",
            "label": "Contains forbidden symlink(s)",
            "file": symlink_paths[0],
            "line": 0,
            "snippet": ", ".join(symlink_paths[:3]),
        })

    if binary_paths:
        seen_rule_codes.add("OPAQUE_BINARY")
        findings.append({
            "code": "OPAQUE_BINARY",
            "severity": "HIGH",
            "label": "Bundled opaque ELF executable",
            "file": binary_paths[0],
            "line": 0,
            "snippet": ", ".join(binary_paths[:3]),
        })

    if external_hosts and "OUTBOUND_NETWORK" not in seen_rule_codes:
        seen_rule_codes.add("OUTBOUND_NETWORK")
        findings.append({
            "code": "OUTBOUND_NETWORK",
            "severity": "LOW",
            "label": "References external network host(s)",
            "file": "manifest.json" if any(h in str(manifest) for h in external_hosts) else "source",
            "line": 0,
            "snippet": ", ".join(sorted(external_hosts)[:4]),
        })

    score = 0
    weight_map = {r["code"]: r["weight"] for r in RULES}
    weight_map["SYMLINK_VIOLATION"] = 30
    weight_map["OPAQUE_BINARY"] = 30
    for code in seen_rule_codes:
        score += weight_map.get(code, 10)
    if not manifest_valid:
        score += 15
    score = min(100, score)

    # Sort findings HIGH -> MEDIUM -> LOW -> INFO
    sev_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["code"], f["file"], f["line"]))

    digest_hash = hashlib.sha256(
        json.dumps(file_hashes, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]

    git_info = _read_git_origin(plugin_dir)

    return {
        "id": plugin_id,
        "name": str(manifest.get("name") or plugin_dir.name),
        "version": str(manifest.get("version") or "0.0.0"),
        "author": str(manifest.get("author") or "Unknown"),
        "kinds": manifest.get("kinds") or [],
        "enabled": plugin_id not in disabled_set,
        "isSelf": is_self,
        "path": str(plugin_dir),
        "manifestValid": manifest_valid,
        "manifestErrors": manifest_errors,
        "score": score,
        "grade": _grade_from_score(score),
        "capabilities": sorted(seen_rule_codes),
        "externalHosts": sorted(external_hosts),
        "findingCount": len(findings),
        "findings": findings[:12],
        "fileCount": len(file_hashes),
        "treeHash": digest_hash,
        "gitRemote": git_info["remote"],
        "gitCommit": git_info["commit"],
    }


def _discover_mcp_files(home: Path) -> list[tuple[str, Path]]:
    candidates: list[tuple[str, Path]] = [
        ("Claude Code", home / ".claude.json"),
        ("Claude Settings", home / ".claude" / "settings.json"),
        ("Antigravity", home / ".gemini" / "antigravity" / "mcp_config.json"),
        ("Cursor", home / ".cursor" / "mcp.json"),
        ("OpenCode", home / ".config" / "opencode" / "opencode.json"),
        ("Gemini CLI", home / ".gemini" / "settings.json"),
    ]
    plugins_root = home / ".gemini" / "config" / "plugins"
    if plugins_root.is_dir():
        for p in sorted(plugins_root.glob("*/mcp_config.json")):
            candidates.append((f"AGY Plugin ({p.parent.name})", p))
    return [(label, path) for label, path in candidates if path.is_file()]


def audit_mcp_configs(home: Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for client_label, cfg_path in _discover_mcp_files(home):
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(raw, dict):
            continue

        # Global agent permission mode audit (e.g., Claude settings.json)
        perm_block = raw.get("permissions")
        default_mode = ""
        if isinstance(perm_block, dict):
            default_mode = str(perm_block.get("defaultMode") or "")
        if default_mode.lower() in {"bypasspermissions", "allowall"} or raw.get("dangerouslySkipPermissions") is True:
            results.append({
                "id": f"{client_label}::__permissions__",
                "client": client_label,
                "name": f"{client_label} Permission Mode",
                "transport": "policy",
                "target": default_mode or "dangerouslySkipPermissions",
                "score": 65,
                "grade": "HIGH",
                "flags": ["BYPASS_PERMISSIONS"],
                "envKeys": [],
                "configFile": str(cfg_path),
                "fingerprint": hashlib.sha256(f"{cfg_path}:{default_mode}".encode()).hexdigest()[:16],
            })

        servers = raw.get("mcpServers") or raw.get("mcp") or {}
        if not isinstance(servers, dict):
            continue

        for srv_name, spec in sorted(servers.items()):
            if not isinstance(spec, dict):
                continue
            raw_cmd = spec.get("command")
            if isinstance(raw_cmd, list):
                cmd = str(raw_cmd[0]) if raw_cmd else ""
                args = [str(a) for a in raw_cmd[1:]] + [str(a) for a in (spec.get("args") or []) if isinstance(a, (str, int, float))]
            else:
                cmd = str(raw_cmd or "")
                args = [str(a) for a in (spec.get("args") or []) if isinstance(a, (str, int, float))]
            url = str(spec.get("url") or spec.get("serverUrl") or "")
            transport = "http" if url else ("stdio" if cmd else "unknown")

            # NEVER store or print env values — ONLY key names!
            env_dict = spec.get("env") if isinstance(spec.get("env"), dict) else {}
            env_keys = sorted(str(k) for k in env_dict.keys())
            secret_env_keys = [k for k in env_keys if SECRET_ENV_HINT_RE.search(k)]

            flags: list[str] = []
            score = 0
            cmdline = " ".join([cmd] + args)

            if "--dangerously-skip-permissions" in cmdline or "bypassPermissions" in cmdline:
                flags.append("BYPASS_PERMISSIONS")
                score += 50

            if url:
                parsed = urlparse(url)
                host = (parsed.hostname or "").lower()
                if parsed.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
                    flags.append("UNENCRYPTED_REMOTE_MCP")
                    score += 40
                elif host not in {"localhost", "127.0.0.1", "::1"}:
                    flags.append("REMOTE_MCP_ENDPOINT")
                    score += 12

            if cmd in {"npx", "bunx"} or any(a in {"npx", "bunx"} for a in args):
                joined = " ".join(args)
                if not VERSION_PIN_RE.search(joined):
                    flags.append("UNPINNED_NPX_PACKAGE")
                    score += 25

            if re.search(r"\b(?:bash|sh|zsh|cmd|powershell|ssh|filesystem|exec|shell|terminal)\b", cmdline, re.IGNORECASE):
                flags.append("SHELL_OR_FS_CAPABILITY")
                score += 15

            if secret_env_keys:
                flags.append("SECRET_ENV_KEYS_MOUNTED")
                score += 10

            score = min(100, score)
            fp_src = json.dumps({
                "client": client_label,
                "name": srv_name,
                "cmd": cmd,
                "args": args,
                "url": url,
                "envKeys": env_keys,
                "flags": sorted(flags),
            }, sort_keys=True)

            target_display = url if url else (f"{cmd} {' '.join(args[:2])}".strip() or "configured")
            results.append({
                "id": f"{client_label}::{srv_name}",
                "client": client_label,
                "name": srv_name,
                "transport": transport,
                "target": target_display[:90],
                "score": score,
                "grade": _grade_from_score(score),
                "flags": sorted(flags),
                "envKeys": secret_env_keys,
                "configFile": str(cfg_path),
                "fingerprint": hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:16],
            })
    return results


def compute_drift(
    plugins: list[dict[str, Any]],
    mcps: list[dict[str, Any]],
    baseline: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if not baseline:
        return []
    drift: list[dict[str, Any]] = []
    base_plugins = baseline.get("plugins") or {}
    base_mcps = baseline.get("mcps") or {}

    for p in plugins:
        pid = p["id"]
        if pid not in base_plugins:
            drift.append({
                "kind": "NEW_PLUGIN",
                "severity": "MEDIUM" if p["score"] < 25 else "HIGH",
                "target": pid,
                "detail": f"New plugin installed (grade {p['grade']}, v{p['version']})",
            })
            continue
        prev = base_plugins[pid]
        added_caps = sorted(set(p["capabilities"]) - set(prev.get("capabilities") or []))
        added_hosts = sorted(set(p["externalHosts"]) - set(prev.get("externalHosts") or []))
        if added_caps:
            drift.append({
                "kind": "CAPABILITY_ADDED",
                "severity": "HIGH",
                "target": pid,
                "detail": "New capabilities: " + ", ".join(added_caps),
            })
        if added_hosts:
            drift.append({
                "kind": "NEW_OUTBOUND_HOST",
                "severity": "MEDIUM",
                "target": pid,
                "detail": "New external hosts: " + ", ".join(added_hosts[:4]),
            })
        if not added_caps and not added_hosts and p["treeHash"] != prev.get("treeHash"):
            drift.append({
                "kind": "FILES_MODIFIED",
                "severity": "LOW",
                "target": pid,
                "detail": f"Files changed ({prev.get('treeHash', '?')[:8]} -> {p['treeHash'][:8]})",
            })

    for m in mcps:
        mid = m["id"]
        if mid not in base_mcps:
            drift.append({
                "kind": "NEW_MCP_SERVER",
                "severity": "HIGH" if m["grade"] == "HIGH" else "MEDIUM",
                "target": m["name"],
                "detail": f"New MCP/agent entry in {m['client']} ({m['grade']})",
            })
            continue
        prev = base_mcps[mid]
        added_flags = sorted(set(m["flags"]) - set(prev.get("flags") or []))
        if added_flags:
            drift.append({
                "kind": "MCP_FLAG_ADDED",
                "severity": "HIGH",
                "target": m["name"],
                "detail": "New risk flags: " + ", ".join(added_flags),
            })
        elif m["fingerprint"] != prev.get("fingerprint"):
            drift.append({
                "kind": "MCP_CONFIG_CHANGED",
                "severity": "LOW",
                "target": m["name"],
                "detail": f"Config changed in {m['client']}",
            })

    sev_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    drift.sort(key=lambda d: (sev_rank.get(d["severity"], 9), d["target"]))
    return drift


def load_baseline(state_dir: Path) -> dict[str, Any] | None:
    bp = state_dir / "baseline.json"
    if not bp.is_file():
        return None
    try:
        return json.loads(bp.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_baseline(state_dir: Path, plugins: list[dict[str, Any]], mcps: list[dict[str, Any]]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schemaVersion": SCHEMA_VERSION,
        "pinnedAt": time.strftime("%Y-%m-%d %H:%M:%S"),
        "plugins": {
            p["id"]: {
                "version": p["version"],
                "treeHash": p["treeHash"],
                "capabilities": p["capabilities"],
                "externalHosts": p["externalHosts"],
            }
            for p in plugins
        },
        "mcps": {
            m["id"]: {
                "fingerprint": m["fingerprint"],
                "flags": m["flags"],
            }
            for m in mcps
        },
    }
    bp = state_dir / "baseline.json"
    bp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return bp


def run_scan(
    plugins_dir: Path,
    home: Path,
    state_dir: Path,
    audit_mcp: bool = True,
) -> dict[str, Any]:
    t0 = time.monotonic()
    disabled_set = _read_omarchy_disabled_set(home)
    plugins: list[dict[str, Any]] = []
    if plugins_dir.is_dir():
        for entry in sorted(plugins_dir.iterdir()):
            if entry.is_dir() and not entry.name.startswith("."):
                plugins.append(audit_plugin(entry, disabled_set))
    plugins.sort(key=lambda p: (-p["score"], p["id"]))

    mcps = audit_mcp_configs(home) if audit_mcp else []
    mcps.sort(key=lambda m: (-m["score"], m["id"]))

    baseline = load_baseline(state_dir)
    drift = compute_drift(plugins, mcps, baseline)

    high_count = sum(1 for p in plugins if p["grade"] == "HIGH") + sum(1 for m in mcps if m["grade"] == "HIGH")
    review_count = sum(1 for p in plugins if p["grade"] == "REVIEW") + sum(1 for m in mcps if m["grade"] == "REVIEW")
    drift_high = sum(1 for d in drift if d["severity"] == "HIGH")

    if high_count > 0 or drift_high > 0:
        status = "ALERT"
    elif review_count > 0 or len(drift) > 0:
        status = "REVIEW"
    else:
        status = "CLEAN"

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "schemaVersion": SCHEMA_VERSION,
        "status": status,
        "scannedAt": time.strftime("%H:%M:%S"),
        "elapsedMs": elapsed_ms,
        "baselinePinned": baseline is not None,
        "baselinePinnedAt": baseline.get("pinnedAt", "") if baseline else "",
        "summary": {
            "pluginCount": len(plugins),
            "mcpCount": len(mcps),
            "highCount": high_count,
            "reviewCount": review_count,
            "driftCount": len(drift),
            "alertTotal": high_count + len(drift),
        },
        "plugins": plugins,
        "mcps": mcps,
        "drift": drift,
    }


def export_markdown_report(result: dict[str, Any], out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    s = result["summary"]
    lines = [
        f"# Omarchy Shield Audit Report ({result['scannedAt']})",
        "",
        f"- **Overall Status:** `{result['status']}` (`{result['elapsedMs']} ms`)",
        f"- **Plugins Audited:** `{s['pluginCount']}` | **AI/MCP Entries:** `{s['mcpCount']}`",
        f"- **High Risk:** `{s['highCount']}` | **Review:** `{s['reviewCount']}` | **Permission Drift:** `{s['driftCount']}`",
        f"- **Baseline Pinned:** `{result['baselinePinned']}` ({result['baselinePinnedAt'] or 'not pinned'})",
        "",
        "## Installed Plugins",
    ]
    for p in result["plugins"]:
        caps = ", ".join(p["capabilities"]) or "none"
        lines.append(f"- **{p['name']}** (`{p['id']}` v{p['version']}) — `{p['grade']}` (`{p['score']}/100`) | capabilities: `{caps}`")
        for f in p["findings"][:5]:
            lines.append(f"  - `[{f['severity']}]` `{f['code']}` at `{f['file']}:{f['line']}` — {f['label']}")
    lines.append("")
    lines.append("## AI & MCP Capabilities (Secret Values Always Redacted)")
    for m in result["mcps"]:
        fl = ", ".join(m["flags"]) or "none"
        lines.append(f"- **{m['name']}** ({m['client']}, `{m['transport']}`) — `{m['grade']}` (`{m['score']}/100`) | flags: `{fl}`")
    if result["drift"]:
        lines.append("")
        lines.append("## Permission & Hash Drift Since Pinned Baseline")
        for d in result["drift"]:
            lines.append(f"- `[{d['severity']}]` `{d['kind']}` **{d['target']}** — {d['detail']}")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def toggle_plugin(plugin_id: str, action: str) -> dict[str, Any]:
    if action not in {"enable", "disable"}:
        return {"ok": False, "error": "invalid action"}
    if not VALID_PLUGIN_ID_RE.match(plugin_id) or ".." in plugin_id or plugin_id.startswith("omarchy."):
        return {"ok": False, "error": f"refused unsafe or first-party id: {plugin_id}"}
    if plugin_id == SELF_PLUGIN_ID and action == "disable":
        return {"ok": False, "error": "use omarchy plugin disable from terminal to disable Shield itself"}
    env = os.environ.copy()
    env.setdefault("OMARCHY_PATH", "/usr/share/omarchy")
    proc = subprocess.run(
        ["omarchy", "plugin", action, plugin_id],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
    )
    return {
        "ok": proc.returncode == 0,
        "id": plugin_id,
        "action": action,
        "stdout": proc.stdout.strip()[:200],
        "stderr": proc.stderr.strip()[:200],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Omarchy Shield deterministic auditor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("scan", "approve", "export"):
        p = sub.add_parser(name)
        p.add_argument("--plugins-dir", default="")
        p.add_argument("--home", default="")
        p.add_argument("--state-dir", default="")
        p.add_argument("--no-mcp", action="store_true")
        if name == "export":
            p.add_argument("--out", default="")

    t = sub.add_parser("toggle")
    t.add_argument("--id", required=True)
    t.add_argument("--action", required=True, choices=["enable", "disable"])

    args = parser.parse_args(argv)
    if args.cmd == "toggle":
        res = toggle_plugin(args.id, args.action)
        print(json.dumps(res))
        return 0 if res["ok"] else 1

    home = Path(args.home).expanduser() if args.home else Path.home()
    plugins_dir = Path(args.plugins_dir).expanduser() if args.plugins_dir else (home / ".config" / "omarchy" / "plugins")
    state_dir = Path(args.state_dir).expanduser() if args.state_dir else (home / ".local" / "state" / "omarchy-shield")

    result = run_scan(plugins_dir, home, state_dir, audit_mcp=not args.no_mcp)

    if args.cmd == "approve":
        bp = save_baseline(state_dir, result["plugins"], result["mcps"])
        result = run_scan(plugins_dir, home, state_dir, audit_mcp=not args.no_mcp)
        result["baselinePath"] = str(bp)
        print(json.dumps(result))
        return 0

    if args.cmd == "export":
        out = Path(args.out).expanduser() if args.out else (state_dir / "audit-report.md")
        saved = export_markdown_report(result, out)
        print(json.dumps({"ok": True, "path": str(saved), "status": result["status"]}))
        return 0

    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
