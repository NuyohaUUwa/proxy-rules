#!/usr/bin/env python3
"""
Security & syntax gate for proxy-rules (Public repo safe).
- Never hardcodes personal domains in this public script.
- Reads optional personal forbidden regex from FORBIDDEN_REGEX env var
  (supplied by local .git/hooks/pre-push or GitHub Repository Secret).
- Validates custom/*.txt syntax, generated clash_common.js (node --check + smoke test),
  and generated Shadowrocket_Daily.conf (groups, regexes, Fail-Closed REJECT, rules).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Generic credential / proxy URI / specific non-RFC-mask LAN host IP patterns
GENERIC_FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("proxy_uri", re.compile(r"\b(?:ss|ssr|vmess|vless|trojan|hysteria2?|tuic|anytls)://", re.IGNORECASE)),
    ("secret_field", re.compile(r"\b(?:password|passwd|uuid|private[_-]key|api[_-]key|auth[-_]str|secret|token)\s*[:=]\s*['\"]?[A-Za-z0-9._-]{8,}", re.IGNORECASE)),
    ("token_param", re.compile(r"(?:\?|&)(?:token|key|secret|sub|auth)=[A-Za-z0-9._-]{8,}", re.IGNORECASE)),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    # Disallow concrete private LAN subnets/hosts (allow generic 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10)
    ("concrete_lan_ip", re.compile(r"\b192\.168\.(?:[1-9]\d*\.\d+|0\.[1-9]\d*)\b")),
    ("concrete_10_ip", re.compile(r"\b10\.(?:[1-9]\d*\.\d+\.\d+|0\.[1-9]\d*\.\d+|0\.0\.[1-9]\d*)\b")),
    ("concrete_cgnat_ip", re.compile(r"\b100\.(?:6[5-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b")),
]

TEXT_EXTS = {".txt", ".md", ".py", ".js", ".sh", ".tmpl", ".conf", ".list", ".yml", ".yaml", ".json", ".env", ".toml", ".ini", ".cfg"}


def iter_scan_files(include_dist: bool) -> list[Path]:
    files: list[Path] = []
    skip_dirs = {".git", "__pycache__", ".cache"}
    if not include_dist:
        skip_dirs.add("dist")
    for p in ROOT.rglob("*"):
        if any(part in skip_dirs for part in p.parts):
            continue
        if p.is_file() and (p.suffix in TEXT_EXTS or p.name in {".gitignore"}):
            files.append(p)
    return sorted(files)


def check_secrets(include_dist: bool) -> list[str]:
    errors: list[str] = []
    extra_pat_str = os.environ.get("FORBIDDEN_REGEX", "").strip()
    extra_pat = re.compile(extra_pat_str, re.IGNORECASE) if extra_pat_str else None

    for path in iter_scan_files(include_dist):
        rel = path.relative_to(ROOT)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, pat in GENERIC_FORBIDDEN_PATTERNS:
                if pat.search(line):
                    # Allow regex definition lines inside scripts/check.py itself
                    if rel.as_posix() == "scripts/check.py":
                        continue
                    errors.append(f"[SECRET:{label}] {rel}:{lineno}")
            if extra_pat and extra_pat.search(line):
                errors.append(f"[SECRET:FORBIDDEN_REGEX] {rel}:{lineno}")
    return errors


def check_custom_files() -> list[str]:
    errors: list[str] = []
    valid_prefixes = ("=", "kw:", "ip:", "ip6:", "asn:", "process:")
    for name in ("claude.txt", "ai.txt", "direct.txt", "proxy.txt"):
        p = ROOT / "custom" / name
        if not p.exists():
            errors.append(f"[CUSTOM] Missing custom/{name}")
            continue
        for lineno, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if "#" in s:
                s = s.split("#", 1)[0].strip()
            if not s:
                continue
            if "," in s or " " in s:
                errors.append(f"[CUSTOM] Invalid comma/space at custom/{name}:{lineno}: {s}")
            elif ":" in s and not s.startswith(valid_prefixes):
                errors.append(f"[CUSTOM] Unknown prefix at custom/{name}:{lineno}: {s}")
    return errors


def check_dist_artifacts(dist_dir: Path) -> list[str]:
    errors: list[str] = []
    js_path = dist_dir / "mihomo" / "clash_common.js"
    sr_path = dist_dir / "sr" / "Shadowrocket_Daily.conf"

    if not js_path.exists():
        return [f"[DIST] Missing {js_path}"]
    if not sr_path.exists():
        return [f"[DIST] Missing {sr_path}"]

    # 1. Node syntax + runtime smoke test (normal, zero-HK, empty-proxies)
    res = subprocess.run(["node", "--check", str(js_path)], capture_output=True, text=True)
    if res.returncode != 0:
        errors.append(f"[JS] node --check failed: {res.stderr or res.stdout}")
    else:
        smoke = r"""
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync(process.argv[1], 'utf8');
const ctx = { console };
vm.createContext(ctx);
vm.runInContext(code, ctx);

const sample = {
  ipv6: true,
  'x-local-prepend-rules': ['DOMAIN-SUFFIX,example.test,DIRECT'],
  'x-home-proxy-providers': ['home_extra'],
  'proxy-providers': {
    home_extra: { type: 'http', url: 'https://example.invalid/sub', path: './proxy-providers/home-extra.yaml' }
  },
  dns: {
    'fake-ip-filter': ['+.example.test'],
    'nameserver-policy': { '+.example.test': ['https://dns.alidns.com/dns-query'] }
  },
  proxies: [
    { name: '剩余流量：100GB' },
    { name: '🇯🇵 日本 01' },
    { name: '🇺🇸 US-Direct-Home 01' },
    { name: '🇸🇬 新加坡 01' },
    { name: '🇩🇪 德国 01' }
  ]
};
const out = ctx.main(sample, 'test');
const peer = '38.147.105.194/32';
const direct = 'IP-CIDR,' + peer + ',DIRECT,no-resolve';
const cfCidrs = ['198.41.192.0/20', '2606:4700:a0::/48', '2606:4700:a8::/48'];
const cfRules = [
  'DOMAIN-SUFFIX,argotunnel.com,DIRECT',
  'DOMAIN-SUFFIX,cfargotunnel.com,DIRECT',
  'IP-CIDR,198.41.192.0/20,DIRECT,no-resolve',
  'IP-CIDR6,2606:4700:a0::/48,DIRECT,no-resolve',
  'IP-CIDR6,2606:4700:a8::/48,DIRECT,no-resolve'
];
if (!out.rules.includes(direct) || !out.tun['route-exclude-address'].includes(peer) || out.tun.enable)
  throw new Error('Missing peer bypass or TUN enabled unexpectedly');
for (const c of cfCidrs) {
  if (!out.tun['route-exclude-address'].includes(c)) throw new Error('Missing CF Tunnel exclude CIDR: ' + c);
}
for (const r of cfRules) {
  if (!out.rules.includes(r)) throw new Error('Missing CF Tunnel DIRECT rule: ' + r);
}
for (const f of ['+.argotunnel.com', '*.argotunnel.com', '+.cfargotunnel.com', '*.cfargotunnel.com']) {
  if (!out.dns['fake-ip-filter'].includes(f)) throw new Error('Missing CF Tunnel fake-ip-filter: ' + f);
}
const existing = ctx.main({
  tun: { enable: false, 'route-exclude-address': ['192.0.2.0/24', peer] },
  'x-local-prepend-rules': [direct, 'DOMAIN-SUFFIX,argotunnel.com,🚀 节点选择', 'DOMAIN-SUFFIX,cfargotunnel.com,🚀 节点选择']
}, 'local');
if (existing.tun.enable !== false || existing.tun['route-exclude-address'].join() !== ['192.0.2.0/24', peer, ...cfCidrs].join() ||
    existing.rules.filter(rule => rule === direct).length !== 1 ||
    existing.rules.some(rule => rule.startsWith('DOMAIN-SUFFIX,argotunnel.com,') && !rule.endsWith(',DIRECT')) ||
    existing.rules.some(rule => rule.startsWith('DOMAIN-SUFFIX,cfargotunnel.com,') && !rule.endsWith(',DIRECT')) ||
    existing.rules.filter(rule => rule === 'DOMAIN-SUFFIX,argotunnel.com,DIRECT').length !== 1)
  throw new Error('Bypass rules must preserve TUN settings, override stale proxy entries, and avoid duplicates');
if ('x-local-prepend-rules' in out) throw new Error('x-local-prepend-rules not deleted');
if ('x-home-proxy-providers' in out) throw new Error('x-home-proxy-providers not deleted');
const aiHome = out['proxy-groups'].find(g => g.name === '🏠 AI 家宽');
if (!aiHome || aiHome.proxies.length !== 1 || aiHome.proxies[0] !== 'REJECT') {
  throw new Error('🏠 AI 家宽 with provider must have proxies=[REJECT] only');
}
if (!Array.isArray(aiHome.use) || aiHome.use[0] !== 'home_extra') throw new Error('🏠 AI 家宽 missing use provider');
for (const g of out['proxy-groups']) {
  if (g.name !== '🏠 AI 家宽' && g.use && g.use.length > 0) {
    throw new Error('Non-home group must not attach home proxy-providers: ' + g.name);
  }
}
const autoG = out['proxy-groups'].find(g => g.name === '⚡ 自动选择');
if (!autoG.proxies.includes('🇺🇸 US-Direct-Home 01')) throw new Error('Direct node wrongly filtered');
if (autoG.proxies.includes('剩余流量：100GB')) throw new Error('Info node not filtered');
const hk = out['proxy-groups'].find(g => g.name === '🇭🇰 香港节点');
if (hk) throw new Error('Empty HK group should not exist');
const aiSvc = out['proxy-groups'].find(g => g.name === '🤖 AI 服务');
if (!aiSvc || aiSvc.proxies[0] !== '🛡️ AI 故障转移') throw new Error('AI default must be 🛡️ AI 故障转移');
const aiFb = out['proxy-groups'].find(g => g.name === '🛡️ AI 故障转移');
if (!aiFb || aiFb.type !== 'fallback' || aiFb.proxies[0] !== '📌 AI 固定节点' || aiFb.proxies[1] !== '🇯🇵 日本节点') {
  throw new Error('🛡️ AI 故障转移 must be fallback [📌 AI 固定节点, 🇯🇵 日本节点, ...]');
}
const aiFix = out['proxy-groups'].find(g => g.name === '📌 AI 固定节点');
if (!aiFix || aiFix.type !== 'select' || aiFix.proxies[0] !== '🇯🇵 日本 01' || aiFix.use) {
  throw new Error('📌 AI 固定节点 must be select with JP first and no use');
}
if (!out.dns || out.dns.ipv6 !== true) throw new Error('DNS must inherit ipv6');
if (!out.dns['fake-ip-filter'].includes('+.example.test')) throw new Error('fake-ip-filter lost local entry');
if (!out.dns['nameserver-policy']['+.example.test']) throw new Error('nameserver-policy lost local entry');
if (out.rules[0] !== 'DOMAIN-SUFFIX,example.test,DIRECT') throw new Error('local prepend rule not first');
const claudeIdx = out.rules.findIndex(r => r.includes('claude.ai,🏠 AI 家宽'));
const directIdx = out.rules.findIndex(r => r === 'RULE-SET,direct_extra,DIRECT');
if (claudeIdx < 0 || directIdx < 0 || claudeIdx > directIdx) {
  throw new Error('CLAUDE_RULES must precede direct_extra');
}
for (const g of out['proxy-groups']) {
  if (!Array.isArray(g.proxies) || g.proxies.length === 0) throw new Error('Empty group: ' + g.name);
}

// Without x-home-proxy-providers, 🏠 AI 家宽 falls back to [REJECT, ...validProxies] and attaches no use
const noProvOut = ctx.main({
  ipv6: false,
  'proxy-providers': { unrequested: { type: 'http', url: 'https://example.invalid/x' } },
  proxies: [{ name: '🇯🇵 日本 01' }, { name: '🇺🇸 US-Direct-Home 01' }]
}, 'no-prov');
const aiHomeNoProv = noProvOut['proxy-groups'].find(g => g.name === '🏠 AI 家宽');
if (aiHomeNoProv.use) throw new Error('Unrequested proxy-provider must not auto-attach');
if (aiHomeNoProv.proxies[0] !== 'REJECT' || !aiHomeNoProv.proxies.includes('🇺🇸 US-Direct-Home 01')) {
  throw new Error('🏠 AI 家宽 fallback list invalid');
}

// Edge case: zero proxies
const emptyOut = ctx.main({ ipv6: false, proxies: [] }, 'empty');
for (const g of emptyOut['proxy-groups']) {
  if (!Array.isArray(g.proxies) || g.proxies.length === 0) throw new Error('Empty group in zero-proxy mode: ' + g.name);
}
if (emptyOut.dns.ipv6 !== false) throw new Error('DNS ipv6 must be false when config.ipv6 is false');
console.log('JS_SMOKE_OK');
"""
        res2 = subprocess.run(["node", "-e", smoke, str(js_path)], capture_output=True, text=True)
        if res2.returncode != 0 or "JS_SMOKE_OK" not in res2.stdout:
            errors.append(f"[JS] smoke test failed: {res2.stderr or res2.stdout}")

    # 2. Validate Shadowrocket_Daily.conf syntax, regexes, Fail-Closed REJECT, group refs
    text = sr_path.read_text(encoding="utf-8")
    section = None
    groups: dict[str, str] = {}
    rules: list[tuple[int, str]] = []
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section == "Proxy Group":
            if "=" not in line:
                errors.append(f"[SR] Line {idx}: invalid group line")
                continue
            name, rhs = [x.strip() for x in line.split("=", 1)]
            groups[name] = rhs
            m = re.search(r"policy-regex-filter=(.+)$", rhs)
            if m:
                pat = m.group(1).strip()
                if "," in pat:
                    errors.append(f"[SR] Line {idx}: comma inside regex")
                try:
                    re.compile(pat)
                except re.error as e:
                    errors.append(f"[SR] Line {idx}: invalid regex: {e}")
        elif section == "Rule":
            rules.append((idx, line))

    ai_home_rhs = groups.get("🏠 AI 家宽", "")
    parts = [p.strip() for p in ai_home_rhs.split(",")]
    if len(parts) < 2 or parts[0] != "select" or parts[1] != "REJECT":
        errors.append("[SR] 🏠 AI 家宽 must be Fail-Closed (select, REJECT, ...)")
    if "policy-regex-filter=" in ai_home_rhs:
        errors.append("[SR] 🏠 AI 家宽 must not carry policy-regex-filter directly (use 🏠 家宽候选 so REJECT stays default)")
    home_cand_rhs = groups.get("🏠 家宽候选", "")
    if "家宽" not in home_cand_rhs or "20x" not in home_cand_rhs or "hk" not in home_cand_rhs.lower():
        errors.append("[SR] 🏠 家宽候选 must filter residential keywords and exclude HK/MO/CN/20x")
    ai_fixed_rhs = groups.get("📌 AI 固定节点", "")
    af_parts = [p.strip() for p in ai_fixed_rhs.split(",")]
    if len(af_parts) < 2 or af_parts[0] != "select" or af_parts[1] != "🇯🇵 日本固定候选":
        errors.append("[SR] 📌 AI 固定节点 must default to 🇯🇵 日本固定候选 (select, 🇯🇵 日本固定候选, ...)")
    if "日本" not in groups.get("🇯🇵 日本固定候选", ""):
        errors.append("[SR] 🇯🇵 日本固定候选 must filter Japan nodes")

    builtin = {"DIRECT", "REJECT", "REJECT-DROP", "PROXY"}
    for gname, rhs in groups.items():
        gparts = [p.strip() for p in rhs.split(",")]
        if gparts[0] in {"select", "fallback"}:
            for mem in gparts[1:]:
                if "=" in mem:
                    continue
                if mem not in groups and mem not in builtin:
                    errors.append(f"[SR] Group {gname} references unknown member: {mem}")
    for idx, line in rules:
        rparts = [p.strip() for p in line.split(",")]
        pol = rparts[1] if rparts[0] == "FINAL" else rparts[2]
        if pol not in groups and pol not in builtin:
            errors.append(f"[SR] Line {idx}: unknown policy {pol}")

    # 3. Verify all .mrs files exist and are non-empty
    for name in ("ai", "media", "dev", "tiktok", "ads", "direct_extra"):
        mp = dist_dir / "mihomo" / f"{name}.mrs"
        if not mp.exists() or mp.stat().st_size == 0:
            errors.append(f"[MRS] Missing or empty {mp}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate proxy-rules source and built artifacts")
    parser.add_argument("--dist", default=None, help="Also validate built dist directory")
    args = parser.parse_args()

    errors: list[str] = []
    errors.extend(check_secrets(include_dist=bool(args.dist)))
    errors.extend(check_custom_files())
    if args.dist:
        errors.extend(check_dist_artifacts(Path(args.dist)))

    if errors:
        print("CHECK FAILED:", file=sys.stderr)
        for e in errors:
            print("  -", e, file=sys.stderr)
        return 1

    print("[CHECK] All security & syntax checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
