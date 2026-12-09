#!/usr/bin/env python3
"""
Single-source compiler for proxy-rules:
- Fetches MetaCubeX/meta-rules-dat (meta branch) .list upstream sources
- Merges & cleans them with custom/*.txt rich-prefix rules
- Compiles Mihomo binary .mrs rulesets + classical text custom lists + clash_common.js
- Generates Shadowrocket sr/*.list + Shadowrocket_Daily.conf
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CUSTOM_DIR = ROOT / "custom"
TMPL_DIR = ROOT / "templates"
DEFAULT_RELEASE_BASE = "https://raw.githubusercontent.com/NuyohaUUwa/proxy-rules/release"
METACUBEX_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/"

UPSTREAM_LISTS = {
    "anthropic": ["geosite/anthropic.list"],
    "ai": [
        "geosite/openai.list",
        "geosite/google-gemini.list",
        "geosite/category-ai-!cn.list",
    ],
    "tiktok": ["geosite/tiktok.list"],
    "media": [
        "geosite/youtube.list",
        "geosite/netflix.list",
        "geosite/disney.list",
        "geosite/spotify.list",
    ],
    "dev": [
        "geosite/github.list",
        "geosite/google.list",
        "geosite/microsoft.list",
        "geosite/onedrive.list",
        "geosite/docker.list",
    ],
    "microsoft_cn": ["geosite/microsoft@cn.list"],
    "direct_extra": [
        "geosite/apple-cn.list",
        "geosite/apple@cn.list",
        "geosite/microsoft@cn.list",
        "geosite/win-update.list",
        "geosite/xbox.list",
    ],
    "ads": ["geosite/category-ads-all.list"],
}

DEV_EXTRA_DOMAINS = [
    "+.r2.cloudflarestorage.com",
]

ADS_EXCLUDE_SUBSTRINGS = (
    "sentry.io",
    "getsentry.com",
    "ad.12306.cn",
    "ad.10010.com",
    "ynuf.alipay.com",
    "kepler.jd.com",
    "keplerapi.jd.com",
    "mapi.m.jd.com",
)

STATIC_PRIVATE_RULES = [
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "DOMAIN,localhost,DIRECT",
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN-SUFFIX,lan,DIRECT",
    "DOMAIN-SUFFIX,home.arpa,DIRECT",
    "DOMAIN-SUFFIX,internal,DIRECT",
]


def find_mihomo_bin(explicit: str | None = None) -> str:
    candidates = [explicit] if explicit else []
    candidates += [
        os.environ.get("MIHOMO_BIN"),
        shutil.which("mihomo"),
        shutil.which("verge-mihomo"),
        "/usr/bin/verge-mihomo",
    ]
    for c in candidates:
        if c and Path(c).is_file() and os.access(c, os.X_OK):
            return c
    raise RuntimeError(
        "mihomo binary not found. Install mihomo or pass --mihomo /path/to/mihomo"
    )


def fetch_text(url: str, retries: int = 3) -> list[str]:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "proxy-rules-builder/2.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status} for {url}")
                raw = resp.read().decode("utf-8")
                lines = []
                for line in raw.splitlines():
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    lines.append(s)
                return lines
        except Exception as e:
            last_err = e
            if attempt < retries:
                time.sleep(attempt * 1.5)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}")


def normalize_domain_entry(entry: str) -> str | None:
    """Normalize MetaCubeX geosite .list line for Mihomo domain text format."""
    s = entry.strip().lower()
    if not s or s.startswith("#"):
        return None
    if s.startswith("regexp:"):
        return None
    if s.startswith("full:"):
        s = s[5:]
    if s.startswith("domain:"):
        s = "+." + s[7:]
    if s.startswith("."):
        s = "+" + s
    if "," in s or " " in s:
        return None
    return s


def domain_entry_to_classical(entry: str, policy: str | None = None) -> str:
    """Convert Mihomo domain entry ('+.foo.com' or 'bar.com') to classical rule."""
    if entry.startswith("+."):
        base = f"DOMAIN-SUFFIX,{entry[2:]}"
    elif entry.startswith("."):
        base = f"DOMAIN-SUFFIX,{entry[1:]}"
    else:
        base = f"DOMAIN,{entry}"
    return f"{base},{policy}" if policy else base


def parse_custom_file(path: Path) -> list[tuple[str, str]]:
    """Parse custom/*.txt rich prefix lines into (kind, value) tuples."""
    if not path.exists():
        return []
    items: list[tuple[str, str]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if "," in line:
            raise ValueError(f"{path}:{lineno}: commas are not allowed in custom rules: {line}")
        if line.startswith("="):
            items.append(("DOMAIN", line[1:].strip().lower()))
        elif line.startswith("kw:"):
            items.append(("DOMAIN-KEYWORD", line[3:].strip().lower()))
        elif line.startswith("ip:"):
            items.append(("IP-CIDR", line[3:].strip()))
        elif line.startswith("ip6:"):
            items.append(("IP-CIDR6", line[4:].strip()))
        elif line.startswith("asn:"):
            items.append(("IP-ASN", line[4:].strip()))
        elif line.startswith("process:"):
            items.append(("PROCESS-NAME", line[8:].strip()))
        else:
            items.append(("DOMAIN-SUFFIX", line.lstrip("+.").lower()))
    return items


def format_classical_rule(
    kind: str,
    val: str,
    policy: str | None = None,
    *,
    target: str = "mihomo",
) -> str | None:
    if target == "sr" and kind == "PROCESS-NAME":
        return None
    if kind in {"IP-CIDR", "IP-CIDR6", "IP-ASN"}:
        if policy:
            return f"{kind},{val},{policy},no-resolve"
        return f"{kind},{val},no-resolve"
    if policy:
        return f"{kind},{val},{policy}"
    return f"{kind},{val}"


def compile_mrs(mihomo_bin: str, domains: list[str], out_mrs: Path, behavior: str = "domain") -> None:
    if not domains:
        raise RuntimeError(f"Refusing to compile empty MRS: {out_mrs}")
    out_mrs.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".list", delete=False) as tf:
        tf.write("\n".join(domains) + "\n")
        tmp_path = Path(tf.name)
    try:
        res = subprocess.run(
            [mihomo_bin, "convert-ruleset", behavior, "text", str(tmp_path), str(out_mrs)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"mihomo convert-ruleset failed for {out_mrs.name}: {res.stderr or res.stdout}"
            )
    finally:
        tmp_path.unlink(missing_ok=True)


def dedup_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def strip_domain_root(entry: str) -> str:
    return entry[2:] if entry.startswith("+.") else entry.lstrip(".")


def is_excluded(entry: str, excluded_roots: set[str]) -> bool:
    root = strip_domain_root(entry)
    for ex in excluded_roots:
        if root == ex or root.endswith("." + ex):
            return True
    return False


def write_sr_list(out_path: Path, title: str, lines: list[str], build_time: str) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = [
        f"# NAME: {title}",
        f"# UPDATED: {build_time}",
        f"# TOTAL: {len(lines)}",
    ]
    body = header + lines
    out_path.write_text("\n".join(body) + "\n", encoding="utf-8")


def write_mihomo_classical_list(out_path: Path, title: str, lines: list[str], build_time: str) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = [
        f"# NAME: {title}",
        "# FORMAT: mihomo classical text",
        f"# UPDATED: {build_time}",
        f"# TOTAL: {len(lines)}",
    ]
    body = header + lines
    out_path.write_text("\n".join(body) + "\n", encoding="utf-8")


def build(release_base: str, out_dir: Path, mihomo_bin: str) -> None:
    build_time = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # 1. Fetch all upstream lists in parallel
    all_paths = sorted({p for plist in UPSTREAM_LISTS.values() for p in plist})
    fetched: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        fut_map = {ex.submit(fetch_text, METACUBEX_BASE + p): p for p in all_paths}
        for fut, p in fut_map.items():
            fetched[p] = fut.result()

    def collect_domains(key: str) -> list[str]:
        raw: list[str] = []
        for p in UPSTREAM_LISTS[key]:
            for line in fetched[p]:
                norm = normalize_domain_entry(line)
                if norm:
                    raw.append(norm)
        return sorted(set(raw))

    anthropic_domains = collect_domains("anthropic")
    anthropic_roots = {strip_domain_root(d) for d in anthropic_domains} | {
        "anthropic.com",
        "claude.ai",
        "claude.com",
        "clau.de",
        "claude.dev",
        "claudeusercontent.com",
        "claudemcpclient.com",
        "claudemcpcontent.com",
        "modelcontextprotocol.io",
    }

    # Parse custom/*.txt
    custom_claude = parse_custom_file(CUSTOM_DIR / "claude.txt")
    custom_ai = parse_custom_file(CUSTOM_DIR / "ai.txt")
    custom_direct = parse_custom_file(CUSTOM_DIR / "direct.txt")
    custom_proxy = parse_custom_file(CUSTOM_DIR / "proxy.txt")

    custom_direct_roots = {
        val for kind, val in custom_direct if kind in {"DOMAIN", "DOMAIN-SUFFIX"}
    }

    # 2. Clean & merge upstream domain categories
    # AI: OpenAI + Gemini + category-ai-!cn minus Anthropic/Claude
    ai_domains = [
        d for d in collect_domains("ai")
        if not is_excluded(d, anthropic_roots)
        and "anthropic" not in d
        and "claude" not in d
    ]

    tiktok_domains = collect_domains("tiktok")
    media_domains = collect_domains("media")

    # Dev: subtract microsoft@cn and add Cloudflare R2
    ms_cn_roots = {strip_domain_root(d) for d in collect_domains("microsoft_cn")}
    dev_domains = sorted(
        set(
            [d for d in collect_domains("dev") if not is_excluded(d, ms_cn_roots)]
            + DEV_EXTRA_DOMAINS
        )
    )

    direct_extra_domains = [
        d for d in collect_domains("direct_extra")
        if not is_excluded(d, anthropic_roots)
        and "anthropic" not in d
        and "claude" not in d
    ]

    # Ads: strip Sentry, domestic false positives, custom_direct, and Anthropic
    ads_exclude_roots = set(ADS_EXCLUDE_SUBSTRINGS) | custom_direct_roots | anthropic_roots
    ads_domains = [
        d for d in collect_domains("ads")
        if not is_excluded(d, ads_exclude_roots)
    ]

    # Upstream sanity bounds: abort on empty/truncated upstream responses
    min_bounds = {
        "anthropic": (anthropic_domains, 5),
        "ai": (ai_domains, 50),
        "tiktok": (tiktok_domains, 10),
        "media": (media_domains, 100),
        "dev": (dev_domains, 500),
        "direct_extra": (direct_extra_domains, 200),
        "ads": (ads_domains, 200),
    }
    for key, (items, min_count) in min_bounds.items():
        if len(items) < min_count:
            raise RuntimeError(
                f"Upstream sanity check failed for {key}: got {len(items)} (< {min_count})"
            )

    # 3. Prepare output directory cleanly
    if out_dir.exists():
        shutil.rmtree(out_dir)
    mihomo_dir = out_dir / "mihomo"
    sr_dir = out_dir / "sr"
    mihomo_dir.mkdir(parents=True)
    sr_dir.mkdir(parents=True)

    # 4. Compile Mihomo .mrs binary files
    mrs_targets = {
        "ai": ai_domains,
        "media": media_domains,
        "dev": dev_domains,
        "tiktok": tiktok_domains,
        "ads": ads_domains,
        "direct_extra": direct_extra_domains,
    }
    for name, doms in mrs_targets.items():
        compile_mrs(mihomo_bin, doms, mihomo_dir / f"{name}.mrs", behavior="domain")
        print(
            f"[MRS] {name}.mrs: {len(doms)} domains -> {(mihomo_dir / f'{name}.mrs').stat().st_size} bytes"
        )

    # 5. Emit Mihomo classical text personal dynamic lists
    mihomo_custom_direct = dedup_preserve(
        [r for k, v in custom_direct if (r := format_classical_rule(k, v, target="mihomo"))]
    )
    mihomo_custom_ai = dedup_preserve(
        [r for k, v in custom_ai if (r := format_classical_rule(k, v, target="mihomo"))]
    )
    mihomo_custom_proxy = dedup_preserve(
        [r for k, v in custom_proxy if (r := format_classical_rule(k, v, target="mihomo"))]
    )

    write_mihomo_classical_list(mihomo_dir / "custom_direct.list", "custom_direct", mihomo_custom_direct, build_time)
    write_mihomo_classical_list(mihomo_dir / "custom_ai.list", "custom_ai", mihomo_custom_ai, build_time)
    write_mihomo_classical_list(mihomo_dir / "custom_proxy.list", "custom_proxy", mihomo_custom_proxy, build_time)

    # 6. Build static inline Claude rules (custom/claude.txt + MetaCubeX anthropic.list)
    mihomo_claude_rules = dedup_preserve(
        [
            r
            for k, v in custom_claude
            if (r := format_classical_rule(k, v, "🏠 AI 家宽", target="mihomo"))
        ]
        + [domain_entry_to_classical(d, "🏠 AI 家宽") for d in anthropic_domains]
    )

    sr_skipped: list[str] = []
    sr_claude_rules_raw: list[str] = []
    for k, v in custom_claude:
        r = format_classical_rule(k, v, "🏠 AI 家宽", target="sr")
        if r is None:
            sr_skipped.append(f"{k}:{v}")
        else:
            sr_claude_rules_raw.append(r)
    sr_claude_rules = dedup_preserve(
        sr_claude_rules_raw + [domain_entry_to_classical(d, "🏠 AI 家宽") for d in anthropic_domains]
    )
    if sr_skipped:
        print(f"[SR] Skipped incompatible rules for Shadowrocket: {', '.join(sr_skipped)}")

    # Domains from custom/direct.txt to inject into Mihomo dns.nameserver-policy (domain syntax)
    custom_direct_dns_domains = dedup_preserve(
        [
            (f"+.{v}" if k == "DOMAIN-SUFFIX" else v)
            for k, v in custom_direct
            if k in {"DOMAIN-SUFFIX", "DOMAIN"}
        ]
    )

    # 7. Render clash_common.js
    clash_tmpl = (TMPL_DIR / "clash_common.js.tmpl").read_text(encoding="utf-8")
    clash_js = (
        clash_tmpl
        .replace("__BUILD_TIME__", build_time)
        .replace("__RELEASE_BASE__", release_base.rstrip("/"))
        .replace("__HAS_CUSTOM_DIRECT__", "true" if mihomo_custom_direct else "false")
        .replace("__HAS_CUSTOM_AI__", "true" if mihomo_custom_ai else "false")
        .replace("__HAS_CUSTOM_PROXY__", "true" if mihomo_custom_proxy else "false")
        .replace("__PRIVATE_RULES_JSON__", json.dumps(STATIC_PRIVATE_RULES, ensure_ascii=False, indent=2))
        .replace("__CLAUDE_RULES_JSON__", json.dumps(mihomo_claude_rules, ensure_ascii=False, indent=2))
        .replace(
            "__CUSTOM_DIRECT_DNS_DOMAINS_JSON__",
            json.dumps(custom_direct_dns_domains, ensure_ascii=False, indent=2),
        )
    )
    (mihomo_dir / "clash_common.js").write_text(clash_js, encoding="utf-8")
    print(f"[JS ] clash_common.js: {len(mihomo_claude_rules)} inline Claude rules, {len(clash_js.encode())} bytes")

    # 8. Emit Shadowrocket sr/*.list
    sr_ai_lines = dedup_preserve(
        [r for k, v in custom_ai if (r := format_classical_rule(k, v, target="sr"))]
        + [domain_entry_to_classical(d) for d in ai_domains]
    )
    sr_media_lines = [domain_entry_to_classical(d) for d in media_domains]
    sr_dev_lines = [domain_entry_to_classical(d) for d in dev_domains]
    sr_tiktok_lines = [domain_entry_to_classical(d) for d in tiktok_domains]
    sr_ads_lines = [domain_entry_to_classical(d) for d in ads_domains]
    sr_direct_extra_lines = dedup_preserve(
        [r for k, v in custom_direct if (r := format_classical_rule(k, v, target="sr"))]
        + [domain_entry_to_classical(d) for d in direct_extra_domains]
    )
    sr_custom_proxy_lines = dedup_preserve(
        [r for k, v in custom_proxy if (r := format_classical_rule(k, v, target="sr"))]
    )

    write_sr_list(sr_dir / "ai.list", "ai", sr_ai_lines, build_time)
    write_sr_list(sr_dir / "media.list", "media", sr_media_lines, build_time)
    write_sr_list(sr_dir / "dev.list", "dev", sr_dev_lines, build_time)
    write_sr_list(sr_dir / "tiktok.list", "tiktok", sr_tiktok_lines, build_time)
    write_sr_list(sr_dir / "ads.list", "ads", sr_ads_lines, build_time)
    write_sr_list(sr_dir / "direct_extra.list", "direct_extra", sr_direct_extra_lines, build_time)
    write_sr_list(sr_dir / "custom_proxy.list", "custom_proxy", sr_custom_proxy_lines, build_time)

    # 9. Render Shadowrocket_Daily.conf
    sr_custom_proxy_rule = (
        f"RULE-SET,{release_base.rstrip('/')}/sr/custom_proxy.list,🚀 节点选择"
        if sr_custom_proxy_lines
        else "# (custom/proxy.txt 当前为空，已跳过挂载)"
    )
    sr_tmpl = (TMPL_DIR / "shadowrocket.conf.tmpl").read_text(encoding="utf-8")
    sr_conf = (
        sr_tmpl
        .replace("__BUILD_TIME__", build_time)
        .replace("__RELEASE_BASE__", release_base.rstrip("/"))
        .replace("__SR_PRIVATE_RULES__", "\n".join(STATIC_PRIVATE_RULES))
        .replace("__SR_CLAUDE_RULES__", "\n".join(sr_claude_rules))
        .replace("__SR_CUSTOM_PROXY_RULE__", sr_custom_proxy_rule)
    )
    (sr_dir / "Shadowrocket_Daily.conf").write_text(sr_conf, encoding="utf-8")
    print(f"[SR ] Shadowrocket_Daily.conf: {len(sr_claude_rules)} inline Claude rules, {len(sr_conf.encode())} bytes")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Mihomo and Shadowrocket release artifacts")
    parser.add_argument("--release-base", default=os.environ.get("RELEASE_BASE", DEFAULT_RELEASE_BASE))
    parser.add_argument("--out", default=str(ROOT / "dist"))
    parser.add_argument("--mihomo", default=None)
    args = parser.parse_args()

    mihomo_bin = find_mihomo_bin(args.mihomo)
    print(f"[BUILD] Using mihomo: {mihomo_bin}")
    build(args.release_base, Path(args.out), mihomo_bin)
    print("[BUILD] Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
