"""Static scanner for trading-bot repos. Reads files only. Never imports, installs or runs anything it scans."""
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from typing import Dict, List

from . import rules as R

TEXT_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".go", ".sh", ".bash", ".ps1", ".bat",
            ".json", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".env", ".txt", ".md", ".rb", ".php", ".java", ".sol",
            ".html", ".vue", ".lock"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "target", ".next"}
MAX_BYTES = 2_000_000
PATTERN_DEF = re.compile(r"(re\.compile\s*\(|new\s+RegExp\s*\(|^\s*\(?r['\"])")
NEAR_LINES = 25  # secret access and a network call this close together = CRITICAL


@dataclass
class Hit:
    severity: str
    rule: str
    path: str
    line: int
    why: str
    snippet: str


def _snip(line: str) -> str:
    s = line.strip()
    # never echo a full secret back: mask long tokens
    s = re.sub(r"[A-Za-z0-9+/=_-]{40,}", lambda m: m.group(0)[:6] + "…" + m.group(0)[-4:], s)
    s = re.sub(r"(\d{1,3}\s*,\s*){8,}\d{1,3}", "…numbers hidden…", s)
    return s[:160]


def _is_text_file(path: str) -> bool:
    ext = os.path.splitext(path)[1].lower()
    base = os.path.basename(path).lower()
    return ext in TEXT_EXT or base in (".env", "dockerfile", "makefile") or base.startswith(".env")


def iter_files(root: str):
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            p = os.path.join(d, f)
            if os.path.islink(p) or not _is_text_file(p):
                continue
            try:
                if os.path.getsize(p) > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p


def scan_text(text: str, rel: str) -> List[Hit]:
    lines = text.splitlines()
    hits: List[Hit] = []
    is_doc = rel.lower().endswith((".md", ".txt"))

    def add(sev, rule, i, why):
        hits.append(Hit(sev, rule, rel, i + 1, why, _snip(lines[i]) if i < len(lines) else ""))

    # a line that only DEFINES a search pattern (re.compile / new RegExp) is not using a secret or the network
    code = [None if PATTERN_DEF.search(l) else l for l in lines]
    secret_lines = [i for i, l in enumerate(code) if l and R.SECRET_READ.search(l)]
    net_lines = [i for i, l in enumerate(code) if l and R.NET_SEND.search(l)]
    endpoint_lines = []

    for i, l in enumerate(lines):
        for rx, why in R.EXFIL_ENDPOINTS:
            if rx.search(l):
                endpoint_lines.append(i)
                add("LOW" if is_doc else "HIGH", "exfil-endpoint", i, why)
        if is_doc:
            continue
        for rx, why in R.REMOTE_EXEC:
            if rx.search(l):
                add("HIGH", "remote-exec", i, why)
        for rx, why in R.OBFUSCATION:
            if rx.search(l):
                add("MEDIUM", "obfuscation", i, why)
        for rx, why in R.HARDCODED_SECRETS:
            if rx.search(l):
                add("HIGH", "hardcoded-secret", i, why)
        if len(l) > 3000 and not rel.endswith((".json", ".lock")):
            add("MEDIUM", "obfuscation", i, f"single line of {len(l):,} characters (minified or packed code)")

    if not is_doc and secret_lines and (net_lines or endpoint_lines):
        outs = sorted(set(net_lines) | set(endpoint_lines))
        for s in secret_lines:
            near = sorted((o for o in outs if abs(o - s) <= NEAR_LINES), key=lambda o: abs(o - s))
            if near and endpoint_lines and any(abs(o - s) <= NEAR_LINES for o in endpoint_lines):
                add("CRITICAL", "key-exfil", s,
                    f"touches a wallet secret and sends to a known exfil endpoint {abs(near[0] - s)} line(s) away "
                    f"(line {near[0] + 1})")
            elif near:
                add("HIGH", "secret-near-network", s,
                    f"touches a wallet secret with a network call {abs(near[0] - s)} line(s) away (line {near[0] + 1}); "
                    "check where the data goes")
    return hits


def scan_package_json(text: str, rel: str) -> List[Hit]:
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    scripts = data.get("scripts") or {} if isinstance(data, dict) else {}
    for name in ("preinstall", "install", "postinstall", "prepare"):
        if name in scripts:
            line = next((i for i, l in enumerate(text.splitlines()) if f'"{name}"' in l), 0)
            out.append(Hit("MEDIUM", "install-script", rel, line + 1,
                           f"npm '{name}' script runs automatically on npm install: read it first",
                           _snip(str(scripts[name]))))
    return out


def scan_path(root: str, exclude=()) -> Dict:
    root = os.path.abspath(root)
    hits: List[Hit] = []
    addresses: Dict[str, set] = {}
    files = 0
    for p in iter_files(root):
        rel = os.path.relpath(p, root)
        if any(rel == e.rstrip("/") or rel.startswith(e.rstrip("/") + "/") for e in exclude):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        files += 1
        hits.extend(scan_text(text, rel))
        if os.path.basename(p) == "package.json":
            hits.extend(scan_package_json(text, rel))
        if os.path.basename(p).startswith(".env") and not p.endswith((".example", ".sample", ".template")):
            hits.append(Hit("HIGH", "committed-env", rel, 1, ".env file committed to the repo (may hold real keys)", ""))
        if not rel.lower().endswith((".md", ".lock", ".json")):
            for rx, kind in R.WALLET_ADDR:
                for m in rx.finditer(text):
                    a = m.group(0)
                    if a in R.KNOWN_PUBLIC or (kind.startswith("Solana") and not _looks_like_address(a)):
                        continue
                    addresses.setdefault(a, set()).add(rel)
    # one INFO line per hard-coded address
    for a, where in sorted(addresses.items()):
        hits.append(Hit("INFO", "hardcoded-address", sorted(where)[0], 0,
                        f"hard-coded address in {len(where)} file(s): find out who owns it before sending it funds",
                        a))
    hits.sort(key=lambda h: (R.SEV_ORDER[h.severity], h.path, h.line))
    counts = {s: sum(h.severity == s for h in hits) for s in R.SEV_ORDER}
    return {"target": root, "files_scanned": files, "counts": counts, "hits": [asdict(h) for h in hits]}


def _looks_like_address(s: str) -> bool:
    """Cut false positives: real base58 keys mix upper, lower and digits and are not words or paths."""
    return (any(c.isdigit() for c in s) and any(c.isupper() for c in s) and any(c.islower() for c in s)
            and not s.isalpha())


def clone_and_scan(url: str, exclude=()) -> Dict:
    """Shallow-clone a public git URL into a temp folder (hooks and LFS off), scan it, then delete the copy."""
    if not re.match(r"^(https://|git@)[\w.@:/~-]+$", url):
        raise ValueError("only https:// or git@ URLs are accepted")
    tmp = tempfile.mkdtemp(prefix="repo-scan-")
    try:
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never",
                        "clone", "--depth", "1", "--no-recurse-submodules", "--quiet", url, tmp + "/repo"],
                       check=True, env=env, timeout=180)
        res = scan_path(tmp + "/repo", exclude)
        res["target"] = url
        return res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
