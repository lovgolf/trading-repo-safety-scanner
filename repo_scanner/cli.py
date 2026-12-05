"""repo-scan <path or git URL> [--json] [--min LEVEL]. Static, read-only. Exit code 2 if CRITICAL or HIGH found."""
import argparse
import json
import os
import sys

from .rules import SEV_ORDER
from .scan import clone_and_scan, scan_path


def render(res: dict, min_level: str) -> str:
    keep = [h for h in res["hits"] if SEV_ORDER[h["severity"]] <= SEV_ORDER[min_level]]
    c = res["counts"]
    out = [f"Scanned {res['target']}  ({res['files_scanned']} text files, nothing was run)",
           "Findings: " + ", ".join(f"{k} {v}" for k, v in c.items()), ""]
    for h in keep:
        loc = f"{h['path']}:{h['line']}" if h["line"] else h["path"]
        out.append(f"[{h['severity']:<8}] {h['rule']:<20} {loc}\n           {h['why']}\n           > {h['snippet']}")
    hidden = len(res["hits"]) - len(keep)
    if hidden:
        out.append(f"\n({hidden} lower-level finding(s) hidden; use --min INFO to see all)")
    if c["CRITICAL"] or c["HIGH"]:
        out.append("\nVERDICT: do NOT run this code or give it a funded wallet until every HIGH/CRITICAL line is explained.")
    else:
        out.append("\nNo high-risk patterns found. This is not a guarantee: read the code and use a throwaway wallet.")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="repo-scan", description="Static safety scan of a trading bot repo (never runs it).")
    ap.add_argument("target", help="local folder or public git URL")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--min", default="LOW", choices=list(SEV_ORDER), help="lowest level to print (default LOW)")
    ap.add_argument("--exclude", action="append", default=[], metavar="DIR",
                    help="skip a folder or file, relative to the repo root (repeatable)")
    a = ap.parse_args(argv)
    res = scan_path(a.target, a.exclude) if os.path.isdir(a.target) else clone_and_scan(a.target, a.exclude)
    print(json.dumps(res, indent=2) if a.json else render(res, a.min))
    return 2 if res["counts"]["CRITICAL"] or res["counts"]["HIGH"] else 0


if __name__ == "__main__":
    sys.exit(main())
