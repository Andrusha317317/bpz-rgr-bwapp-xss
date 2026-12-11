"""Зводить результати сканерів у короткий summary.json і summary.txt.

Запуск: python3 security/summarize.py scans/before
"""
import json
import sys
from collections import Counter
from pathlib import Path

# Файли, що входять в обсяг аудиту (профіль варіанта: XSS)
IN_SCOPE_PREFIX = ("app/xss_", "app/functions_external.php", "app/js/")


def in_scope(path: str) -> bool:
    return path.startswith(IN_SCOPE_PREFIX)


def load(p: Path):
    if not p.exists() or p.stat().st_size == 0:
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def main(out_dir: str) -> None:
    out = Path(out_dir)
    summary = {}

    sg = load(out / "semgrep.json") or {"results": []}
    res = sg["results"]
    summary["semgrep_total"] = len(res)
    scoped = [r for r in res if in_scope(r["path"])]
    summary["semgrep_in_scope"] = len(scoped)
    summary["semgrep_by_rule_in_scope"] = dict(
        Counter(r["check_id"].split(".")[-1] for r in scoped).most_common()
    )
    summary["semgrep_by_file_in_scope"] = dict(
        Counter(r["path"] for r in scoped).most_common()
    )

    rj = load(out / "retire.json")
    libs = []
    if rj:
        for f in rj.get("data", []):
            for r in f.get("results", []):
                if r.get("vulnerabilities"):
                    cves = []
                    for v in r["vulnerabilities"]:
                        cves += v.get("identifiers", {}).get("CVE", [])
                    libs.append({
                        "file": f["file"],
                        "component": r["component"],
                        "version": r["version"],
                        "vulns": len(r["vulnerabilities"]),
                        "cves": sorted(set(cves)),
                    })
    summary["retire_vulnerable_libs"] = libs

    gl = load(out / "gitleaks.json") or []
    summary["gitleaks_total"] = len(gl)
    summary["gitleaks"] = [
        {"file": g.get("File"), "line": g.get("StartLine"), "rule": g.get("RuleID")}
        for g in gl
    ]

    (out / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    lines = [
        f"Semgrep: усього {summary['semgrep_total']}, в обсязі аудиту {summary['semgrep_in_scope']}",
        *[f"  {k}: {v}" for k, v in summary["semgrep_by_rule_in_scope"].items()],
        f"Retire.js: вразливих бібліотек {len(libs)}",
        *[f"  {l['component']} {l['version']} ({l['file']}): {l['vulns']} вразл." for l in libs],
        f"Gitleaks: знахідок {summary['gitleaks_total']}",
    ]
    (out / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "scans/latest")
