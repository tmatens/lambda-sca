"""Compare lambda-sca with plain Grype against an oracle, per corpus case.

Usage: python3 -I compare.py <results-dir> <corpus-dir>

<results-dir>/<case>/ holds lambda-sca.json, grype.json (plain Grype on the
unpacked artifact), oracle.json (Grype on the case's true package list) and
meta.txt (exit code and seconds). A finding is the pair (vulnerability,
package name); vulnerabilities match when any ID or alias overlaps.
"""
import json, os, re, sys

def norm(name):
    return re.sub(r"[-_.]+", "-", name.lower())

def grype_findings(path):
    out = []
    if not os.path.exists(path):
        return None
    for m in json.load(open(path)).get("matches", []):
        v = m["vulnerability"]
        ids = {v["id"]} | {r["id"] for r in m.get("relatedVulnerabilities", [])}
        name = m["artifact"]["name"]
        # Grype names maven artifacts by artifactId; keep it comparable.
        out.append((frozenset(ids), norm(name.split(":")[-1]), m["artifact"]["version"]))
    return out

def lsca_findings(path):
    if not os.path.exists(path):
        return None, None
    r = json.load(open(path))
    out = []
    for f in r.get("findings", []):
        ids = {f["id"], *f.get("aliases", [])}
        out.append((frozenset(ids), norm(f["packageName"].split(":")[-1]), f["version"], f["resolution"], f["evidence"]))
    return out, r

def covered(item, pool):
    ids, name = item[0], item[1]
    return any(name == p[1] and ids & p[0] for p in pool)

FAILURES = []

def check_layered(case, meta, report):
    """Print whether every expected package copy got the expected status.
    A mismatch fails the run: these are hard expectations."""
    if report is None:
        print(f"LAYERED {case}: no report")
        FAILURES.append(case)
        return
    got = {}
    for p in report.get("packages", []):
        got.setdefault((norm(p["name"]), p["version"]), []).append(p["resolution"]["status"])
    bad = []
    for e in meta["expect"]:
        statuses = got.get((norm(e["name"]), e["version"]), [])
        if statuses != [e["status"]]:
            bad.append(f'{e["name"]}@{e["version"]}: want {e["status"]}, got {statuses or "missing"}')
    gating = sorted({f["resolution"] for f in report.get("findings", [])})
    print(f"LAYERED {case}: {'ok' if not bad else 'MISMATCH ' + '; '.join(bad)} (finding resolutions: {gating})")
    if bad:
        FAILURES.append(case)

lock_totals = {}

def main():
    results, corpus = sys.argv[1], sys.argv[2]
    rows, totals = [], {}
    for case in sorted(os.listdir(results)):
        d = os.path.join(results, case)
        meta = json.load(open(os.path.join(corpus, case, "meta.json")))
        oracle = grype_findings(os.path.join(d, "oracle.json")) or []
        grype = grype_findings(os.path.join(d, "grype.json")) or []
        lsca, report = lsca_findings(os.path.join(d, "lambda-sca.json"))
        info = dict(l.split("=", 1) for l in open(os.path.join(d, "meta.txt")).read().split())
        if meta["kind"] == "layered":
            check_layered(case, meta, report)
            continue
        if lsca is None:
            rows.append((case, meta["kind"], len(oracle), "-", "-", "-", "-", info.get("exit"), info.get("seconds"), "no report"))
            continue
        # Only findings for packages the runtime may load count towards
        # recall; shadowed copies are reported but not loaded.
        found = [f for f in lsca]
        l_hit = sum(covered(o, found) for o in oracle)
        g_hit = sum(covered(o, grype) for o in oracle)
        extra = [f for f in lsca if not covered(f, oracle)]
        inferred = sum(1 for f in lsca if f[4] == "inferred")
        spots = len(report.get("blindSpots", []))
        rows.append((case, meta["kind"], len(oracle), l_hit, g_hit, len(extra), inferred,
                     info.get("exit"), info.get("seconds"), f"{spots} blind spot(s), complete={report.get('complete')}"))
        t = totals.setdefault(meta["kind"], [0, 0, 0, 0, 0])
        t[0] += len(oracle); t[1] += l_hit; t[2] += g_hit; t[3] += len(extra); t[4] += 1
        locked, lrep = lsca_findings(os.path.join(d, "lambda-sca-lock.json"))
        if locked is not None:
            lt = lock_totals.setdefault(meta["kind"], [0, 0, 0, 0, 0])
            hit = sum(covered(o, locked) for o in oracle)
            lex = [f for f in locked if not covered(f, oracle)]
            lt[0] += len(oracle); lt[1] += hit; lt[2] += len(lex); lt[3] += 1; lt[4] += 1 if lrep.get("complete") else 0
        if extra:
            print(f"EXTRA {case}: " + "; ".join(f"{sorted(e[0])[0]} {e[1]}@{e[2]} ({e[3]}, {e[4]})" for e in extra[:8]))

    hdr = ("case", "kind", "oracle", "lambda-sca", "grype", "extra", "inferred", "exit", "seconds", "notes")
    print("\n| " + " | ".join(hdr) + " |\n|" + "---|" * len(hdr))
    for r in rows:
        print("| " + " | ".join(str(x) for x in r) + " |")
    print("\n| kind | artifacts | oracle findings | lambda-sca found | grype found | lambda-sca extra |\n|---|---|---|---|---|---|")
    for k, (o, l, g, e, n) in sorted(totals.items()):
        pct = lambda a: f"{a} ({100*a/o:.0f}%)" if o else str(a)
        print(f"| {k} | {n} | {o} | {pct(l)} | {pct(g)} | {e} |")
    if lock_totals:
        print("\nWith --lockfile (the lockfile the bundle was built from):\n")
        print("| kind | artifacts | oracle findings | lambda-sca found | extra (in lockfile, not in bundle) | complete |\n|---|---|---|---|---|---|")
        for k, (o, l, e, n, c) in sorted(lock_totals.items()):
            print(f"| {k} | {n} | {o} | {l} ({100*l/o:.0f}%) | {e} | {c} of {n} |")
            if c < n:
                FAILURES.append(f"{k}: {n - c} scan(s) with --lockfile still incomplete")

if __name__ == "__main__":
    main()
    if FAILURES:
        print(f"\nEvaluation failures: {'; '.join(FAILURES)}")
        sys.exit(1)
