"""The security paper's result tables, recomputed from the per-run result files.

    python scripts/security/summarize.py runs/sec-final [--app wackopicko]
    python scripts/security/summarize.py runs/sec-final-bwapp2 --app bwapp
    python scripts/security/summarize.py runs/sec-dec --pooled      # the December batch

Reads every `sec__<app>__<front>__*.json` that `security/campaign.py` wrote under the
directory and prints, per application, for each front end found (Katalyze's explorer,
ZAP's own crawlers and, from the December batch, the random-choice control): documented
detectable vulnerabilities found per run, mean and range, under

- the pre-set rule (fixed before the first runs): `score.found_detectable`, as
  `campaign.score()` matched alerts to documented vulnerabilities by class and page;
- the strict rule (post-hoc in the first batches; the primary rule of the December batch):
  a vulnerability counts only if one of its matched alerts names a parameter (a DOM-XSS
  alert on a page URL with a payload fragment names none). Records of the December batch
  carry it (`found_strict`, from every matched alert); for older records it is computed
  from the five alerts kept per vulnerability;

each with the two-sided Mann-Whitney U p-value and the Vargha-Delaney A12 of Katalyze
against each other front end, the union over runs, and what the front end left in ZAP's
site tree before the active scan.

`--pooled` adds the December batch's pre-registered primary analysis (security.yml): for
Katalyze against ZAP's crawlers and against the random control, a stratified permutation
test over the applications (labels permuted within each application, 100,000
permutations, seed 0) of the mean over applications of the difference in the mean
proportion of documented detectable vulnerabilities found per run (strict rule); Holm's
correction over the two. Then the same over the applications never scanned before
(`--fresh`, secondary).
"""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy import stats

FRONTS = ("katalyze", "zap", "random")
FRESH = ("juiceshop", "dvna")


def strict_found(by_vulnerability: dict) -> set[str]:
    return {
        vid
        for vid, entry in by_vulnerability.items()
        if entry["detectable"] and entry.get(
            "found_strict", any(alert.get("param") for alert in entry["alerts"]))
    }


def preset_found(by_vulnerability: dict) -> set[str]:
    return {vid for vid, e in by_vulnerability.items() if e["detectable"] and e["found"]}


def a12(a: list[float], b: list[float]) -> float:
    return sum((x > y) + 0.5 * (x == y) for x in a for y in b) / (len(a) * len(b))


def mann_whitney(a: list[float], b: list[float]) -> float:
    if len(set(a) | set(b)) == 1:
        return 1.0
    return float(stats.mannwhitneyu(a, b, alternative="two-sided").pvalue)


def stratified_permutation(strata: list[tuple[list[float], list[float]]],
                           permutations: int = 100_000, seed: int = 0) -> tuple[float, float]:
    """Two-sided permutation test of the mean over strata of mean(a) - mean(b), labels
    permuted within each stratum. Returns (observed statistic, p)."""
    rng = np.random.default_rng(seed)
    observed = float(np.mean([np.mean(a) - np.mean(b) for a, b in strata]))
    total = np.zeros(permutations)
    for a, b in strata:
        values = np.asarray(list(a) + list(b), dtype=float)
        order = np.argsort(rng.random((permutations, values.size)), axis=1)
        shuffled = values[order]
        total += shuffled[:, :len(a)].mean(axis=1) - shuffled[:, len(a):].mean(axis=1)
    total /= len(strata)
    extreme = np.sum(np.abs(total) >= abs(observed) - 1e-12)
    return observed, float((1 + extreme) / (1 + permutations))


def holm(pvalues: list[float]) -> list[float]:
    order = sorted(range(len(pvalues)), key=lambda i: pvalues[i])
    adjusted, running = [0.0] * len(pvalues), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(pvalues) - rank) * pvalues[i]))
        adjusted[i] = running
    return adjusted


def _range(values: list[float]) -> str:
    return f"{statistics.mean(values):.1f} ({min(values):g}-{max(values):g})"


def load(root: Path, app: str | None = None) -> dict[tuple[str, str], list[dict]]:
    runs: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for path in sorted(root.rglob("sec__*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        if app and record["app"] != app:
            continue
        runs[(record["app"], record["front"])].append(record)
    return runs


def proportions(records: list[dict]) -> list[float]:
    return [len(strict_found(r["score"]["by_vulnerability"])) / r["score"]["detectable"]
            for r in records]


def pooled(runs: dict, apps: list[str], label: str) -> None:
    comparisons = [("katalyze", "zap"), ("katalyze", "random")]
    results = []
    for a, b in comparisons:
        strata = [(proportions(runs[(app, a)]), proportions(runs[(app, b)]))
                  for app in apps if runs.get((app, a)) and runs.get((app, b))]
        if not strata:
            results.append(None)
            continue
        results.append((*stratified_permutation(strata), len(strata)))
    adjusted = holm([r[1] for r in results if r]) if all(results) else [None] * len(results)
    print(f"pooled, {label} ({', '.join(apps)}), strict rule, proportion of detectable found:")
    for (a, b), result, p_holm in zip(comparisons, results, adjusted, strict=True):
        if result is None:
            print(f"  {a} - {b}: no runs")
            continue
        diff, p, n = result
        holm_text = f"  Holm p {p_holm:.4f}" if p_holm is not None else ""
        print(f"  {a} - {b}: mean difference {diff:+.3f} over {n} apps, "
              f"permutation p {p:.4f}{holm_text}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root", type=Path)
    parser.add_argument("--app", help="only this application (default: every one found)")
    parser.add_argument("--pooled", action="store_true",
                        help="the December batch's pre-registered pooled analysis")
    args = parser.parse_args()
    runs = load(args.root, args.app)

    apps = sorted({app for app, _ in runs})
    for app in apps:
        groups = {front: runs[(app, front)] for front in FRONTS if runs.get((app, front))}
        if "katalyze" not in groups or len(groups) < 2:
            print(f"{app}: missing a front end ({ {f: len(g) for f, g in groups.items()} })")
            continue
        detectable = groups["katalyze"][0]["score"]["detectable"]
        print(f"{app}: runs " + ", ".join(f"{f} {len(g)}" for f, g in groups.items())
              + f"; {detectable} documented detectable vulnerabilities")
        for rule, found in (("pre-set", preset_found), ("strict", strict_found)):
            sets = {f: [found(r["score"]["by_vulnerability"]) for r in g]
                    for f, g in groups.items()}
            counts = {f: [float(len(s)) for s in v] for f, v in sets.items()}
            unions = {f: sorted(set().union(*v)) for f, v in sets.items()}
            print(f"  found per run, {rule:7}  " + "  ".join(
                f"{f} {_range(c):14}" for f, c in counts.items()))
            for other in (f for f in counts if f != "katalyze"):
                k, o = counts["katalyze"], counts[other]
                print(f"    katalyze vs {other:6}  MWU p {mann_whitney(k, o):.3f}"
                      f"  A12 {a12(k, o):.2f}")
            print("    union  " + "  ".join(
                f"{f} {len(u)} ({' '.join(u)})" for f, u in unions.items()))
        for label, field in (
            ("navigation s", lambda r: r["navigation"].get("explore_s", 0.0)),
            ("paths", lambda r: r["reached_before_scan"]["paths"]),
            ("requests", lambda r: r["reached_before_scan"]["messages"]),
            ("documented paths reached",
             lambda r: r["reached_before_scan"].get("documented_paths_reached")),
            ("detectable reached", lambda r: r["reached_before_scan"].get("detectable_reached")),
            ("hung", lambda r: int(bool(r["navigation"].get("hung")))),
        ):
            values = {f: [field(r) for r in g] for f, g in groups.items()}
            if any(v is None for vs in values.values() for v in vs):
                continue
            print(f"  {label:25} " + "  ".join(
                f"{f} {statistics.mean(v):.1f} (max {max(v):g})" for f, v in values.items()))
    if args.pooled:
        pooled(runs, apps, "primary: every application")
        fresh = [app for app in apps if app in FRESH]
        if fresh:
            pooled(runs, fresh, "secondary: applications never scanned before")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
