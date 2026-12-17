"""Coverage analyses of the control studies of 2026-12-17, written before any of their runs.

    python scripts/control_study.py [--resamples 20000] [--seed 0]

The plans are at the top of external-comparison.yml, webrled.yml and heldout.yml (the
seeded-fault control is analysed by `hybrid.analyze --protocol rq4d-2026-12-17`). The runs
went to the public copy of the repository; fetched with one folder per job into:

    runs/ctl-ext       our agents on the main benchmark: random_v5 (ten 1-hour runs per
                       application), hybrid_final_v5_ep100 (five 1-hour runs), and
                       hybrid_final_v5 / hybrid_curiosity_v5_pub (three 3-hour runs)
    runs/ctl-webrled   WebRLED, three 3-hour runs per application, scored with
                       scripts/webrled/score_webrled.py into runs/ctl-webrled/results
    runs/ctl-heldout   random_v5 on the held-out benchmark, five runs per application

Runs are told apart by length, not only by arm: a run of ours counts as a 1-hour run if it
explored for less than 5,400 s and as a 3-hour run if for at least 9,000 s; anything between
is reported and left out. The 1-hour references are the paper's runs (`OUR_RESULTS` and
`runs/gha-webrled/results`, as in `scripts/compare_with_webrled.py`).

Every comparison prints the difference of six-application averages (the mean of the
per-application means) with Welch and bootstrap 95% intervals and the equivalence bound,
by `scripts/paper_intervals.py`'s code, plus the per-application Welch lines. Verdicts:

A. Random control, main benchmark. PRIMARY: hybrid_final_v5 minus random_v5. "The
   explorer's choice of action adds coverage" only if the Welch interval lies above 0;
   otherwise the equivalence bound says how large a difference the data rule out.
   Secondary: hybrid_curiosity_v5_pub minus random_v5; random_v5 minus WebRLED.
B. Random control, held-out benchmark (secondary): per application, random_v5 against
   hybrid_final_v5 and hybrid_curiosity_v5_pub (runs/heldout-final) and WebRLED
   (runs/heldout-webrled).
C. Episode length and coverage (secondary): hybrid_final_v5_ep100 minus hybrid_final_v5.
D. Three-hour budget. PRIMARY: hybrid_curiosity_v5_pub minus hybrid_final_v5 at 3 hours;
   "learning pays off with a longer budget" only if the Welch interval lies above 0.
   Secondary: hybrid_final_v5 minus WebRLED at 3 hours. Descriptive: each tool's 3-hour
   average beside its 1-hour average (different runs, so no test).
"""

from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import random
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _script(name: str, path: Path):  # noqa: ANN202
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_intervals = _script("paper_intervals", ROOT / "scripts" / "paper_intervals.py")
_compare = sys.modules["compare_with_webrled"]
APPS, OUR_RESULTS, branch_coverage = _compare.APPS, _compare.OUR_RESULTS, _compare.branch_coverage
collect = _intervals.collect

ONE_HOUR_MAX_S = 5_400
THREE_HOURS_MIN_S = 9_000
CTL_EXT = "runs/ctl-ext/*"
CTL_WEBRLED = "runs/ctl-webrled/results"
CTL_HELDOUT = "runs/ctl-heldout"
WEBRLED_1H = "runs/gha-webrled/results"


def by_length(directory: str, arm: str) -> tuple[dict[str, list[float]], dict[str, list[float]]]:
    """(1-hour, 3-hour) branch coverage per application for `arm` in `directory`."""
    short: dict[str, list[float]] = {app: [] for app in APPS}
    long: dict[str, list[float]] = {app: [] for app in APPS}
    for path in sorted(glob.glob(str(ROOT / directory / "*.json"))):
        record = json.loads(Path(path).read_text(encoding="utf-8"))
        if record.get("status") != "ok" or "istanbul" not in record:
            continue
        job = record["job"]
        if job.get("arm") != arm or job["app"] not in short:
            continue
        seconds = float((record.get("hunt") or {}).get("explore_seconds", 0))
        value = 100 * record["istanbul"]["branch_coverage"]
        if seconds < ONE_HOUR_MAX_S:
            short[job["app"]].append(value)
        elif seconds >= THREE_HOURS_MIN_S:
            long[job["app"]].append(value)
        else:
            print(f"  left out (explored {seconds:.0f} s): {Path(path).name}")
    return short, long


def compare(label: str, a: dict[str, list[float]], b: dict[str, list[float]],
            resamples: int, rng: random.Random) -> None:
    missing = [app for app in APPS if len(a[app]) < 2 or len(b[app]) < 2]
    if missing:
        print(f"{label}: fewer than two runs on {', '.join(missing)}; not computed")
        return
    counts = lambda x: "/".join(str(len(x[app])) for app in APPS)  # noqa: E731
    print(f"{label}  (n = {counts(a)} against {counts(b)})")
    _intervals.report("six-application average", [(a[app], b[app]) for app in APPS],
                      resamples, rng)
    for app in APPS:
        diff, half, p = _compare.welch(a[app], b[app])
        print(f"    {app:11} {statistics.mean(a[app]):6.2f} vs {statistics.mean(b[app]):6.2f}"
              f"  {diff:+6.2f} [{diff - half:+6.2f}, {diff + half:+6.2f}]  p {p:.3f}")


def average(runs: dict[str, list[float]]) -> float | None:
    if not all(runs[app] for app in APPS):
        return None
    return statistics.mean(statistics.mean(runs[app]) for app in APPS)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--resamples", type=int, default=20_000)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    rng = random.Random(args.seed)

    v5_1h = branch_coverage(OUR_RESULTS, "hybrid_final_v5")
    pub_1h = branch_coverage(OUR_RESULTS, "hybrid_curiosity_v5_pub")
    webrled_1h = branch_coverage([WEBRLED_1H], None)
    random_1h, _ = by_length(CTL_EXT, "random_v5")
    ep100_1h, _ = by_length(CTL_EXT, "hybrid_final_v5_ep100")
    _, v5_3h = by_length(CTL_EXT, "hybrid_final_v5")
    _, pub_3h = by_length(CTL_EXT, "hybrid_curiosity_v5_pub")
    webrled_3h = branch_coverage([CTL_WEBRLED], None)

    print("A. Random control, main benchmark, 1 hour (branch coverage, points)")
    compare("PRIMARY hybrid_final_v5 - random_v5", v5_1h, random_1h, args.resamples, rng)
    compare("hybrid_curiosity_v5_pub - random_v5", pub_1h, random_1h, args.resamples, rng)
    compare("random_v5 - WebRLED", random_1h, webrled_1h, args.resamples, rng)

    print("\nB. Random control, held-out benchmark, 1 hour (server line coverage, points)")
    heldout = collect(ROOT / CTL_HELDOUT)
    final = collect(ROOT / "runs" / "heldout-final")
    webrled_heldout = collect(ROOT / "runs" / "heldout-webrled")
    for app in _intervals.HELDOUT_APPS:
        ours = heldout.get((app, "random_v5"), [])
        print(f"  {app} (random_v5 n={len(ours)}):")
        for name, source in (("hybrid_final_v5", final), ("hybrid_curiosity_v5_pub", final),
                             ("WebRLED", webrled_heldout)):
            other = source.get((app, name), [])
            if len(ours) < 2 or len(other) < 2:
                print(f"    against {name}: too few runs ({len(ours)} / {len(other)})")
                continue
            diff, half, p = _compare.welch(ours, other)
            print(f"    random_v5 - {name:24} {statistics.mean(ours):6.2f} vs "
                  f"{statistics.mean(other):6.2f}  {diff:+6.2f} [{diff - half:+6.2f}, "
                  f"{diff + half:+6.2f}]  p {p:.3f}  (n={len(other)})")

    print("\nC. Episode length and coverage, main benchmark, 1 hour")
    compare("hybrid_final_v5_ep100 - hybrid_final_v5", ep100_1h, v5_1h, args.resamples, rng)

    print("\nD. Three-hour budget, main benchmark")
    compare("PRIMARY hybrid_curiosity_v5_pub - hybrid_final_v5 (3 h)", pub_3h, v5_3h,
            args.resamples, rng)
    compare("hybrid_final_v5 - WebRLED (3 h)", v5_3h, webrled_3h, args.resamples, rng)
    print("  descriptive, six-application average at 1 h -> 3 h (different runs):")
    for name, one, three in (("hybrid_final_v5", v5_1h, v5_3h),
                             ("hybrid_curiosity_v5_pub", pub_1h, pub_3h),
                             ("WebRLED", webrled_1h, webrled_3h)):
        a, b = average(one), average(three)
        text = f"{a:.2f} -> {b:.2f}" if a is not None and b is not None else "incomplete"
        print(f"    {name:24} {text}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
