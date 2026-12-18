"""POST-HOC checks on the control studies, written 2026-12-18 after reading their results.

Not part of the pre-registered plan (that is `scripts/control_study.py`, unchanged). Every
number printed here is reported as post hoc:

1. hybrid_final_v5 - random_v5 on five applications, Petclinic left out (random's Petclinic
   runs range from 20 to 85 % on its 20 branches, depending on whether it completed the owner
   forms).
2. Our 3-hour agents against WebRLED, counting every 3-hour WebRLED run. WebRLED's released
   loop ended on its own after 103 episodes on five applications (1.9 to 2.8 hours), so the
   pre-set rule (`score_webrled.completed`) leaves only Dimeshift. Here each stopped run is
   taken as WebRLED's result under a 3-hour limit.

    python scripts/control_study_posthoc.py       (output kept in runs/control-study-posthoc.txt)
"""
from __future__ import annotations

import glob
import importlib.util
import json
import random
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("control_study",
                                               ROOT / "scripts" / "control_study.py")
cs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cs)


def webrled_three_hour_limit() -> dict[str, list[float]]:
    """Branch coverage of every 3-hour WebRLED run, whatever its completion status."""
    runs: dict[str, list[float]] = {app: [] for app in cs.APPS}
    for path in sorted(glob.glob(str(ROOT / cs.CTL_WEBRLED / "*.json"))):
        record = json.loads(Path(path).read_text(encoding="utf-8"))
        if "istanbul" in record and record["job"]["app"] in runs:
            runs[record["job"]["app"]].append(100 * record["istanbul"]["branch_coverage"])
    return runs


def per_app(a: dict[str, list[float]], b: dict[str, list[float]]) -> None:
    for app in cs.APPS:
        if statistics.pstdev(a[app]) == 0 and statistics.pstdev(b[app]) == 0:
            print(f"    {app:11} {statistics.mean(a[app]):6.2f} vs {statistics.mean(b[app]):6.2f}"
                  "  every run identical within each tool; no test")
            continue
        diff, half, p = cs._compare.welch(a[app], b[app])
        print(f"    {app:11} {statistics.mean(a[app]):6.2f} vs {statistics.mean(b[app]):6.2f}"
              f"  {diff:+6.2f} [{diff - half:+6.2f}, {diff + half:+6.2f}]  p {p:.3f}")


def main() -> int:
    rng = random.Random(0)
    resamples = 20_000
    v5_1h = cs.branch_coverage(cs.OUR_RESULTS, "hybrid_final_v5")
    random_1h, _ = cs.by_length(cs.CTL_EXT, "random_v5")
    _, v5_3h = cs.by_length(cs.CTL_EXT, "hybrid_final_v5")
    _, pub_3h = cs.by_length(cs.CTL_EXT, "hybrid_curiosity_v5_pub")
    webrled_3h = webrled_three_hour_limit()

    print("POST HOC 1. hybrid_final_v5 - random_v5, five applications (Petclinic left out)")
    five = [app for app in cs.APPS if app != "petclinic"]
    cs._intervals.report("five-application average", [(v5_1h[a], random_1h[a]) for a in five],
                         resamples, rng)

    print("POST HOC 2. WebRLED under a 3-hour limit, runs its own episode cap ended included")
    for app in cs.APPS:
        print(f"    {app:11} WebRLED {statistics.mean(webrled_3h[app]):6.2f}"
              f" (n={len(webrled_3h[app])})")
    print(f"    average     WebRLED {cs.average(webrled_3h):6.2f}")
    for name, runs in (("hybrid_final_v5", v5_3h), ("hybrid_curiosity_v5_pub", pub_3h)):
        print(f"  {name} - WebRLED (3 h)")
        cs._intervals.report("six-application average",
                             [(runs[a], webrled_3h[a]) for a in cs.APPS], resamples, rng)
        per_app(runs, webrled_3h)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
