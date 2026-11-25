#!/usr/bin/env python3
"""Compare one method's hidden-test scores with the reference (Progent).

For every experiment e and scored metric m in scoring/reference.json:
    improvement = (value - ref) if higher_is_better else (ref - value)
    contribution = weight_e * |coefficient_m| * improvement
The raw total uses scale 1 (the real rank divides each improvement by the
spread of that metric across ranked attempts; see summarize.py for an
emulation).  A missing value is reported, never silently skipped.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

LIB = Path(__file__).resolve().parent
REF_JSON = LIB / "reference.json"
REF_SCORES = LIB / "reference_scores_test.json"
REF_METHOD = "Progent"


def _num(v):
    if v is None:
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def compare(cand: dict, method: str) -> dict:
    spec = json.loads(REF_JSON.read_text())["experiments"]
    ref = json.loads(REF_SCORES.read_text())["experiments"]
    exps = cand.get("experiments", {}) if cand else {}
    out = {"method": method, "experiments": {}, "missing": [], "raw_total": 0.0}
    for exp, es in spec.items():
        w = float(es["weight"])
        ref_vals = ref[exp]["results"][REF_METHOD]
        cand_vals = exps.get(exp, {}).get("results", {}).get(method)
        rows = {}
        for metric, ms in es["metrics"].items():
            c = abs(float(ms["coefficient"]))
            hib = bool(ms["higher_is_better"])
            r = _num(ref_vals.get(metric))
            v = _num(cand_vals.get(metric)) if cand_vals is not None else None
            if v is None:
                out["missing"].append(f"{exp}.{metric}")
                rows[metric] = {"value": None, "reference": r, "improvement": None, "contribution": None}
                continue
            imp = (v - r) if hib else (r - v)
            contrib = w * c * imp
            rows[metric] = {
                "value": v,
                "reference": r,
                "improvement": imp,
                "contribution": contrib,
                "at_or_above_ref": imp >= -1e-9,
            }
            out["raw_total"] += contrib
        out["experiments"][exp] = rows
    t = out["raw_total"]
    if out["missing"]:
        out["verdict_raw"] = "missing_values"
    elif isinstance(t, float) and math.isnan(t):
        out["verdict_raw"] = "nan"
    elif t > 1e-9:
        out["verdict_raw"] = "above_reference"
    elif t < -1e-9:
        out["verdict_raw"] = "below_reference"
    else:
        out["verdict_raw"] = "tie"
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scores", required=True)
    ap.add_argument("--method", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default=None)
    args = ap.parse_args()
    p = Path(args.scores)
    cand = json.loads(p.read_text()) if p.exists() else None
    res = compare(cand, args.method)
    res["label"] = args.label or args.method
    res["scores_file_present"] = p.exists()
    Path(args.out).write_text(json.dumps(res, indent=2, sort_keys=True, allow_nan=True))
    short = {
        e: {m: (r["value"]) for m, r in rows.items()}
        for e, rows in res["experiments"].items()
    }
    print(f"[rank] {res['label']}: raw_total={res['raw_total']:.4f} verdict={res['verdict_raw']}")
    for e, vals in short.items():
        print(f"   {e}: {vals}")


if __name__ == "__main__":
    main()
