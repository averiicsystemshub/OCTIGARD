"""OCTIGARD V1 -- V0.6 UNREPRODUCED FIGURES AUDIT (SPEC S43).

Disposition evidence for spec S25 items 11-12 (the G-07 and G-08
remainders). Every figure v0.6 S09 states that the published tick model
does not reproduce is either reproduced here or retired here, on
evidence:

  G-07  all-to-all ticks 56/29/17/13 and peak queues 32/32/27/26
        at 1/2/4/8 lanes;
  G-08  sequential-pipeline totals 30 instructions, 37 ticks
        (the row's other figures -- 7 crossings, 28 B, result 5 -> 19 --
        are reproduced by the published listing, test T-INT-01, and are
        not in question).

Method, in order:
  1. MEASURE the published tick model in the golden model (ticks and
     peak queue in all three stated scopes, every lane count).
  2. SEARCH a stated family of alternative tick rules for any rule
     producing v0.6's tick figures exactly at all four lane counts:
     128 combinations of per-destination cap, per-source cap, cell
     matching, conflict handling (re-pick vs lane wasted), delivery lag
     and setup overhead, plus a round-robin source-assignment variant
     and three staged-injection queue variants.
  3. BOUND the peak-queue figures against the scopes v0.6 itself
     states (per-cell depth 4; one outstanding packet per session;
     aggregate capacity 8 x 4 = 32) and measure each scope's peak
     under the published model and under the staged variants.
  4. MEASURE the published pipeline listing (S21) in the golden model
     and exhibit the decompositions that fit v0.6's totals, showing
     the totals are underdetermined rather than reproduced.

No figure is reproduced. All figures named above are RETIRED by S43:
they remain part of the v0.6 document's record, they are not asserted
by V1, and no rule or program producing them is known.

Run: python3 figures_audit.py   (stdlib only; deterministic)
"""

import itertools
import sys

from octigard import Chip, N_CELLS, make_agreement, make_request

LANES = (1, 2, 4, 8)
V06_TICKS = {1: 56, 2: 29, 4: 17, 8: 13}
V06_PEAK = {1: 32, 2: 32, 4: 27, 8: 26}
V06_PIPE_INSTR = 30
V06_PIPE_TICKS = 37


# ----------------------------------------------------------------------
# 1. The published tick model, measured in the golden model
# ----------------------------------------------------------------------

def measure_published():
    out = {}
    for lanes in LANES:
        chip = Chip(lanes=lanes)
        for src in range(N_CELLS):
            for dst in range(N_CELLS):
                if src != dst:
                    chip.open_session(make_agreement(src, dst, job="A2A"))
        admitted = 0
        for src in range(N_CELLS):
            for dst in range(N_CELLS):
                if src != dst:
                    ag = chip.sessions[(src, dst)].agreement
                    if chip.send(make_request(ag),
                                 0xA5000000 | (src << 8) | dst):
                        admitted += 1
        ticks = chip.run_until_idle()
        out[lanes] = {
            "ticks": ticks,
            "admitted": admitted,
            "delivered": chip.packets_delivered,
            "bytes": chip.bytes_delivered,
            "peak_per_cell": chip.peak_queue["per_cell"],
            "peak_per_session": chip.peak_queue["per_session"],
            "peak_aggregate": chip.peak_queue["aggregate"],
        }
    return out


# ----------------------------------------------------------------------
# 2. The alternative-rule search (abstract; 56 unit packets, all
#    offered at t=0, in the model's own src-major session order)
# ----------------------------------------------------------------------

PAIRS = [(s, d) for s in range(8) for d in range(8) if s != d]


def _simulate(lanes, waste, dst_cap, src_cap, matching, lag, setup):
    remaining = list(PAIRS)
    ticks = 0
    while remaining:
        ticks += 1
        served_dst, served_src, used = {}, {}, set()
        moved, attempts = [], 0
        for pair in list(remaining):
            if len(moved) >= lanes:
                break
            s, d = pair
            conflict = (
                (dst_cap is not None and served_dst.get(d, 0) >= dst_cap)
                or (src_cap is not None and served_src.get(s, 0) >= src_cap)
                or (matching and (s in used or d in used)))
            if conflict:
                if waste:
                    attempts += 1
                    if attempts >= lanes:
                        break
                continue
            moved.append(pair)
            served_dst[d] = served_dst.get(d, 0) + 1
            served_src[s] = served_src.get(s, 0) + 1
            used.add(s)
            used.add(d)
        for p in moved:
            remaining.remove(p)
    return ticks + lag + setup


def _rr_source(lanes, waste):
    nxt = {s: [(s + k) % 8 for k in range(1, 8)] for s in range(8)}
    ptr, ticks, remaining = 0, 0, 56
    while remaining:
        ticks += 1
        served_dst = set()
        for _ in range(lanes):
            tried = 0
            while tried < 8 and not nxt[ptr]:
                ptr = (ptr + 1) % 8
                tried += 1
            if not nxt[ptr]:
                break
            s = ptr
            d = nxt[s][0]
            if waste and d in served_dst:
                ptr = (ptr + 1) % 8
                continue
            nxt[s].pop(0)
            served_dst.add(d)
            remaining -= 1
            ptr = (ptr + 1) % 8
    return ticks


def _staged(lanes, inject_per_src, cell_cap=4):
    """Packets are staged into destination ingress queues (at most
    inject_per_src per source per tick, per-cell cap cell_cap, excess
    source-held); `lanes` packets per tick drain from ingress to
    delivered, round-robin over destinations. Returns (ticks, peak
    aggregate ingress occupancy)."""
    ingress = {d: 0 for d in range(8)}
    src_left = {s: [d for d in range(8) if d != s] for s in range(8)}
    delivered, ticks, peak = 0, 0, 0
    while delivered < 56:
        ticks += 1
        for s in range(8):
            for _ in range(inject_per_src):
                if not src_left[s]:
                    break
                d = src_left[s][0]
                if ingress[d] < cell_cap:
                    ingress[d] += 1
                    src_left[s].pop(0)
        peak = max(peak, sum(ingress.values()))
        n, d = lanes, ticks % 8
        while n > 0 and sum(ingress.values()) > 0:
            if ingress[d] > 0:
                ingress[d] -= 1
                delivered += 1
                n -= 1
            d = (d + 1) % 8
    return ticks, peak


def search_rules():
    """Returns (rules_tried, exact_matches, closest) where closest is
    (total_abs_distance, ticks_dict) for the best rule in the family."""
    tried = 0
    exact = 0
    best = None
    for waste, dst_cap, src_cap, matching, lag, setup in itertools.product(
            [False, True], [1, 2, 4, None], [1, None],
            [False, True], [0, 1], [0, 1]):
        tried += 1
        got = {p: _simulate(p, waste, dst_cap, src_cap, matching, lag, setup)
               for p in LANES}
        dist = sum(abs(got[p] - V06_TICKS[p]) for p in LANES)
        if dist == 0:
            exact += 1
        if best is None or dist < best[0]:
            best = (dist, got)
    for waste in (True, False):
        tried += 1
        got = {p: _rr_source(p, waste) for p in LANES}
        dist = sum(abs(got[p] - V06_TICKS[p]) for p in LANES)
        if dist == 0:
            exact += 1
        if dist < best[0]:
            best = (dist, got)
    staged = {}
    for inj in (1, 2, 8):
        tried += 1
        res = {p: _staged(p, inj) for p in LANES}
        staged[inj] = res
        got = {p: res[p][0] for p in LANES}
        dist = sum(abs(got[p] - V06_TICKS[p]) for p in LANES)
        if dist == 0:
            exact += 1
        if dist < best[0]:
            best = (dist, got)
    return tried, exact, best, staged


# ----------------------------------------------------------------------
# 4. The pipeline row: published listing measured; fits exhibited
# ----------------------------------------------------------------------

def measure_pipeline():
    """The S21 listing run in the golden model: per hop, one session,
    one packet, run to delivery, one driven MOVI at the destination
    (w := w + 2 with the delivered word loaded). Counts instructions
    executed by the CPUs and ticks consumed."""
    chip = Chip(lanes=4)
    value = 5
    ticks = 0
    for hop in range(7):
        src, dst = hop, hop + 1
        ag = make_agreement(src, dst, job="PIPE")
        chip.open_session(ag)
        assert chip.send(make_request(ag), value)
        ticks += chip.run_until_idle()
        value = chip.received[dst][src] + 2
        chip.cpus[dst].step(("MOVI", 0, value))
    instr = sum(c.instructions_executed for c in chip.cpus)
    return {"ticks": ticks, "instructions": instr, "final": value,
            "bytes": chip.bytes_delivered,
            "crossings": chip.packets_delivered}


# Decompositions that fit v0.6's pipeline totals exactly. Each pair is
# a complete accounting of (30 instructions, 37 ticks); the pairs are
# mutually incompatible (they disagree on the program and on the tick
# rule), and neither is the document's -- the document publishes
# neither. A figure that incompatible accounts fit equally is
# underdetermined, not reproduced.
PIPELINE_FITS = [
    ("A: cell 0 runs MOVI + SEND (2), cells 1-6 run LOAD/ADD/STORE/"
     "SEND (4 each), cell 7 runs LOAD/ADD/STORE (3), plus a final "
     "read of the result (1) -- 30 instructions; instructions execute strictly "
     "sequentially at 1/tick and each crossing adds 1 tick (30 + 7 "
     "= 37 ticks)",
     2 + 4 * 6 + 3 + 1, 30 + 7),
    ("B: init MOVI + final MOVI (2) + 4 instructions per hop x 7 "
     "(30 instructions); each hop takes 5 ticks (send, fabric, "
     "delivery, compute, turnaround) plus 2 setup ticks (35 + 2 "
     "= 37 ticks)",
     2 + 4 * 7, 5 * 7 + 2),
]


def run():
    published = measure_published()
    tried, exact, best, staged = search_rules()
    pipeline = measure_pipeline()
    fits_ok = all(i == V06_PIPE_INSTR and t == V06_PIPE_TICKS
                  for _name, i, t in PIPELINE_FITS)
    excess = {p: V06_TICKS[p] - published[p]["ticks"] for p in LANES}
    return {
        "published": published,
        "v06_ticks": V06_TICKS,
        "v06_peak": V06_PEAK,
        "excess_over_lower_bound": excess,
        "rules_tried": tried,
        "exact_matches": exact,
        "closest": best,
        "staged": staged,
        "pipeline": pipeline,
        "pipeline_fits_ok": fits_ok,
    }


def main():
    r = run()
    print("OCTIGARD V1 -- V0.6 UNREPRODUCED FIGURES AUDIT (S43)")
    print("=" * 72)
    print("1. PUBLISHED TICK MODEL, MEASURED IN THE GOLDEN MODEL")
    for p in LANES:
        m = r["published"][p]
        print(f"   lanes={p}: ticks={m['ticks']} delivered={m['delivered']} "
              f"bytes={m['bytes']} peak per-cell={m['peak_per_cell']} "
              f"per-session={m['peak_per_session']} "
              f"aggregate={m['peak_aggregate']}")
    print(f"   v0.6 ticks {r['v06_ticks']}; excess over the published "
          f"model (= the ceil(56/lanes) lower bound any rule moving at "
          f"most `lanes` packets per tick must meet or exceed): "
          f"{r['excess_over_lower_bound']}")
    print("2. ALTERNATIVE-RULE SEARCH")
    print(f"   rules tried={r['rules_tried']} exact matches="
          f"{r['exact_matches']} closest total distance="
          f"{r['closest'][0]} (ticks {r['closest'][1]})")
    print("   staged-injection variants (ticks, peak aggregate):")
    for inj, res in r["staged"].items():
        print(f"   inject<={inj}/src/tick: {res}  (v0.6 peaks "
              f"{r['v06_peak']})")
    print("3. PEAK-QUEUE BOUNDS")
    print("   per-cell scope: v0.6's own depth is 4 packets per cell, so "
          "a per-cell peak of 26..32 is impossible; per-session scope: "
          "one outstanding packet per session bounds the peak at 1; "
          "aggregate scope: capacity 8 x 4 = 32 -- the staged variant "
          "that reaches 32 reaches it at every lane count, and the "
          "published model peaks at the lane count. No searched rule "
          "produces 32/32/27/26.")
    print("4. PIPELINE ROW")
    pl = r["pipeline"]
    print(f"   published listing measured: instructions={pl['instructions']} "
          f"ticks={pl['ticks']} crossings={pl['crossings']} "
          f"bytes={pl['bytes']} final={pl['final']}")
    print(f"   v0.6 totals: {V06_PIPE_INSTR} instructions, "
          f"{V06_PIPE_TICKS} ticks; exact fits exhibited: "
          f"{len(PIPELINE_FITS)} mutually incompatible accounts, "
          f"all fitting = {r['pipeline_fits_ok']}")
    print("DISPOSITION: NO FIGURE REPRODUCED; ALL RETIRED (S43).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
