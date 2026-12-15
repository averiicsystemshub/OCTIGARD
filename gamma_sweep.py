#!/usr/bin/env python3
"""
OCTIGARD V1 -- GAMMA CALIBRATION SWEEP (SPEC §16 / §18 / §25 ITEM 10)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS. Harness by LéRose, 2026-12-15.

Runs the gamma (weight on U_e, destination ingress occupancy at the
move instant, §18 definition) sweep against the V1 golden model and
prints every measured number. One command runs everything:

    python3 gamma_sweep.py

Deterministic: no randomness anywhere; word values are counters.
The module-level GAMMA constant of octigard.py is the calibration
surface (read at call time inside Chip.j_cost); the sweep sets it per
run and restores it to the shipped default afterwards. octigard.py is
not edited by this harness.

Workloads (all closed-loop: a stream refills its session whenever the
session is idle and the stream still has packets; sends carry
req.tick = the chip's current tick):

  W-CONTEND     The v0.7 sim study's contention workload: 16 sessions
                (per cell s: s->s+1 ttl_req=60, s->s+2 ttl_req=30),
                5 packets each, 80 intended, lanes=2.
  W-GAMMA       Concentrated: 14 sessions -- 7 sources -> cell 0 and
                7 sources -> cell 1, 6 packets each, 84 intended,
                ttl_req=40, lanes=8. Sessions are opened grouped by
                destination. U_e is large here by construction.
  W-GAMMA-TIGHT W-GAMMA topology at lanes=4 with ttl_req=18, so the
                drain horizon exceeds the TTL and expiry loss is a
                live variable.
  W-QUEUE       Seven senders -> cell 0, 6 packets each, 42 intended,
                lanes=8 (the v0.7 study's H1 shape): the destination
                queue (depth 4) fills every tick.
"""

import octigard as oc
from octigard import Agreement, Chip, Request, WORD_BYTES

GAMMAS = (0, 0.5, 1, 2, 4, 8)


def run_closed_loop(chip, streams):
    """Drive closed-loop streams to completion, expiry or close.
    Returns the measured outcome for this run."""
    start_tick = chip.tick_count
    max_wait = 0
    while True:
        for st in streams:
            rec = chip.sessions.get(st["key"])
            if rec is None or not rec.open or st["left"] == 0:
                continue
            if rec.movable() is None:
                ag = rec.agreement
                req = Request(ag.source, ag.job, ag.source, ag.dest,
                              ag.classification, ag.epoch, rec.next_seq,
                              WORD_BYTES, chip.tick_count)
                if chip.send(req, st["word"]):
                    st["left"] -= 1
        for st in streams:
            rec = chip.sessions.get(st["key"])
            if rec is not None and rec.open:
                max_wait = max(max_wait, rec.wait)
        active = any(
            (st["left"] > 0 and chip.sessions.get(st["key"]) is not None
             and chip.sessions[st["key"]].open)
            or (chip.sessions.get(st["key"]) is not None
                and chip.sessions[st["key"]].movable() is not None)
            for st in streams)
        if not active:
            break
        chip.tick()
    per_session = {}
    for (_tick, key, _seq, _texp, _issue) in chip.delivery_log:
        per_session[key] = per_session.get(key, 0) + 1
    delivered = [per_session.get(st["key"], 0) for st in streams]
    return {
        "ticks": chip.tick_count - start_tick,
        "admitted": chip.packets_admitted,
        "delivered": chip.packets_delivered,
        "cleared_expiry": chip.packets_cleared["expiry"],
        "never_admitted": sum(st["left"] for st in streams),
        "max_wait": max_wait,
        "spread": (max(delivered) - min(delivered)) if delivered else 0,
        "per_session": delivered,
    }


def instrument_ue(chip):
    """Count j_cost evaluations by the U_e seen at evaluation time.
    Wraps the instance method; the model itself is not edited."""
    stats = {"evals": 0, "nonzero": 0, "max": 0}
    orig = chip.j_cost

    def wrapped(rec):
        u = len(chip.ingress[rec.agreement.dest])
        stats["evals"] += 1
        if u > 0:
            stats["nonzero"] += 1
        stats["max"] = max(stats["max"], u)
        return orig(rec)

    chip.j_cost = wrapped
    return stats


def build(workload):
    if workload == "W-CONTEND":
        chip = Chip(lanes=2)
        streams = []
        for s in range(8):
            for off, ttl in ((1, 60), (2, 30)):
                d = (s + off) % 8
                chip.open_session(Agreement(1, "J", s, d, 1, 1 << 20,
                                            10 ** 9, ttl_req=ttl))
                streams.append({"key": (s, d), "left": 5, "word": 0x1000 + s})
        return chip, streams
    if workload in ("W-GAMMA", "W-GAMMA-TIGHT"):
        lanes, ttl = (8, 40) if workload == "W-GAMMA" else (4, 18)
        chip = Chip(lanes=lanes)
        streams = []
        for dest in (0, 1):
            for s in range(8):
                if s == dest:
                    continue
                chip.open_session(Agreement(1, "J", s, dest, 1, 1 << 20,
                                            10 ** 9, ttl_req=ttl))
                streams.append({"key": (s, dest), "left": 6,
                                "word": 0x2000 + s})
        return chip, streams
    if workload == "W-QUEUE":
        chip = Chip(lanes=8)
        streams = []
        for s in range(1, 8):
            chip.open_session(Agreement(1, "J", s, 0, 1, 1 << 20,
                                        10 ** 9, ttl_req=1000))
            streams.append({"key": (s, 0), "left": 6, "word": 0x3000 + s})
        return chip, streams
    raise ValueError(workload)


def sweep(workload, gammas=GAMMAS):
    rows = []
    for g in gammas:
        oc.GAMMA = g
        try:
            chip, streams = build(workload)
            ue = instrument_ue(chip)
            m = run_closed_loop(chip, streams)
        finally:
            oc.GAMMA = 1
        m["gamma"] = g
        m["ue_evals"] = ue["evals"]
        m["ue_nonzero"] = ue["nonzero"]
        m["ue_max"] = ue["max"]
        rows.append(m)
    return rows


WORKLOADS = ("W-CONTEND", "W-GAMMA", "W-GAMMA-TIGHT", "W-QUEUE")


def main():
    for w in WORKLOADS:
        print(f"=== {w} ===")
        for m in sweep(w):
            print(f"gamma={m['gamma']}: ticks={m['ticks']} "
                  f"admitted={m['admitted']} delivered={m['delivered']} "
                  f"cleared_expiry={m['cleared_expiry']} "
                  f"never_admitted={m['never_admitted']} "
                  f"max_wait={m['max_wait']} spread={m['spread']} "
                  f"ue_evals={m['ue_evals']} ue_nonzero={m['ue_nonzero']} "
                  f"ue_max={m['ue_max']} per_session={m['per_session']}")
    print("GAMMA restored to shipped default:", oc.GAMMA)


if __name__ == "__main__":
    main()
