#!/usr/bin/env python3
"""
OCTIGARD V1 -- FORMAL-VERIFICATION GROUNDWORK (spec section 29)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

The five system properties of spec section 25 item 2, stated there
as checkable assertions and checked here two ways:

  EXHAUSTIVE EXPLORATION -- breadth-first exploration of the
  reachable state space of small configurations, asserting every
  property at EVERY visited state (not just at the end of a run).
  The configurations are deliberately small (two and three cells,
  short TTLs, small quotas) so the exploration is complete to its
  depth bound; the depth bound and the state counts are reported,
  not hidden.

  PER-TICK INVARIANT RUNS -- randomised mixed workloads (the same
  operation mix as the property suite) with all five properties
  asserted after EVERY tick, across several seeds.

THE PROPERTIES (spec section 29 for the formal statements):
  P1  no delivery without F = 1 at the delivery instant
      (chip.deliveries_with_F1 == chip.packets_delivered)
  P2  no delivery after its record's t_exp
  P3  per record generation, delivered sequence numbers strictly
      increase
  P4  per-cell ingress occupancy never exceeds QUEUE_DEPTH
  P5  packet conservation: admitted == delivered + held + cleared
      (revocation + expiry + epoch), within a power cycle

THIS IS GROUNDWORK, NOT PROOF: the properties are discharged over
bounded configurations and finite workloads by exploration and
assertion. Spec section 25 item 2 closes only when the properties
are stated over an implementation and discharged by a solver; the
gap is recorded there and in section 29, not smoothed over.

Python standard library only.
"""

import copy
import random
import sys

from octigard import QUEUE_DEPTH, Chip, make_agreement, make_request

WORD = 0xF0


# --------------------------------------------------------------------------
# Property checks over one chip state. Returns a list of violations
# (empty list == all five properties hold in this state).
# --------------------------------------------------------------------------

def check_properties(chip):
    violations = []
    # P1
    if chip.deliveries_with_F1 != chip.packets_delivered:
        violations.append(
            f"P1: deliveries_with_F1={chip.deliveries_with_F1} "
            f"!= packets_delivered={chip.packets_delivered}")
    # P2 and P3 over the delivery log
    last = {}
    for (tick, key, seq, t_exp, issue) in chip.delivery_log:
        if t_exp is not None and tick > t_exp:
            violations.append(f"P2: delivery at tick {tick} after "
                              f"t_exp {t_exp} on {key}")
        gen = (key, issue)
        if gen in last and seq <= last[gen]:
            violations.append(f"P3: delivered seq {seq} not strictly "
                              f"increasing on {gen} (last {last[gen]})")
        last[gen] = seq
    # P4
    for dst, queue in chip.ingress.items():
        if len(queue) > QUEUE_DEPTH:
            violations.append(f"P4: ingress[{dst}] depth {len(queue)} "
                              f"> {QUEUE_DEPTH}")
    # P5
    cleared = sum(chip.packets_cleared.values())
    accounted = chip.packets_delivered + chip.held_packets() + cleared
    if chip.packets_admitted != accounted:
        violations.append(
            f"P5: admitted={chip.packets_admitted} != delivered "
            f"{chip.packets_delivered} + held {chip.held_packets()} "
            f"+ cleared {cleared}")
    return violations


# --------------------------------------------------------------------------
# Exhaustive exploration
# --------------------------------------------------------------------------

def _state_key(chip):
    sessions = []
    for key in sorted(chip.sessions):
        rec = chip.sessions[key]
        sessions.append((
            key, rec.open, rec.authorised, rec.next_seq, rec.quota_used,
            rec.R, rec.Q, rec.att_counter,
            (rec.outstanding.seq, rec.outstanding.word)
            if rec.outstanding is not None else None,
            tuple(p.seq for p in rec.batch),
            rec.snap_src, rec.snap_dst, rec.quenched,
            rec.src_guard.state, rec.dst_guard.state))
    return (
        chip.tick_count, chip.epoch,
        tuple(sessions),
        tuple(len(q) for q in chip.ingress.values()),
        chip.packets_admitted, chip.packets_delivered,
        tuple(sorted(chip.packets_cleared.items())),
        tuple(chip.delivery_log),
        tuple(chip.lane_loads),
    )


def _open(chip, src, dst):
    if (src, dst) in chip.sessions and chip.sessions[(src, dst)].open:
        return
    chip.open_session(make_agreement(src, dst, quota=8, job="F",
                                     epoch=chip.epoch, ttl_req=4,
                                     atomic=True))


def _send(chip, src, dst):
    rec = chip.sessions.get((src, dst))
    if rec is None:
        return
    chip.send(make_request(rec.agreement, seq=rec.next_seq,
                           tick=chip.tick_count), WORD)


def _batch(chip, src, dst):
    rec = chip.sessions.get((src, dst))
    if rec is None:
        return
    chip.send_batch(make_request(rec.agreement, seq=rec.next_seq,
                                 tick=chip.tick_count), [WORD, WORD])


ACTIONS_A = [
    ("open01", lambda c: _open(c, 0, 1)),
    ("open10", lambda c: _open(c, 1, 0)),
    ("send01", lambda c: _send(c, 0, 1)),
    ("send10", lambda c: _send(c, 1, 0)),
    ("batch01", lambda c: _batch(c, 0, 1)),
    ("revoke01", lambda c: c.schedule_revocation((0, 1))),
    ("quell01", lambda c: c.schedule_quell_revocation((0, 1))),
    ("restore01", lambda c: c.quell_restore((0, 1))),
    ("reverify01", lambda c: c.reverify((0, 1))),
    ("tick", lambda c: c.tick()),
    ("epoch2", lambda c: c.advance_epoch(2)),
]

ACTIONS_B = [
    ("open01", lambda c: _open(c, 0, 1)),
    ("open12", lambda c: _open(c, 1, 2)),
    ("open20", lambda c: _open(c, 2, 0)),
    ("send01", lambda c: _send(c, 0, 1)),
    ("send12", lambda c: _send(c, 1, 2)),
    ("send20", lambda c: _send(c, 2, 0)),
    ("revoke12", lambda c: c.schedule_revocation((1, 2))),
    ("quell20", lambda c: c.schedule_quell_revocation((2, 0))),
    ("restore20", lambda c: c.quell_restore((2, 0))),
    ("tick", lambda c: c.tick()),
    ("epoch2", lambda c: c.advance_epoch(2)),
]


def explore(actions, lanes, max_depth, state_cap=400000):
    """Breadth-first exploration from a fresh chip. Every visited
    state is property-checked. Returns (states_visited, transitions,
    violations, deepest_level_completed)."""
    start = Chip(lanes=lanes)
    seen = {_state_key(start)}
    violations = check_properties(start)
    frontier = [start]
    transitions = 0
    depth_done = 0
    for depth in range(max_depth):
        nxt = []
        for chip in frontier:
            for _name, act in actions:
                child = copy.deepcopy(chip)
                act(child)
                transitions += 1
                key = _state_key(child)
                if key in seen:
                    continue
                seen.add(key)
                violations.extend(check_properties(child))
                nxt.append(child)
                if len(seen) >= state_cap:
                    return len(seen), transitions, violations, depth_done
        frontier = nxt
        depth_done = depth + 1
        if not frontier:
            break
    return len(seen), transitions, violations, depth_done


# --------------------------------------------------------------------------
# Randomised per-tick invariant runs
# --------------------------------------------------------------------------

def randomised_invariant_run(seed, steps=1500):
    """The property-suite operation mix, with all five properties
    asserted after every tick (the property suite itself asserts P1
    per tick and the rest at the end). Returns (violations,
    deliveries)."""
    rng = random.Random(seed)
    chip = Chip(lanes=4)
    violations = []
    for step in range(steps):
        src = rng.randrange(8)
        dst = rng.randrange(8)
        if dst == src:
            dst = (dst + 1) % 8
        key = (src, dst)
        roll = rng.random()
        if key not in chip.sessions or not chip.sessions[key].open:
            chip.open_session(make_agreement(
                src, dst, quota=256, job="P",
                key_valid=rng.random() > 0.1,
                ctx_ok=rng.random() > 0.1,
                atomic=rng.random() > 0.5))
        rec = chip.sessions[key]
        if roll < 0.55:
            chip.send(make_request(rec.agreement, seq=rec.next_seq,
                                   tick=chip.tick_count), step & 0xFFFFFFFF)
        elif roll < 0.62 and rec.atomic:
            chip.send_batch(make_request(rec.agreement,
                                         tick=chip.tick_count),
                            [step & 0xFFFFFFFF, (step + 1) & 0xFFFFFFFF])
        elif roll < 0.68:
            chip.schedule_quell_revocation(key)
        elif roll < 0.72:
            chip.quell_restore(key)
        elif roll < 0.76:
            chip.schedule_revocation(key)
        elif roll < 0.80:
            rec.snap_dst = 0
        elif roll < 0.84:
            chip.reverify(key)
        chip.tick()
        violations.extend(
            f"seed {seed} step {step}: {v}"
            for v in check_properties(chip))
        if violations:
            break
    return violations, chip.packets_delivered


def main():
    print("OCTIGARD V1 FORMAL-VERIFICATION GROUNDWORK (spec section 29)")
    print("=" * 72)
    total_violations = []
    for name, actions, lanes, depth in (
            ("A: two cells, both directions, 1 lane", ACTIONS_A, 1, 8),
            ("B: three-cell ring, 2 lanes", ACTIONS_B, 2, 6)):
        states, transitions, violations, done = explore(actions, lanes, depth)
        total_violations.extend(violations)
        print(f"config {name}: {states} states, {transitions} transitions, "
              f"depth {done} completed, violations {len(violations)}")
    for seed in (11, 23, 37):
        violations, delivered = randomised_invariant_run(seed)
        total_violations.extend(violations)
        print(f"randomised seed {seed}: 1500 steps, {delivered} deliveries, "
              f"violations {len(violations)}")
    print("=" * 72)
    if total_violations:
        for v in total_violations[:20]:
            print(f"VIOLATION: {v}")
        print(f"RESULT: {len(total_violations)} violation(s)")
        return 1
    print("RESULT: all five properties held at every checked state")
    return 0


if __name__ == "__main__":
    sys.exit(main())
