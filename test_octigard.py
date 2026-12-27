#!/usr/bin/env python3
"""
OCTIGARD V1 TEST SUITE
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Single command runs the entire verification:
    python3 test_octigard.py

Contents:
  - The 59 tests of the CELL-8 v0.7 suite, carried over unchanged in
    their asserted behaviours and run against octigard.py: the 24
    v0.6 behavioural tests, the 8 C2B integration tests, the upgrade
    tests U-01..U-16, the completeness tests, and the whole-system
    property checks. They must pass under the V1 changes (calibrated
    defaults, live-U_e selection, reset, G-13 attestation) -- the V1
    spec carries the v0.7 confirmed core unchanged, so any failure
    here is a V1 regression, not an expected difference.
  - The V1 tests: calibrated defaults and the TTL / quota sizing
    rules (T-DEF-*), reset behaviour (T-RESET-*), the U_e move-instant
    definition (T-UE-01), the gamma calibration sweep (T-GAMMA-01),
    and the G-13 attestation mechanism
    (T-ATT-*: valid attestation accepted, forged attestation denied
    fail-closed, tampered record denied, wrong-key attestation
    denied, attestation expiry, epoch binding).
  - The application tests (T-DEV-*, T-SEC-*): the device layer's
    behaviour rules and per-install provisioning / dashboard access
    control, including the v1 -> v2 install-file migration.
  - The evolution tests of 2026-12-15 (spec sections 19.7, 26-32):
    attestation re-issuance (T-REISSUE-*), agreement authority
    (T-AUTH-*), anti-rollback persistence (T-PERSIST-*), telemetry
    enforcement (T-TELEM-01), formal-verification groundwork
    (T-FORMAL-*), job binding and the standalone-guard decision
    (T-JOB-*), the RTL guard pilot (T-RTL-01), and the decision-path
    timing analysis (T-TIMING-01).
  - The daily-development RTL continuation of 2026-12-16 (spec
    section 33): the fabric forwarding block (T-RTL-02).
  - The daily-development RTL continuation of 2026-12-17 (spec
    section 34): the memory admission block (T-RTL-03).
  - The daily-development RTL continuation of 2026-12-18 (spec
    section 35): the guard state machine block (T-RTL-04).
  - The daily-development RTL continuation of 2026-12-19 (spec
    section 36): the session / epoch block (T-RTL-05).
  - The daily-development RTL continuation of 2026-12-20 (spec
    section 37): the region-table walk block (T-RTL-06).
  - The daily-development solver continuation of 2026-12-21 (spec
    section 38): the solver discharge over a stated abstraction
    (T-SOLVER-01) -- its concrete grounding is pinned exactly;
    the solver queries are pinned where a solver is present and
    are otherwise reported unavailable, never as discharged.
  - The daily-development fetch continuation of 2026-12-22 (spec
    section 39): instruction fetch and branching under job binding
    (T-FETCH-01/02).
  - The daily-development solver-extension continuation of
    2026-12-27 (spec section 44): multi-record P1/P5 and batch P3
    lemmas over the extended abstraction, with two-record and
    batch concrete groundings (T-SOLVER-02).
  - The daily-development sensor continuation of 2026-12-23 (spec
    section 40): the hardware S_i telemetry system in model form --
    per-tick sampling, derived health, transition log, the
    telemetry-never-gates rule and reset (T-SENSOR-01/02).
  - The daily-development multi-clock continuation of 2026-12-24
    (spec section 41): the core / host clock domains and their
    synchroniser-FIFO crossings -- domain independence, two
    destination-tick latency, FIFO exactly-once delivery, bounded
    source-held overflow, no fabric side door and reset
    (T-CLOCK-01/02).
  - The daily-development constant-work continuation of
    2026-12-25 (spec section 42): forwarding attestation
    verification at constant work -- 2 MACs and 2 compares in
    every attestation state, truth values unchanged
    (T-CWORK-01; T-TIMING-01 amended).
  - The daily-development figures-audit continuation of
    2026-12-26 (spec section 43): the v0.6 unreproduced figures
    (S25 items 11-12) -- the published model measured, a stated
    family of 133 alternative tick rules searched with no exact
    match, the pipeline totals shown underdetermined; the figures
    are retired, not reproduced (T-FIG-01).

Determinism: every randomised suite uses a fixed seed, stated in its
test. The guard and memory suites assert their exact accepted/denied
counts under the distributions the v0.7 spec publishes (U-14), so the
counts themselves are reproducible claims.

Python standard library only.
"""

import hashlib
import hmac
import http.client
import itertools
import json
import os
import random
import stat
import sys
import tempfile
import threading

from octigard import (CDC_DEPTH, CDC_SYNC_STAGES,
                      MASK, N_CELLS, N_ROUTES, MEM_BYTES, QUEUE_DEPTH,
                      WORD_BYTES, ALPHA, BETA, GAMMA, DELTA, DEFAULT_LANES,
                      Agreement, Chip, Connect, CPU, Guard,
                      Memory, Packet, Point, Request, authority_mac,
                      g_transfer,
                      make_agreement, make_request, t_cell, t_shared,
                      y_assembly)

RESULTS = []


def report(tid, name, ok, detail=""):
    RESULTS.append((tid, name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {tid} {name}" + (f" -- {detail}" if detail else ""))


# ==========================================================================
# V0.6 REGRESSION SUITE -- the 24 behaviours of mastery/test_cell8.py
# ==========================================================================

def t_core():
    chip = Chip()
    ok = (len(chip.cpus) == 8 and all(len(c.reg) == 8 for c in chip.cpus)
          and all(len(m.data) == 256 for m in chip.memories)
          and N_ROUTES == 56)
    report("T-CORE-01", "8 cells, 8x32-bit registers, 256 B memory, 56 routes", ok)


def t_alu_directed():
    cpu = CPU()
    cases = [
        ("ADD", 0xFFFFFFFF, 1, 0), ("ADD", 7, 8, 15),
        ("SUB", 0, 1, 0xFFFFFFFF), ("SUB", 19, 5, 14),
        ("MUL", 0x10000, 0x10000, 0), ("MUL", 6, 7, 42),
        ("AND", 0b1100, 0b1010, 0b1000), ("OR", 0b1100, 0b1010, 0b1110),
        ("XOR", 0b1100, 0b1010, 0b0110),
    ]
    ok = all(cpu.alu(op, a, b) == want for (op, a, b, want) in cases)
    report("T-ALU-01", "ALU ops modulo 2^32, directed cases incl. wraparound", ok)


def t_arithmetic_document_scale():
    rng = random.Random(2026)
    cpu = CPU()
    ops = ["ADD", "SUB", "MUL", "AND", "OR", "XOR"]
    mismatches = 0
    for _ in range(10000):
        a = rng.getrandbits(32)
        b = rng.getrandbits(32)
        op = rng.choice(ops)
        cpu.step(("MOVI", 0, a))
        cpu.step(("MOVI", 1, b))
        cpu.step((op, 2, 0, 1))
        if cpu.reg[2] != cpu.alu(op, a, b):
            mismatches += 1
    ok = mismatches == 0 and cpu.instructions_executed == 30000
    report("T-ARITH-01", "30,000 instructions at document scale, zero mismatches",
           ok, f"executed={cpu.instructions_executed} mismatches={mismatches}")


def t_guard_default_deny():
    chip = Chip()
    ag = make_agreement(0, 1)
    req = make_request(ag)          # no session opened: no agreement in force
    ok = chip.send(req, 0x1234) is False
    report("T-GUARD-01", "Default-deny: no agreement in force, crossing denied", ok)


def t_guard_admit_valid():
    chip = Chip()
    ag = make_agreement(0, 1)
    chip.open_session(ag)
    ok = chip.send(make_request(ag), 0x1234) is True
    chip.run_until_idle()
    ok = ok and chip.received[1].get(0) == 0x1234 and chip.packets_delivered == 1
    report("T-GUARD-02", "Valid agreement admitted and delivered", ok)


def t_guard_each_condition():
    mutations = {
        "identity": dict(identity=7),
        "job": dict(job="OTHER"),
        "direction": dict(dest=2),
        "class": dict(classification=9),
        "epoch": dict(epoch=99),
        "sequence": dict(seq=5),
        "quota": dict(nbytes=(1 << 20) + 4),
        "expiry": dict(tick=10 ** 9),
    }
    all_ok = True
    details = []
    for name, over in mutations.items():
        chip = Chip()
        ag = make_agreement(0, 1)
        chip.open_session(ag)
        denied = chip.send(make_request(ag, **over), 1) is False
        all_ok = all_ok and denied
        details.append(f"{name}:{'denied' if denied else 'ADMITTED'}")
    report("T-GUARD-03", "Each invalid admission condition denies the crossing",
           all_ok, "; ".join(details))


def t_guard_state_machine():
    g = Guard(0)
    seq = [g.state == Guard.LOCKED]
    g.begin_validation(); seq.append(g.state == Guard.VALIDATING)
    g.validate(False);    seq.append(g.state == Guard.LOCKED)       # invalid -> LOCKED
    g.begin_validation(); g.validate(True)
    seq.append(g.state == Guard.AUTHORISED)
    g.begin_execution();  seq.append(g.state == Guard.EXECUTING)
    g.finish_execution(); seq.append(g.state == Guard.AUTHORISED)   # subsequent transactions
    report("T-GUARD-04", "Guard states LOCKED>VALIDATING>AUTHORISED>EXECUTING>AUTHORISED",
           all(seq))


def t_guard_revocation_path():
    g = Guard(0)
    g.begin_validation(); g.validate(True); g.begin_execution()
    g.revoke()
    mid = g.state == Guard.REVOKING
    g.clear()
    report("T-GUARD-05", "Revocation path EXECUTING>REVOKING>CLEARING>LOCKED",
           mid and g.state == Guard.LOCKED)


def t_revocation_before_delivery():
    chip = Chip()
    ag = make_agreement(0, 1)
    chip.open_session(ag)
    assert chip.send(make_request(ag), 0xBEEF)
    chip.schedule_revocation((0, 1))     # processed in next tick's Revocation phase
    chip.tick()                          # Revocation -> Expiry -> Fabric -> Compute
    ok = chip.packets_delivered == 0 and chip.received[1] == {}
    report("T-REV-01", "Revocation processed before delivery: V_delivered = 0", ok)


def t_revocation_not_bypassed():
    chip = Chip()
    ag = make_agreement(0, 1)
    chip.open_session(ag)
    chip.queue_compute(0, ("MOVI", 3, 777), session_key=(0, 1))
    chip.schedule_revocation((0, 1))
    chip.tick()
    ok = chip.cpus[0].reg[3] == 0 and chip.cpus[0].instructions_executed == 0
    report("T-REV-02", "Instruction cannot bypass a processed revocation", ok)


def t_expiry():
    chip = Chip()
    ag = make_agreement(0, 1, expiry=3)
    chip.open_session(ag)
    admitted_early = chip.send(make_request(ag, tick=0), 0x1)
    chip2 = Chip()
    ag2 = make_agreement(0, 1, expiry=3)
    chip2.open_session(ag2)
    denied_late = chip2.send(make_request(ag2, tick=5), 0x1) is False
    chip3 = Chip(lanes=1)
    ag3 = make_agreement(0, 1, expiry=1)
    chip3.open_session(ag3)
    assert chip3.send(make_request(ag3, tick=0), 0x9)
    chip3.tick()   # tick 1: Clock R 1->0; Expiry phase closes before Fabric
    inflight_blocked = chip3.packets_delivered == 0
    ok = admitted_early and denied_late and inflight_blocked
    report("T-EXP-01", "Expiry: late admission denied; in-flight packet not delivered", ok)


def t_quota():
    chip = Chip()
    ag = make_agreement(0, 1, quota=8)       # room for exactly two 4-byte packets
    chip.open_session(ag)
    s = chip.sessions[(0, 1)]
    ok1 = chip.send(make_request(ag, seq=0), 1)
    chip.run_until_idle()
    ok2 = chip.send(make_request(ag, seq=1), 2)
    chip.run_until_idle()
    denied3 = chip.send(make_request(ag, seq=2), 3) is False   # would exceed quota
    ok = ok1 and ok2 and denied3 and s.quota_used == 8 and chip.quota_invariant_held
    report("T-QUOTA-01", "Quota: 0 <= Q_used <= Q_authorised enforced at admission",
           ok, f"Q_used={s.quota_used} Q_authorised={ag.quota}")


def t_one_outstanding():
    chip = Chip()
    ag = make_agreement(0, 1)
    chip.open_session(ag)
    first = chip.send(make_request(ag, seq=0), 1)
    second = chip.send(make_request(ag, seq=1), 2)   # first still outstanding
    chip.run_until_idle()
    third = chip.send(make_request(ag, seq=1), 2)    # seq 1 now correct, slot free
    chip.run_until_idle()
    ok = first and (second is False) and third and chip.packets_delivered == 2
    report("T-SESS-01", "One outstanding packet per directional guard session", ok)


def t_sequence_epoch():
    chip = Chip()
    ag = make_agreement(0, 1)
    chip.open_session(ag)
    replay = chip.send(make_request(ag, seq=0), 1)
    chip.run_until_idle()
    replayed = chip.send(make_request(ag, seq=0), 1) is False   # seq 0 already used
    wrong_epoch = chip.send(make_request(ag, seq=1, epoch=2), 1) is False
    ok = replay and replayed and wrong_epoch
    report("T-SESS-02", "Sequence and epoch enforcement: replay and wrong epoch denied", ok)


def t_memory():
    mem = Memory(0)
    mem.add_region("J", 0, 64, 1)
    cpu = CPU()
    within = mem.write(cpu, 8, 0xABCD, None, "J") and mem.read(cpu, 8, None, "J") == 0xABCD
    outside = mem.write(cpu, 64, 1, None, "J") is False          # past interval end
    wrong_job = mem.write(cpu, 8, 1, None, "X") is False
    unaligned = mem.write(cpu, 6, 1, None, "J") is False
    other = Memory(1)
    other.add_region("J", 0, 64, 1)
    isolation = other.read(cpu, 8, None, "J") in (0, None) and other.data[8:12] == b"\x00" * 4
    ok = within and outside and wrong_job and unaligned and isolation
    report("T-MEM-01", "Memory regions: interval, job, alignment, per-cell isolation", ok)


def _all_to_all_chip(lanes):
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
                word = 0xA5000000 | (src << 8) | dst
                if chip.send(make_request(ag), word):
                    admitted += 1
    ticks = chip.run_until_idle()
    return chip, admitted, ticks


def t_all_to_all(lanes):
    chip, admitted, ticks = _all_to_all_chip(lanes)
    contents_ok = all(
        chip.received[dst].get(src) == (0xA5000000 | (src << 8) | dst)
        for src in range(N_CELLS) for dst in range(N_CELLS) if src != dst)
    ok = (admitted == 56 and chip.packets_delivered == 56
          and chip.bytes_delivered == 224 and contents_ok
          and chip.peak_queue["per_cell"] <= QUEUE_DEPTH
          and chip.quota_invariant_held)
    report(f"T-FAB-{lanes:02d}",
           f"All-to-all, {lanes} lane(s): 56 packets, 224 bytes, contents verified",
           ok,
           f"ticks(v0.7 published model)={ticks}; peak queue per-cell="
           f"{chip.peak_queue['per_cell']} aggregate={chip.peak_queue['aggregate']}; "
           f"lane loads={chip.lane_loads}")
    return chip


def t_round_robin():
    chip, _admitted, _ticks = _all_to_all_chip(4)
    loads = chip.lane_loads
    ok = max(loads) - min(loads) <= 1 and sum(loads) == 56
    report("T-RR-01", "Round-robin lane assignment balanced over 56 packets",
           ok, f"lane loads={loads}")


def _guard_case_stream():
    """The guard randomised distribution published by the v0.7 spec
    (U-14): seed 42; agreement epoch drawn from [1,1,1,2], class from
    [1,1,2], quota 4096, expiry 10^9; the request is then mutated in
    0..2 of its eight fields, each mutation breaking exactly its own
    condition. Yields (agreement, request, expected) per case."""
    rng = random.Random(42)
    for _ in range(10000):
        src = rng.randrange(8)
        dst = rng.randrange(8)
        if dst == src:
            dst = (dst + 1) % 8
        ag = Agreement(rng.choice([1, 1, 1, 2]), "J", src, dst,
                       rng.choice([1, 1, 2]), 4096, 10 ** 9)
        req = make_request(ag)
        fields = ["identity", "job", "dest", "classification", "epoch", "seq", "nbytes", "tick"]
        for f in rng.sample(fields, rng.randrange(0, 3)):
            if f == "identity": req.identity = (src + 1) % 8
            elif f == "job": req.job = "X"
            elif f == "dest": req.dest = (dst + 1) % 8
            elif f == "classification": req.classification = 7
            elif f == "epoch": req.epoch = 99
            elif f == "seq": req.seq = 3
            elif f == "nbytes": req.nbytes = 8192
            elif f == "tick": req.tick = 10 ** 9
        expected = (req.identity == ag.source and req.job == ag.job
                    and (req.source, req.dest) == (ag.source, ag.dest)
                    and req.classification == ag.classification
                    and req.epoch == ag.epoch and req.seq == 0
                    and req.nbytes <= ag.quota and req.tick < ag.expiry)
        yield ag, req, expected


def t_randomised_guard():
    """10,000 cases, seed 42 (the document's guard seed), distribution
    as published by the v0.7 spec (U-14). Asserted: the admission rule
    itself, and the exact counts the published distribution produces."""
    accepted = denied = rule_errors = 0
    for ag, req, expected in _guard_case_stream():
        chip = Chip()
        chip.open_session(ag)
        got = chip.send(req, 1)
        if got != expected:
            rule_errors += 1
        if got:
            accepted += 1
        else:
            denied += 1
    ok = (rule_errors == 0 and accepted + denied == 10000
          and accepted == 3311 and denied == 6689)
    report("T-RAND-GUARD", "Randomised guard admission, 10,000 cases, seed 42",
           ok, f"accepted={accepted} denied={denied} rule_errors={rule_errors} "
               f"(exact counts asserted under the U-14 published distribution)")


def t_randomised_memory():
    """10,000 cases, seed 2026, distribution published by the spec
    (U-14). Asserted: no out-of-interval, misaligned or wrong-job
    request is ever accepted; exact counts under the distribution."""
    rng = random.Random(2026)
    mem = Memory(0)
    mem.add_region("J", 0, 128, 1)
    mem.add_region("K", 128, 128, 2)
    cpu = CPU()
    accepted = denied = violations = 0
    for _ in range(10000):
        job = rng.choice(["J", "K", "X"])
        addr = rng.randrange(0, 260)
        expected = False
        if addr % 4 == 0:
            for (j, start, length, _c) in mem.regions:
                if j == job and start <= addr and addr + 4 <= start + length:
                    expected = True
        got = mem.write(cpu, addr, 1, None, job)
        if got != expected:
            violations += 1
        if got:
            accepted += 1
        else:
            denied += 1
    ok = (violations == 0 and accepted + denied == 10000
          and accepted == 907 and denied == 9093)
    report("T-RAND-MEM", "Randomised memory admission, 10,000 cases, seed 2026",
           ok, f"accepted={accepted} denied={denied} violations={violations} "
               f"(exact counts asserted under the U-14 published distribution)")


def t_randomised_fabric():
    """10,000 cases, seed 2026. Asserted properties: a packet is
    delivered only under an agreement valid at admission; the quota
    invariant holds throughout; revoked sessions deliver nothing
    further."""
    rng = random.Random(2026)
    chip = Chip(lanes=4)
    delivered_before = 0
    invariant_ok = True
    for i in range(10000):
        src = rng.randrange(8)
        dst = rng.randrange(8)
        if dst == src:
            dst = (dst + 1) % 8
        key = (src, dst)
        if key not in chip.sessions or not chip.sessions[key].open:
            chip.open_session(make_agreement(
                src, dst, quota=64, job="R", epoch=1))
        s = chip.sessions[key]
        req = make_request(s.agreement, seq=s.next_seq)
        if rng.random() < 0.1:
            req = make_request(s.agreement, seq=s.next_seq, epoch=99)  # invalid
        chip.send(req, i & MASK)
        if rng.random() < 0.02:
            chip.schedule_revocation(key)
        chip.tick()
        for sess in chip.sessions.values():
            if not (0 <= sess.quota_used <= sess.agreement.quota):
                invariant_ok = False
        delivered_before = chip.packets_delivered
    chip.run_until_idle()
    ok = invariant_ok and chip.quota_invariant_held
    report("T-RAND-FAB", "Randomised fabric transfers, 10,000 cases, seed 2026",
           ok, f"packets delivered during run={delivered_before}; "
               f"quota invariant held={invariant_ok}")


def t_pipeline_reconstruction():
    """RECONSTRUCTION, labelled as such: sec.09's pipeline row (7 crossings,
    28 B cross-cell, result 5 -> 19) does not publish its program (G-08).
    This test shows the stated mechanics support the stated shape: a word
    starting at 5, incremented by 2 at each of 7 crossings, ends at 19,
    moving 4 bytes per crossing. The listing is published in the v0.7
    spec (U-13) with this provenance."""
    chip = Chip(lanes=4)
    value = 5
    for hop in range(7):
        src, dst = hop, hop + 1
        ag = make_agreement(src, dst, job="PIPE")
        chip.open_session(ag)
        assert chip.send(make_request(ag), value)
        chip.run_until_idle()
        value = chip.received[dst][src] + 2
        chip.cpus[dst].step(("MOVI", 0, value))
    ok = value == 19 and chip.bytes_delivered == 28 and chip.packets_delivered == 7
    report("T-INT-01", "Pipeline shape 5 -> 19 over 7 crossings, 28 B (reconstruction, G-08)",
           ok, f"final={value} bytes={chip.bytes_delivered} crossings={chip.packets_delivered}")


# ==========================================================================
# C2B INTEGRATION SUITE -- the 8 behaviours of test_cell8_c2b.py
# ==========================================================================

def t_c2b_lv_lc_zero_delivery():
    """(a) A session that fails LV or LC delivers zero packets, while
    the connect record exists (C2B sec.15: connection up, forwarding off)."""
    chip = Chip()
    ag = make_agreement(0, 1, key_valid=False)
    rec = chip.open_session(ag)
    exists_lv = (0, 1) in chip.sessions and rec.open
    denied_lv = chip.send(make_request(ag), 0x11) is False
    chip.run_until_idle()
    zero_lv = chip.packets_delivered == 0 and chip.bytes_delivered == 0
    f_lv = chip.forwarding(rec)
    chip2 = Chip()
    ag2 = make_agreement(0, 1)
    rec2 = chip2.open_session(ag2, dst_fault=True)
    exists_lc = (0, 1) in chip2.sessions and rec2.open
    denied_lc = chip2.send(make_request(ag2), 0x22) is False
    chip2.run_until_idle()
    zero_lc = chip2.packets_delivered == 0 and chip2.bytes_delivered == 0
    f_lc = chip2.forwarding(rec2)
    ok = (exists_lv and denied_lv and zero_lv and f_lv == 0
          and exists_lc and denied_lc and zero_lc and f_lc == 0)
    report("T-C2B-01", "(a) LV-fail and LC-fail sessions deliver zero packets",
           ok, f"LV-fail: record exists={exists_lv} F={f_lv} delivered={chip.packets_delivered}; "
               f"LC-fail: record exists={exists_lc} F={f_lc} delivered={chip2.packets_delivered}")


def t_c2b_ttl_expiry_exact_tick():
    """(b) TTL expiry mid-stream stops delivery at the exact tick; a
    later QUELL restore cannot reactivate the expired session (sec.14)."""
    chip = Chip(lanes=1)
    ag = make_agreement(0, 1, expiry=3)       # tau_g = 3 ticks
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag, seq=0, tick=0), 0xA1)
    chip.tick()                               # tick 1: R 3->2, packet 1 delivered
    d1 = chip.packets_delivered == 1
    assert chip.send(make_request(ag, seq=1, tick=1), 0xA2)
    chip.tick()                               # tick 2: R 2->1, packet 2 delivered
    d2 = chip.packets_delivered == 2
    assert chip.send(make_request(ag, seq=2, tick=2), 0xA3)
    chip.tick()                               # tick 3: R 1->0, Expiry closes
    stop_tick = chip.tick_count
    stopped = (chip.packets_delivered == 2 and not rec.open
               and rec.R == 0 and rec.gate() == 0 and stop_tick == 3)
    chip.quell_restore((0, 1))
    chip.tick()
    chip.tick()
    still_dead = (chip.packets_delivered == 2 and not rec.open
                  and chip.send(make_request(ag, seq=3, tick=2), 0xA4) is False)
    ok = d1 and d2 and stopped and still_dead
    report("T-C2B-02", "(b) TTL expiry stops delivery at exact tick; QUELL restore cannot reactivate",
           ok, f"delivered before expiry=2, stop tick={stop_tick}, R={rec.R}, "
               f"Gate after expiry={rec.gate()}, delivered after restore attempt={chip.packets_delivered}")


def t_c2b_revocation_blocks_queued():
    """(c) A revocation processed in the Revocation phase blocks a
    packet already admitted and queued for the Fabric phase."""
    chip = Chip(lanes=4)
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    admitted = chip.send(make_request(ag), 0xC3)
    queued = rec.outstanding is not None      # fabric-ready at tick start
    chip.schedule_revocation((0, 1))
    chip.tick()                               # Revocation runs before Fabric
    blocked = (chip.packets_delivered == 0 and chip.received[1] == {}
               and rec.outstanding is None and not rec.open)
    ok = admitted and queued and blocked
    report("T-C2B-03", "(c) Revocation in Revocation phase blocks fabric-queued packet",
           ok, f"admitted={admitted} queued_at_tick_start={queued} delivered={chip.packets_delivered}")


def t_c2b_j_never_unauthorised():
    """(d) J(P) selection never selects an unauthorized route, even
    when its cost is strictly lower (argmin over P_valid only)."""
    chip2 = Chip(lanes=1)
    rec_u2 = chip2.open_session(make_agreement(2, 3))
    rec_a2 = chip2.open_session(make_agreement(0, 1))
    assert chip2.send(make_request(rec_a2.agreement), 0xD1)
    assert chip2.send(make_request(rec_u2.agreement), 0xD2)
    rec_u2.Q = 0                              # QUELL state at selection time
    rec_a2.attempts = 5                       # authorised path is costlier
    j_u = chip2.j_cost(rec_u2)
    j_a = chip2.j_cost(rec_a2)
    cheaper_unauth = j_u < j_a
    chip2.tick()
    selected_auth = (chip2.packets_delivered == 1
                     and chip2.received[1].get(0) == 0xD1
                     and chip2.received[3] == {}
                     and rec_u2.outstanding is not None)   # connection up, not forwarded
    ok = cheaper_unauth and selected_auth
    report("T-C2B-04", "(d) J(P) argmin over P_valid: cheaper unauthorized route never selected",
           ok, f"J(unauthorised)={j_u:.2f} < J(authorised)={j_a:.2f}: {cheaper_unauth}; "
               f"authorised delivered={chip2.packets_delivered}, unauthorised delivered=0")


def t_c2b_b2_quench_and_restore():
    """(e) A B2 disagreement quenches exactly that forwarding event;
    re-verification restores forwarding. F stays binary throughout."""
    chip = Chip(lanes=4)
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    ag2 = make_agreement(2, 3)                # bystander session
    rec2 = chip.open_session(ag2)
    assert chip.send(make_request(ag), 0xE5)
    assert chip.send(make_request(ag2), 0xE6)
    f_before = chip.forwarding(rec)
    rec.snap_dst = 0                          # destination guard's view is stale
    chip.tick()
    quenched = (chip.received[1] == {} and rec.outstanding is not None
                and rec.open and rec.quenched)
    bystander_ok = chip.received[3].get(2) == 0xE6   # other session unaffected
    f_during = chip.forwarding(rec)           # live truth is still 1...
    restored = chip.reverify((0, 1))
    chip.tick()
    delivered = chip.received[1].get(0) == 0xE5
    binary = f_before in (0, 1) and f_during in (0, 1)
    ok = quenched and bystander_ok and restored and delivered and binary
    report("T-C2B-05", "(e) B2 disagreement quenches one event; re-verification restores forwarding",
           ok, f"quenched={quenched} bystander delivered={bystander_ok} "
               f"reverify={restored} delivered after={delivered} F binary={binary}")


def t_c2b_all_to_all_gated():
    """(f) Under a fully valid C2B state, all 56 packets / 224 bytes are
    delivered at 4 lanes with verified destination contents, every
    delivery audited at F = 1."""
    chip, admitted, ticks = _all_to_all_chip(4)
    contents_ok = all(
        chip.received[dst].get(src) == (0xA5000000 | (src << 8) | dst)
        for src in range(N_CELLS) for dst in range(N_CELLS) if src != dst)
    gates_ok = all(rec.gate() == 1 for rec in chip.sessions.values())
    ok = (admitted == 56 and chip.packets_delivered == 56
          and chip.bytes_delivered == 224 and contents_ok
          and chip.deliveries_with_F1 == 56 and gates_ok
          and chip.quota_invariant_held)
    report("T-C2B-06", "(f) All-to-all under full C2B gating, 4 lanes: 56 packets, 224 bytes, verified",
           ok, f"ticks={ticks} admitted={admitted} delivered={chip.packets_delivered} "
               f"bytes={chip.bytes_delivered} deliveries at F=1: {chip.deliveries_with_F1}/56 "
               f"lane loads={chip.lane_loads}")


def t_c2b_tau_g_and_gate():
    """C2B sec.05 tau_g formula and sec.06 Gate_n truth table."""
    ag = Agreement(1, "J", 0, 1, 1, 1 << 20, 10 ** 9,
                   ttl_req=100, ttl_lv=50, ttl_lc=80, ttl_q=30, ttl_r=90)
    chip = Chip()
    rec = chip.open_session(ag)
    formula_ok = rec.tau_g == 30 and rec.R == 30 and rec.t_exp == 30
    truth = []
    for q in (0, 1):
        for r in (0, 5):
            rec.Q = q
            rec.R = r
            truth.append(rec.gate() == (q & (1 if r > 0 else 0)))
    ok = formula_ok and all(truth)
    report("T-C2B-07", "tau_g = min(tau_req, tau_LV, tau_LC, tau_Q, tau_R); Gate_n = Q_n AND [R_n>0]",
           ok, f"tau_g={rec.tau_g} (min of 100,50,80,30,90 and expiry bound); gate truth table holds={all(truth)}")


def t_c2b_access_64():
    """C2B sec.13 / sec.07: of 64 combinations of the six mapped access
    conditions exactly one delivers end to end; exactly two establish,
    because QUELL gates forwarding, not connection existence (sec.15)."""
    authorised_count = 0
    delivered_count = 0
    for bits in itertools.product([False, True], repeat=6):
        id_ok, k_ok, a_ok, t_ok, c_ok, q_ok = bits
        chip = Chip()
        ag = make_agreement(0, 1, id_attested=id_ok, key_valid=k_ok,
                            authenticated=a_ok, ctx_ok=c_ok, quell_ok=q_ok,
                            ttl_lc=(500 if t_ok else 0))
        rec = chip.open_session(ag)
        if rec.authorised:
            authorised_count += 1
        chip.send(make_request(ag), 0x77)
        chip.tick()
        if chip.packets_delivered == 1:
            delivered_count += 1
    ok = authorised_count == 2 and delivered_count == 1
    report("T-C2B-08", "Six-condition access conjunction: exactly 1 of 64 delivers; 2 establish (Q gates forwarding, not existence)",
           ok, f"establishment-authorised={authorised_count}/64 delivered={delivered_count}/64")


# ==========================================================================
# UPGRADE TESTS -- one or more per item U-01..U-16, written from the
# spec item's stated behaviour.
# ==========================================================================

def t_u01_point():
    """U-01: a point is an addressable endpoint of a cell's interface;
    a connection runs from a point of one cell to a cell."""
    chip = Chip()
    pts_ok = (len(chip.points) == 8
              and len({id(p) for p in chip.points}) == 8
              and all(chip.points[i].cell_id == i for i in range(8)))
    ag = make_agreement(3, 5)
    rec = chip.open_session(ag)
    attach_ok = (rec.point is chip.points[3] and rec.point.cell_id == ag.source
                 and ag.dest == 5)
    report("T-U01", "U-01 Point p: one point per cell interface; connection attaches at source point",
           pts_ok and attach_ok)


def t_u02_connect_one_object():
    """U-02: the connection e is one record -- route, agreement and
    session state together; quota and the one-outstanding rule are
    fields of the same object (G-02 settled)."""
    chip = Chip()
    ag = make_agreement(0, 1, quota=8)
    rec = chip.open_session(ag)
    one_object = (isinstance(rec, Connect) and rec.agreement is ag
                  and (ag.source, ag.dest) == (0, 1)
                  and hasattr(rec, "next_seq") and hasattr(rec, "quota_used"))
    first = chip.send(make_request(ag, seq=0), 1)
    quota_on_record = rec.quota_used == 4
    busy = chip.send(make_request(ag, seq=1), 2) is False   # same object holds both rules
    chip.run_until_idle()
    second = chip.send(make_request(ag, seq=1), 2)
    chip.run_until_idle()
    full = rec.quota_used == 8 and chip.packets_delivered == 2
    ok = one_object and first and quota_on_record and busy and second and full
    report("T-U02", "U-02 Connect e as one object: quota and one-outstanding are fields of it",
           ok)


def t_u03_drive():
    """U-03: the drive d is an admitted instruction in the Compute
    phase. A delivered packet drives nothing by itself."""
    chip = Chip()
    ag = make_agreement(0, 1)
    chip.open_session(ag)
    assert chip.send(make_request(ag), 0x2A)
    chip.tick()                                   # packet delivered
    landed = chip.received[1].get(0) == 0x2A
    no_drive = (chip.cpus[1].instructions_executed == 0
                and all(r == 0 for r in chip.cpus[1].reg)
                and bytes(chip.memories[1].data) == bytes(MEM_BYTES))
    chip.drive(1, ("MOVI", 0, 0x2A))
    not_yet = chip.cpus[1].reg[0] == 0            # drive is clocked, not immediate
    chip.tick()                                   # Compute phase executes it
    driven = chip.cpus[1].reg[0] == 0x2A and chip.cpus[1].instructions_executed == 1
    ok = landed and no_drive and not_yet and driven
    report("T-U03", "U-03 Drive d: delivered packet alone changes no register; instruction drives in Compute phase",
           ok)


def t_u04_state_and_delta():
    """U-04 (state): S = (register file, memory contents, guard state);
    each component changes independently as a Delta S."""
    chip = Chip()
    mem = chip.memories[0]
    mem.add_region("J", 0, 64, 1)
    s0 = chip.cell_state(0)
    chip.drive(0, ("MOVI", 1, 7))
    chip.tick()
    s1 = chip.cell_state(0)
    reg_changed = s1[0] != s0[0] and s1[1] == s0[1] and s1[2] == s0[2]
    chip.drive(0, ("MOVI", 2, 8))                 # reg2 holds address 8
    chip.tick()
    # The memory component: a STORE under a job context, as the mastery
    # harness exercised it. (The job binding of a driven instruction
    # stream is an open v0.6 requirement, sec.16-17; the chip's drive
    # carries no job, so this step is presented with its job directly.)
    chip.cpus[0].step(("STORE", 1, 2), chip.memories[0], None, "J")
    s2 = chip.cell_state(0)
    mem_changed = s2[1] != s1[1]
    g = chip.guards[0]
    g.begin_validation(); g.validate(True)
    s3 = chip.cell_state(0)
    guard_changed = s3[2] != s2[2] and s3[2] == Guard.AUTHORISED
    ok = reg_changed and mem_changed and guard_changed
    report("T-U04a", "U-04 State S composed of registers, memory, guard state; each changes as Delta S",
           ok)


def t_u04_guard_machine_completed():
    """U-04 (machine): revocation may be entered from AUTHORISED and
    from EXECUTING; expiry takes EXPIRING -> CLEARING -> LOCKED; the
    expiry path runs on a live session's endpoint guards; transitions
    the machine does not define are refused."""
    g1 = Guard(0)
    g1.begin_validation(); g1.validate(True)
    g1.revoke()                                   # from AUTHORISED
    from_auth = g1.state == Guard.REVOKING
    g1.clear()
    g2 = Guard(0)
    g2.begin_validation(); g2.validate(True); g2.begin_execution()
    g2.expire()                                   # from EXECUTING
    exp_path = g2.history[-1] == Guard.EXPIRING
    g2.clear()
    exp_done = g2.history[-2:] == [Guard.CLEARING, Guard.LOCKED]
    refused = False
    g3 = Guard(0)
    try:
        g3.revoke()                               # from LOCKED: undefined
    except AssertionError:
        refused = True
    refused2 = False
    try:
        g3.expire()                               # from LOCKED: undefined
    except AssertionError:
        refused2 = True
    chip = Chip()
    ag = make_agreement(0, 1, expiry=1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag, tick=0), 0x9)
    chip.tick()                                   # Expiry phase closes it
    hist = rec.src_guard.history
    live_path = hist[-3:] == [Guard.EXPIRING, Guard.CLEARING, Guard.LOCKED]
    ok = (from_auth and exp_path and exp_done and refused and refused2
          and live_path and not rec.open)
    report("T-U04b", "U-04 Guard machine completed: revocation from AUTHORISED/EXECUTING, EXPIRING path, undefined transitions refused",
           ok, f"endpoint history on expiry={hist}")


def t_u05_queue_scopes():
    """U-05: every queue figure carries its scope; peak queue is the
    maximum over ticks of the chosen scope."""
    chip, _a, _t = _all_to_all_chip(4)
    scopes = set(chip.peak_queue) == {"per_cell", "per_session", "aggregate"}
    ok = (scopes and chip.peak_queue["per_cell"] == 1
          and chip.peak_queue["per_session"] == 1
          and chip.peak_queue["aggregate"] == 4
          and chip.peak_queue["per_cell"] <= QUEUE_DEPTH)
    report("T-U05", "U-05 Queue figures carry scope (per-cell, per-session, aggregate)",
           ok, f"peak queue={chip.peak_queue}")


def t_u06_tick_model():
    """U-06: the published tick model reproduces its own table --
    all-to-all takes 56 / 28 / 14 / 7 ticks at 1 / 2 / 4 / 8 lanes."""
    expected = {1: 56, 2: 28, 4: 14, 8: 7}
    got = {}
    all_delivered = True
    for lanes, want in expected.items():
        chip, admitted, ticks = _all_to_all_chip(lanes)
        got[lanes] = ticks
        all_delivered = all_delivered and admitted == 56 and chip.packets_delivered == 56
    ok = got == expected and all_delivered
    report("T-U06", "U-06 Published tick model: all-to-all ticks 56/28/14/7 at 1/2/4/8 lanes",
           ok, f"ticks={got}")


def t_u07_overflow_source_held():
    """U-07 (overflow): a packet that finds no queue room stays
    outstanding at its session -- not dropped, not admitted."""
    chip = Chip(lanes=8)
    for src in range(1, 8):
        ag = make_agreement(src, 0)
        chip.open_session(ag)
        assert chip.send(make_request(ag), 0x100 + src)
    chip.tick()        # 7 candidates, one destination, queue depth 4
    first = chip.packets_delivered
    held = sum(1 for s in chip.sessions.values() if s.outstanding is not None)
    chip.tick()
    second = chip.packets_delivered
    contents = all(chip.received[0].get(src) == 0x100 + src for src in range(1, 8))
    ok = first == 4 and held == 3 and second == 7 and contents
    report("T-U07a", "U-07 Overflow: queue-full packets stay outstanding at the source session",
           ok, f"delivered tick1={first} held={held} delivered total={second}")


def t_u07_contention_order():
    """U-07 (contention): with fewer lanes than ready sessions, the
    lower J(P) cost is served first regardless of order; when costs
    are exactly tied, the round-robin tie-break decides, and the
    pointer's advance alternates service across rounds."""
    chip = Chip(lanes=1)
    ag_a = make_agreement(0, 1)
    ag_b = make_agreement(2, 3)
    ra = chip.open_session(ag_a)
    rb = chip.open_session(ag_b)
    assert chip.send(make_request(ag_a, seq=0), 0xA0)
    assert chip.send(make_request(ag_b, seq=0), 0xB0)
    ra.attempts = 5                               # A is costlier under J(P)
    chip.tick()
    j_first = chip.received[3].get(2) == 0xB0 and chip.received[1] == {}
    chip.tick()                                   # A drains
    # Tie-break: equalise the cost state by hand so only the
    # round-robin pointer can decide.
    assert chip.send(make_request(ag_a, seq=1), 0xA1)
    assert chip.send(make_request(ag_b, seq=1), 0xB1)
    ra.wait = rb.wait = 0
    ra.attempts = rb.attempts = 0
    chip.tick()
    rr_first = chip.received[1].get(0) == 0xA1    # pointer sat at A
    assert chip.send(make_request(ag_a, seq=2), 0xA2)
    ra.wait = rb.wait = 0
    ra.attempts = rb.attempts = 0
    chip.tick()
    rr_second = (chip.received[3].get(2) == 0xB1  # pointer advanced: B first
                 and chip.packets_delivered == 4)
    chip.tick()
    drained = chip.packets_delivered == 5
    ok = j_first and rr_first and rr_second and drained
    report("T-U07b", "U-07 Contention: J(P) order primary; round-robin breaks exact ties, alternating",
           ok)


def t_u08_packet_format():
    """U-08: the packet is a header (source, destination,
    classification, epoch, sequence) plus one 32-bit word of payload."""
    chip = Chip()
    ag = make_agreement(2, 6, cls=3, epoch=4)
    chip.open_session(ag)
    assert chip.send(make_request(ag), 0xDEADBEEF)
    pkt = chip.sessions[(2, 6)].outstanding
    header_ok = (isinstance(pkt, Packet) and pkt.source == 2 and pkt.dest == 6
                 and pkt.classification == 3 and pkt.epoch == 4 and pkt.seq == 0)
    payload_ok = pkt.word == 0xDEADBEEF and pkt.nbytes == WORD_BYTES == 4
    report("T-U08", "U-08 Packet format: five-field header plus one 32-bit word",
           header_ok and payload_ok)


def t_u09_factored_transfer():
    """U-09: the factored G_transfer agrees with the flat eight-condition
    check -- and with the integrated admission -- on every one of the
    10,000 published-distribution cases (seed 42)."""
    disagreements = 0
    for ag, req, expected in _guard_case_stream():
        chip = Chip()
        rec = chip.open_session(ag)
        factored = g_transfer(ag, rec, req) == 1
        integrated = chip.send(req, 1)
        if not (factored == expected == integrated):
            disagreements += 1
    ok = disagreements == 0
    report("T-U09", "U-09 G_transfer factor assignment agrees with flat and integrated admission on 10,000 cases",
           ok, f"disagreements={disagreements}")


def t_u10_memory_conditions():
    """U-10: memory admission conditions are enumerated -- owning cell,
    job match, interval containment, four-byte alignment -- and
    classification match is stated absent: a classification mismatch
    alone does not deny a memory request."""
    cpu = CPU()
    mem = Memory(0)
    mem.add_region("J", 0, 64, 1)
    valid = mem.write(cpu, 8, 0x55, None, "J")
    cls_mismatch_admitted = mem.write(cpu, 12, 0x66, None, "J")  # region class is 1;
    # the request carries no class of its own in the memory model: the
    # stated absence means the region's D field never gates a request.
    wrong_cell = Memory(1).write(cpu, 8, 1, None, "J") is False   # no region on cell 1
    wrong_job = mem.write(cpu, 8, 1, None, "X") is False
    outside = mem.write(cpu, 64, 1, None, "J") is False
    unaligned = mem.write(cpu, 6, 1, None, "J") is False
    ok = valid and cls_mismatch_admitted and wrong_cell and wrong_job and outside and unaligned
    report("T-U10", "U-10 Memory admission enumerated; classification stated absent as a condition",
           ok)


def t_u11_no_forwarding():
    """U-11: transfers are single-hop. A cell must not relay a packet
    for another pair: a send by B under an A->C agreement fails the
    direction condition, and a delivered packet creates no session."""
    chip = Chip()
    ag_ab = make_agreement(0, 1)
    chip.open_session(ag_ab)
    assert chip.send(make_request(ag_ab), 0x77)
    chip.run_until_idle()
    sessions_before = set(chip.sessions)
    ag_ac = make_agreement(0, 2)                  # agreement A->C exists only as data;
    relay = Request(1, ag_ac.job, 1, 2, ag_ac.classification, ag_ac.epoch,
                    0, WORD_BYTES, 0)             # B tries to send toward C
    denied = chip.send(relay, 0x77) is False      # no B->C record; direction fails
    no_new_session = set(chip.sessions) == sessions_before
    nothing_for_c = chip.received[2] == {}
    ok = denied and no_new_session and nothing_for_c
    report("T-U11", "U-11 Forwarding settled: single-hop only, relay denied, no session created",
           ok)


def t_u12_perf_symbols():
    """U-12: the performance model's symbols are defined and the model
    computes. Worked example, every term hand-checkable:
    T_c=10, D=100, B_m=10 -> T_m=10; V=50, B_f=5 -> T_f=10;
    N_s=2, tau_g=3, N_b=4, tau_q=1 -> T_g=10; P_pace=2, tau_p=5 ->
    T_p=ceil(4/2)*5=10; N_e=1, tau_e=2 -> T_e=2;
    T_o = 0.15 * min(10,10) = 1.5. T_cell = 50.5.
    T_shared = 10 + (100+50)/10 = 25. Y_assembly(0.01, 8) = 0.99^8."""
    val = t_cell(10, 100, 10, 50, 5, 2, 3, 4, 1, 2, 5, 1, 2)
    shared = t_shared(10, 100, 50, 10)
    y = y_assembly(0.01, 8)
    ok = (abs(val - 50.5) < 1e-9 and abs(shared - 25.0) < 1e-9
          and abs(y - 0.99 ** 8) < 1e-12)
    report("T-U12", "U-12 Performance symbols defined (T_shared, eta=0.15, P_pace, N attachments); model computes",
           ok, f"T_cell={val} T_shared={shared} Y_assembly={y:.6f}")


def t_u13_local_program():
    """U-13: the published local-computation listing runs -- the same
    five-instruction program driven on all eight cells concurrently:
    40 instructions, 5 ticks, 0 crossings (v0.6 sec.09 local row)."""
    program = [("MOVI", 0, 5), ("MOVI", 1, 3), ("ADD", 2, 0, 1),
               ("MUL", 3, 2, 1), ("XOR", 4, 3, 0)]
    chip = Chip()
    for instr in program:
        for cell in range(N_CELLS):
            chip.drive(cell, instr)
        chip.tick()
    total = sum(c.instructions_executed for c in chip.cpus)
    values = all(chip.cpus[c].reg[2] == 8 and chip.cpus[c].reg[3] == 24
                 and chip.cpus[c].reg[4] == 29 for c in range(N_CELLS))
    ok = (total == 40 and chip.tick_count == 5
          and chip.packets_delivered == 0 and values)
    report("T-U13", "U-13 Published local listing: 40 instructions, 5 ticks, 0 crossings",
           ok, f"instructions={total} ticks={chip.tick_count}")


def t_u15_session_lifecycle():
    """U-15: one job per session; a new epoch closes the previous
    epoch's sessions, clearing outstanding packets while delivered
    packets remain valid; logical buffer clearing fires on session
    close by every cause."""
    chip = Chip()
    ag = make_agreement(0, 1, job="J1", epoch=1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag, seq=0), 0x11)
    chip.tick()                                   # seq 0 delivered
    delivered_kept = chip.received[1].get(0) == 0x11
    second_job = chip.send(make_request(ag, seq=1, job="J2"), 0x22) is False
    assert chip.send(make_request(ag, seq=1), 0x22)   # outstanding at epoch change
    chip.advance_epoch(2)
    closed_by_epoch = (not rec.open and rec.outstanding is None
                       and chip.received[1].get(0) == 0x11
                       and chip.packets_cleared["epoch"] == 1)
    # Buffer clearing on the other two causes:
    chip2 = Chip()
    ag2 = make_agreement(0, 1)
    rec2 = chip2.open_session(ag2)
    assert chip2.send(make_request(ag2), 1)
    chip2.schedule_revocation((0, 1))
    chip2.tick()
    cleared_by_revocation = rec2.outstanding is None and not rec2.open
    chip3 = Chip()
    ag3 = make_agreement(0, 1, expiry=1)
    rec3 = chip3.open_session(ag3)
    assert chip3.send(make_request(ag3, tick=0), 1)
    chip3.tick()
    cleared_by_expiry = rec3.outstanding is None and not rec3.open
    ok = (delivered_kept and second_job and closed_by_epoch
          and cleared_by_revocation and cleared_by_expiry)
    report("T-U15", "U-15 Session lifecycle: one job per session, epoch closes sessions, delivered packets survive, buffers clear on close",
           ok)


def _batch_chip(quota=1 << 20):
    chip = Chip(lanes=4)
    ag = make_agreement(0, 1, quota=quota, atomic=True)
    rec = chip.open_session(ag)
    return chip, ag, rec


def t_u16_batch_atomic():
    """U-16 (admit/deliver): a batch of 3 is reserved as one
    reservation (12 bytes against quota) and delivers in full."""
    chip, ag, rec = _batch_chip()
    ok_send = chip.send_batch(make_request(ag), [0xA, 0xB, 0xC])
    one_reservation = rec.quota_used == 12 and rec.next_seq == 3 and len(rec.batch) == 3
    chip.run_until_idle()
    delivered = (chip.packets_delivered == 3 and chip.bytes_delivered == 12
                 and chip.received[1].get(0) == 0xC)   # last write wins the record
    ok = ok_send and one_reservation and delivered
    report("T-U16a", "U-16 Atomic reservation: batch admitted as one reservation, delivers in full",
           ok, f"Q_used={rec.quota_used}")


def t_u16_batch_all_or_none():
    """U-16 (atomicity): if any member fails its conditions, or the
    total exceeds quota, none is admitted and nothing is charged."""
    chip, ag, rec = _batch_chip(quota=8)          # room for 2 packets only
    denied_quota = chip.send_batch(make_request(ag), [1, 2, 3]) is False
    untouched = rec.quota_used == 0 and rec.next_seq == 0 and rec.batch == []
    chip2, ag2, rec2 = _batch_chip()
    bad = make_request(ag2, classification=9)     # every member fails LC-C
    denied_member = chip2.send_batch(bad, [1, 2]) is False
    untouched2 = rec2.quota_used == 0 and rec2.next_seq == 0 and rec2.batch == []
    ok = denied_quota and untouched and denied_member and untouched2
    report("T-U16b", "U-16 Atomicity: a failing batch admits nothing and charges nothing",
           ok)


def t_u16_batch_bound():
    """U-16 (bound): the batch is bounded by the destination queue
    depth, 4 -- not by the scheduler section's 16. A non-atomic
    connection cannot reserve a batch at all."""
    chip, ag, rec = _batch_chip()
    five = chip.send_batch(make_request(ag), [1, 2, 3, 4, 5]) is False
    four = chip.send_batch(make_request(ag), [1, 2, 3, 4])
    chip2 = Chip()
    ag2 = make_agreement(0, 1)                    # atomic not agreed
    chip2.open_session(ag2)
    not_agreed = chip2.send_batch(make_request(ag2), [1, 2]) is False
    ok = five and four and not_agreed
    report("T-U16c", "U-16 Batch bound is the queue depth 4, and reservation needs the agreed property",
           ok)


def t_u16_batch_clears_as_unit():
    """U-16 (clearing): on revocation the whole remaining reservation
    clears as one unit; packets already delivered stand."""
    chip, ag, rec = _batch_chip()
    assert chip.send_batch(make_request(ag), [0x1, 0x2, 0x3, 0x4])
    chip.tick()                                   # lanes serve the batch in order;
    delivered_first = chip.packets_delivered      # 4 lanes move all 4 in one tick --
    # use a 1-lane chip for a partial drain instead:
    chip1 = Chip(lanes=1)
    ag1 = make_agreement(0, 1, atomic=True)
    rec1 = chip1.open_session(ag1)
    assert chip1.send_batch(make_request(ag1), [0x1, 0x2, 0x3, 0x4])
    chip1.tick()
    one_out = chip1.packets_delivered == 1 and len(rec1.batch) == 3
    chip1.schedule_revocation((0, 1))
    chip1.tick()
    cleared = (len(rec1.batch) == 0 and not rec1.open
               and chip1.packets_delivered == 1
               and chip1.packets_cleared["revocation"] == 3)
    ok = one_out and cleared
    report("T-U16d", "U-16 Reservation clears as one unit on revocation; delivered packets stand",
           ok, f"cleared_by_revocation={chip1.packets_cleared['revocation']}")


# ==========================================================================
# COMPLETENESS TESTS -- cases the state space requires beyond the
# inherited suites.
# ==========================================================================

def t_edge_tick_boundary():
    """Tick boundary: admission at tick t_exp - 1 succeeds; at tick
    t_exp it is denied; a packet admitted inside the boundary delivers
    before expiry."""
    chip = Chip()
    ag = make_agreement(0, 1, expiry=5)
    rec = chip.open_session(ag)
    inside = chip.send(make_request(ag, seq=0, tick=4), 0x5)
    chip.tick()
    delivered = chip.packets_delivered == 1
    at_boundary = chip.send(make_request(ag, seq=1, tick=5), 0x6) is False
    ok = inside and delivered and at_boundary and rec.t_exp == 5
    report("T-EDGE-01", "Tick boundary: t_exp - 1 admits and delivers; t_exp denies",
           ok)


def t_quell_restore_live():
    """QUELL on a live session: a revocation stops forwarding without
    closing the record; a restore resumes it (C2B sec.06, sec.15)."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag), 0x51)
    chip.schedule_quell_revocation((0, 1))
    chip.tick()
    held = (chip.packets_delivered == 0 and rec.outstanding is not None
            and rec.open and rec.Q == 0)
    chip.quell_restore((0, 1))
    chip.tick()
    resumed = chip.packets_delivered == 1 and chip.received[1].get(0) == 0x51
    ok = held and resumed
    report("T-QUELL-01", "QUELL revocation holds a live session; restore resumes forwarding",
           ok)


# ==========================================================================
# PROPERTY CHECKS -- whole-system properties under an adversarial,
# fixed-seed workload (seed 7 stated).
# ==========================================================================

def _property_chip():
    """3000 steps of mixed opens, sends, batches, quell toggles,
    revocations, re-verifications, epoch noise kept off (epoch is
    covered deterministically in T-U15 and T-PROP-04), ticks. Asserts
    per-tick: deliveries only at F = 1 (P1); per-cell queue bound (P3
    measurement). Returns the chip for the remaining properties."""
    rng = random.Random(7)
    chip = Chip(lanes=4)
    f_ok = True
    for step in range(3000):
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
                                   tick=chip.tick_count), step & MASK)
        elif roll < 0.62 and rec.atomic:
            chip.send_batch(make_request(rec.agreement,
                                         tick=chip.tick_count),
                            [step & MASK, (step + 1) & MASK])
        elif roll < 0.68:
            chip.schedule_quell_revocation(key)
        elif roll < 0.72:
            chip.quell_restore(key)
        elif roll < 0.76:
            chip.schedule_revocation(key)
        elif roll < 0.80:
            rec.snap_dst = 0                      # stale destination view
        elif roll < 0.84:
            chip.reverify(key)
        chip.tick()
        if chip.deliveries_with_F1 != chip.packets_delivered:
            f_ok = False
    return chip, f_ok


def t_prop_f_at_delivery():
    chip, f_ok = _property_chip()
    ok = f_ok and chip.packets_delivered > 0
    report("T-PROP-01", "Property: no packet is delivered without F = 1 at the delivery instant (3000 adversarial steps, seed 7)",
           ok, f"delivered={chip.packets_delivered} all at F=1: {f_ok}")


def t_prop_ttl_and_sequence():
    """P2: no delivery lands after its session's t_exp.
    P6: per session, delivered sequence numbers strictly increase."""
    chip, _f = _property_chip()
    ttl_ok = all(t_exp is None or tick <= t_exp
                 for (tick, _k, _s, t_exp, _i) in chip.delivery_log)
    last = {}
    seq_ok = True
    for (_tick, key, seq, _e, issue) in chip.delivery_log:
        gen = (key, issue)          # one record generation per key
        if gen in last and seq <= last[gen]:
            seq_ok = False
        last[gen] = seq
    ok = ttl_ok and seq_ok and len(chip.delivery_log) == chip.packets_delivered
    report("T-PROP-02", "Property: no delivery after t_exp; per-session delivered sequences strictly increase",
           ok, f"deliveries logged={len(chip.delivery_log)}")


def t_prop_queue_bounds():
    """P3: per-cell ingress never exceeds its depth of 4, in the
    property run and at every lane count in all-to-all."""
    chip, _f = _property_chip()
    bound_ok = chip.peak_queue["per_cell"] <= QUEUE_DEPTH
    lanes_ok = True
    for lanes in (1, 2, 4, 8):
        c, _a, _t = _all_to_all_chip(lanes)
        lanes_ok = lanes_ok and c.peak_queue["per_cell"] <= QUEUE_DEPTH
    ok = bound_ok and lanes_ok
    report("T-PROP-03", "Property: ingress queue depth never exceeds 4 per cell",
           ok, f"property-run per-cell peak={chip.peak_queue['per_cell']}")


def t_prop_conservation():
    """P4: packet conservation with every clear traced to its rule.
    admitted = delivered + held + cleared(revocation+expiry+epoch)."""
    chip = Chip(lanes=2)
    # Delivered branch
    ag1 = make_agreement(0, 1)
    chip.open_session(ag1)
    assert chip.send(make_request(ag1, seq=0), 1)
    chip.tick()
    # Revocation branch
    ag2 = make_agreement(2, 3)
    chip.open_session(ag2)
    assert chip.send(make_request(ag2), 2)
    chip.schedule_revocation((2, 3))
    # Expiry branch
    ag3 = make_agreement(4, 5, expiry=2)
    chip.open_session(ag3)
    assert chip.send(make_request(ag3, tick=0), 3)
    chip.tick()                                   # ag2 revoked; ag3 R 2->1, delivers? lanes=2:
    # tick order: revocation of ag2 lands this tick; ag3's packet may
    # deliver here -- conservation holds either way, so no assumption.
    # Epoch branch
    ag4 = make_agreement(6, 7, epoch=1)
    rec4 = chip.open_session(ag4)
    chip.schedule_quell_revocation((6, 7))        # hold it in place
    assert chip.send(make_request(ag4), 4)
    chip.tick()                                   # QUELL holds ag4's packet
    chip.advance_epoch(2)                         # clears it under 'epoch'
    # Held branch: a live, quenched-free but lane-starved packet
    ag5 = make_agreement(1, 0)
    chip.open_session(ag5)
    chip.schedule_quell_revocation((1, 0))
    assert chip.send(make_request(ag5), 5)
    chip.tick()
    cleared = sum(chip.packets_cleared.values())
    held = chip.held_packets()
    ok = (chip.packets_admitted == chip.packets_delivered + held + cleared
          and chip.packets_cleared["revocation"] >= 1
          and chip.packets_cleared["epoch"] == 1
          and held >= 1 and chip.packets_delivered >= 1)
    report("T-PROP-04", "Property: packet conservation -- admitted = delivered + held + cleared, each clear traced to its rule",
           ok, f"admitted={chip.packets_admitted} delivered={chip.packets_delivered} "
               f"held={held} cleared={chip.packets_cleared}")


def t_prop_quota_invariant():
    """P5: 0 <= Q_used <= Q_authorised for every session, at every
    tick, across the property run and the randomised fabric suite's
    model."""
    chip, _f = _property_chip()
    ok = chip.quota_invariant_held and all(
        0 <= s.quota_used <= s.agreement.quota for s in chip.sessions.values())
    report("T-PROP-05", "Property: quota invariant holds for every session throughout",
           ok)


# ==========================================================================
# V1 TESTS -- calibrated defaults, sizing rules, reset, the U_e
# definition, and the G-13 attestation mechanism.
# ==========================================================================

def t_def_constants():
    """V1 normative defaults, calibrated by the v0.7 simulation study:
    DELTA = 0 (harmful at any positive value on W-CONTEND), the other
    weights at 1, and 4 lanes as the default count (the measured
    zero-loss count)."""
    chip = Chip()
    ok = (ALPHA == 1 and BETA == 1 and GAMMA == 1 and DELTA == 0
          and DEFAULT_LANES == 4 and chip.lanes == 4)
    report("T-DEF-01", "V1 defaults: ALPHA=BETA=GAMMA=1, DELTA=0, default lanes=4",
           ok, f"weights=({ALPHA},{BETA},{GAMMA},{DELTA}) lanes={chip.lanes}")


def _w_ttl(ttl_req):
    """The sim study's W-TTL workload, reconstructed: a ring of 8
    sessions s -> s+1 at 1 lane, each streaming 10 packets
    closed-loop, loose quota. The drain horizon is 80 ticks."""
    chip = Chip(lanes=1)
    recs = {}
    for s in range(N_CELLS):
        ag = make_agreement(s, (s + 1) % N_CELLS, job="TTL", ttl_req=ttl_req)
        recs[s] = chip.open_session(ag)
    remaining = {s: 10 for s in range(N_CELLS)}
    for _ in range(1000):
        if not any(remaining[s] > 0 and recs[s].open for s in range(N_CELLS)):
            break
        for s in range(N_CELLS):
            rec = recs[s]
            if remaining[s] > 0 and rec.open and rec.outstanding is None \
                    and not rec.batch:
                if chip.send(make_request(rec.agreement, seq=rec.next_seq,
                                          tick=chip.tick_count), s):
                    remaining[s] -= 1
        chip.tick()
    chip.run_until_idle()
    return chip


def t_def_ttl_sizing():
    """TTL sizing rule (spec defaults section): size tau_g >= drain
    horizon + 1. On W-TTL the horizon is 80 ticks: ttl_req = 81
    delivers 80/80 with no expiry clear; ttl_req = 80 delivers 79 --
    the +1 is structural (the Expiry phase precedes the Fabric
    phase), exactly as the sim study measured."""
    full = _w_ttl(81)
    short = _w_ttl(80)
    ok = (full.packets_delivered == 80
          and full.packets_cleared["expiry"] == 0
          and short.packets_delivered == 79)
    report("T-DEF-02", "TTL sizing rule: tau_g = horizon + 1 delivers in full; horizon delivers one less",
           ok, f"ttl=81 delivered={full.packets_delivered} expiry clears="
               f"{full.packets_cleared['expiry']}; ttl=80 delivered={short.packets_delivered}")


def _w_quota(quota):
    """The sim study's W-QUOTA workload, reconstructed: 4 sessions
    (0->1, 2->3, 4->5, 6->7) at 4 lanes, each intending 40 packets
    closed-loop, loose TTL."""
    chip = Chip(lanes=4)
    pairs = [(0, 1), (2, 3), (4, 5), (6, 7)]
    recs = {}
    for (s, d) in pairs:
        ag = make_agreement(s, d, job="Q", quota=quota)
        recs[(s, d)] = chip.open_session(ag)
    remaining = {k: 40 for k in pairs}
    for _ in range(500):
        progressed = False
        for k in pairs:
            rec = recs[k]
            if remaining[k] > 0 and rec.outstanding is None and not rec.batch:
                if chip.send(make_request(rec.agreement, seq=rec.next_seq,
                                          tick=chip.tick_count), 1):
                    remaining[k] -= 1
                    progressed = True
        if not progressed and chip.held_packets() == 0:
            break
        chip.tick()
    chip.run_until_idle()
    return chip


def t_def_quota_sizing():
    """Quota sizing rule (spec defaults section): quota >= 4 x
    intended packets per session. 40 packets need 160 bytes: quota
    160 delivers all 160; quota 156 delivers exactly 156 (39 per
    session) -- the cap is exact, as the sim study measured."""
    full = _w_quota(160)
    short = _w_quota(156)
    ok = full.packets_delivered == 160 and short.packets_delivered == 156
    report("T-DEF-03", "Quota sizing rule: quota = 4 x packets delivers in full; 4 bytes less delivers exactly 4 fewer packets",
           ok, f"quota=160 delivered={full.packets_delivered}; "
               f"quota=156 delivered={short.packets_delivered}")


def t_reset_full():
    """RESET: every enumerated case returns to the power-on value --
    clock, epoch, registers, memory contents, region tables,
    delivered-data records, guard states and histories, the session
    table, ingress queues, pending revocations and driven
    instructions, and every counter and log. Configuration (lanes)
    and provisioning (guard keys) are not state and survive. The chip
    works afterwards, and attestation still verifies under the
    surviving keys."""
    chip = Chip(lanes=2)
    keys_before = dict(chip.guard_keys)   # provisioning survives reset
    chip.memories[0].add_region("J", 0, 64, 1)
    chip.cpus[3].step(("MOVI", 0, 99))
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag, seq=0), 0xAA)
    chip.tick()                                    # one delivery lands
    assert chip.send(make_request(ag, seq=1), 0xBB)  # in flight at reset
    chip.drive(0, ("MOVI", 0, 5))                  # pending compute
    chip.schedule_revocation((0, 1))               # pending revocation
    chip.reset()
    fresh = Chip(lanes=2)
    state_ok = all(chip.cell_state(i) == fresh.cell_state(i)
                   for i in range(N_CELLS))
    ok = (chip.tick_count == 0 and chip.epoch == 1 and state_ok
          and chip.memories[0].regions == []
          and chip.sessions == {} and chip.ingress == fresh.ingress
          and chip.packets_delivered == 0 and chip.bytes_delivered == 0
          and chip.packets_admitted == 0 and chip.delivery_log == []
          and chip.lane_loads == [0, 0] and chip.held_packets() == 0
          and chip.peak_queue == {"per_cell": 0, "per_session": 0, "aggregate": 0}
          and chip.packets_cleared == {"revocation": 0, "expiry": 0, "epoch": 0}
          and chip.quota_invariant_held and chip.lanes == 2
          and chip.guard_keys == keys_before)
    chip.tick()                                    # pending items were discarded:
    nothing_pending = chip.packets_delivered == 0 and chip.sessions == {}
    ag2 = make_agreement(0, 1)
    rec2 = chip.open_session(ag2)
    works = rec2.authorised and chip.attestation_valid(rec2)
    sent = chip.send(make_request(ag2), 0xCC)
    chip.run_until_idle()
    works = works and sent and chip.received[1].get(0) == 0xCC
    ok = ok and nothing_pending and works
    report("T-RESET-01", "Reset: full state enumeration returns to power-on values; lanes and keys survive; chip works after reset",
           ok)


def t_reset_conservation_restart():
    """RESET is not a close cause: a packet in flight at reset is not
    counted under revocation, expiry or epoch. Conservation accounting
    restarts with the power cycle."""
    chip = Chip()
    ag = make_agreement(0, 1)
    chip.open_session(ag)
    assert chip.send(make_request(ag), 0x1)
    chip.reset()
    ok = (chip.packets_admitted == 0 and chip.held_packets() == 0
          and chip.packets_delivered == 0
          and sum(chip.packets_cleared.values()) == 0)
    report("T-RESET-02", "Reset: in-flight packet is not charged to any close cause; accounting restarts",
           ok)


def t_ue_move_instant():
    """U_e DEFINITION (V1): U_e is the destination ingress occupancy
    at the instant J is evaluated -- and the Fabric phase evaluates J
    at each lane assignment, after earlier moves in the same phase
    have landed. (a) j_cost rises by exactly GAMMA per packet present
    in the destination queue. (b) Within one tick, a first move into a
    destination reprices the next transfer to that destination, so an
    equal-cost transfer to an empty destination is served first --
    behaviour the v0.7 pinning (U_e structurally 0) could not produce."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag), 0x1)
    base = chip.j_cost(rec)
    chip.ingress[1].append(Packet(2, 1, 1, 1, 0, 0x9))   # a packet lands at dst 1
    part_a = (chip.j_cost(rec) - base) == GAMMA * 1
    chip2 = Chip(lanes=2)
    a1 = make_agreement(0, 3)
    a2 = make_agreement(1, 3)
    a3 = make_agreement(2, 4)
    r1 = chip2.open_session(a1)
    r2 = chip2.open_session(a2)
    r3 = chip2.open_session(a3)
    assert chip2.send(make_request(a1), 0xA1)
    assert chip2.send(make_request(a2), 0xA2)
    assert chip2.send(make_request(a3), 0xA3)
    chip2.tick()
    part_b = (chip2.packets_delivered == 2
              and chip2.received[3].get(0) == 0xA1     # first into cell 3
              and chip2.received[4].get(2) == 0xA3     # empty dst served second
              and r2.outstanding is not None)          # second into cell 3 waited
    chip2.tick()
    part_b = part_b and chip2.received[3].get(1) == 0xA2
    ok = part_a and part_b
    report("T-UE-01", "U_e at the move instant: live occupancy prices J within the Fabric phase",
           ok, f"j_cost rise per queued packet={chip.j_cost(rec) - base} (GAMMA={GAMMA})")


def t_gamma_calibration():
    """GAMMA CALIBRATION (V1, §16/§18, closes §25 item 10): the sweep
    of gamma_sweep.py, asserted. Across gamma in {0, 0.5, 1, 2, 4, 8}
    on W-CONTEND, W-GAMMA, W-GAMMA-TIGHT and W-QUEUE, every aggregate
    outcome (ticks, delivered, expiry clears, never-admitted, max
    wait, spread) is identical -- a measured null, like beta's. U_e is
    NOT structurally zero under the §18 definition: on W-GAMMA at
    gamma = 1 it is non-zero at 450 of 630 j_cost evaluations, max 4.
    What gamma > 0 does change is the intra-tick service order: on
    W-GAMMA-TIGHT the per-session distribution of expiry losses at
    gamma = 1 differs from gamma = 0 while the totals are equal."""
    import gamma_sweep
    import octigard as _oc
    agg_fields = ("ticks", "delivered", "cleared_expiry",
                  "never_admitted", "max_wait", "spread")
    ok = True
    rows_by_w = {}
    for w in gamma_sweep.WORKLOADS:
        rows = gamma_sweep.sweep(w)
        rows_by_w[w] = {r["gamma"]: r for r in rows}
        base = tuple(rows[0][f] for f in agg_fields)
        ok = ok and all(tuple(r[f] for f in agg_fields) == base for r in rows)
    wg = rows_by_w["W-GAMMA"][1]
    ok = ok and wg["delivered"] == 84 and wg["ue_nonzero"] == 450 \
        and wg["ue_evals"] == 630 and wg["ue_max"] == 4
    tight0 = rows_by_w["W-GAMMA-TIGHT"][0]
    tight1 = rows_by_w["W-GAMMA-TIGHT"][1]
    ok = ok and tight0["delivered"] == tight1["delivered"] == 68 \
        and tight0["per_session"] != tight1["per_session"]
    ok = ok and _oc.GAMMA == 1   # sweep restores the shipped default
    report("T-GAMMA-01", "Gamma calibration sweep: aggregates invariant over gamma in [0,8]; U_e live under the §18 definition (450/630 non-zero on W-GAMMA)",
           ok, f"W-GAMMA gamma=1: delivered={wg['delivered']}, ue_nonzero={wg['ue_nonzero']}/{wg['ue_evals']}")


def t_att_valid_accepted():
    """G-13: a session whose endpoint guards issue attestations that
    verify is authorised on the strength of them, and delivers."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    issued = rec.att_k is not None and rec.att_a is not None
    ok = (issued and rec.authorised and chip.attestation_valid(rec)
          and chip.send(make_request(ag), 0x77))
    chip.run_until_idle()
    ok = ok and chip.received[1].get(0) == 0x77 and chip.packets_delivered == 1
    report("T-ATT-01", "G-13 valid attestation accepted: session authorised, packet delivered",
           ok)


def t_att_forged_denied():
    """G-13: a forged attestation (one byte altered after issuance)
    fails verification, and the failure is fail-closed at every gate:
    attestation_valid false, F = 0, further admission denied, nothing
    more delivered -- while the record itself is not crashed."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag, seq=0), 0x1)
    chip.run_until_idle()
    before = chip.packets_delivered
    rec.att_k = bytes([rec.att_k[0] ^ 0xFF]) + rec.att_k[1:]
    ok = (not chip.attestation_valid(rec) and chip.forwarding(rec) == 0
          and chip.send(make_request(ag, seq=1), 0x2) is False)
    chip.tick()
    chip.tick()
    ok = ok and chip.packets_delivered == before and rec.open
    report("T-ATT-02", "G-13 forged attestation denied fail-closed at admission and at F",
           ok, f"delivered before forgery={before}, after={chip.packets_delivered}")


def t_att_tampered_record_denied():
    """G-13: the attestation covers the agreement record itself. A
    post-establishment alteration of the record (here: quota doubled
    by a tamperer) breaks the MAC, and the session loses authority --
    the tamper buys nothing."""
    chip = Chip()
    ag = make_agreement(0, 1, quota=8)
    rec = chip.open_session(ag)
    rec.agreement.quota = 1 << 20                # tamper after issuance
    ok = (not chip.attestation_valid(rec) and chip.forwarding(rec) == 0
          and chip.send(make_request(ag), 0x3) is False)
    chip.run_until_idle()
    ok = ok and chip.packets_delivered == 0
    report("T-ATT-03", "G-13 tampered agreement record breaks attestation; authority lost",
           ok)


def t_att_wrong_key_denied():
    """G-13: an attestation produced with an attacker's key -- the
    correct algorithm over the correct record, the wrong key -- does
    not verify. Key possession is the evidence."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    attacker_key = hashlib.sha256(b"attacker-key").digest()
    rec.att_k = hmac.new(attacker_key, b"K" + chip._record_bytes(rec),
                         hashlib.sha256).digest()
    ok = (not chip.attestation_valid(rec) and chip.forwarding(rec) == 0
          and chip.send(make_request(ag), 0x4) is False)
    report("T-ATT-04", "G-13 wrong-key attestation does not verify",
           ok)


def t_att_expiry():
    """G-13 attestation expiry: the attestation is valid only before
    the record's t_exp. It verifies at issue and mid-life, and does
    not verify at or after t_exp; an agreement already expired at
    establishment never holds a valid attestation."""
    chip = Chip(lanes=1)
    ag = make_agreement(0, 1, expiry=3)
    rec = chip.open_session(ag)
    at_issue = chip.attestation_valid(rec)        # tick 0 < t_exp 3
    chip.tick()
    chip.tick()
    mid_life = chip.attestation_valid(rec)        # tick 2 < t_exp 3
    chip.tick()                                   # tick 3: expiry closes it
    after = (not chip.attestation_valid(rec)) and not rec.open
    chip2 = Chip()
    ag2 = make_agreement(0, 1, expiry=0)
    rec2 = chip2.open_session(ag2)
    never = not rec2.authorised and not chip2.attestation_valid(rec2)
    ok = at_issue and mid_life and after and never
    report("T-ATT-05", "G-13 attestation expiry: valid before t_exp, invalid at and after t_exp",
           ok)


def t_att_epoch_binding():
    """G-13 epoch binding: the canonical encoding covers the epoch, so
    attestations replayed from an epoch-1 record do not validate an
    epoch-2 record on the same pair, and admission under them is
    denied."""
    chip = Chip()
    ag = make_agreement(0, 1, epoch=1)
    rec = chip.open_session(ag)
    old_k, old_a = rec.att_k, rec.att_a
    chip.advance_epoch(2)
    ag2 = make_agreement(0, 1, epoch=2)
    rec2 = chip.open_session(ag2)
    genuine = chip.attestation_valid(rec2)
    rec2.att_k, rec2.att_a = old_k, old_a         # replay across epochs
    replayed = not chip.attestation_valid(rec2)
    denied = chip.send(make_request(ag2), 0x5) is False
    ok = genuine and replayed and denied
    report("T-ATT-06", "G-13 epoch binding: replayed attestations from a prior epoch do not validate",
           ok)


def t_reissue_valid():
    """Re-issuance (spec 19.7): the guards re-attest the live record;
    the counter increments from 0 to 1, the new attestations differ
    from the superseded ones (the encoding covers the counter), they
    verify, and the session goes on delivering."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    old_k, old_a, old_counter = rec.att_k, rec.att_a, rec.att_counter
    done = chip.reissue_attestations((0, 1))
    ok = (done and old_counter == 0 and rec.att_counter == 1
          and rec.att_k != old_k and rec.att_a != old_a
          and chip.attestation_valid(rec) and rec.authorised)
    ok = ok and chip.send(make_request(ag, seq=0), 0x21)
    chip.run_until_idle()
    ok = ok and chip.received[1].get(0) == 0x21
    report("T-REISSUE-01", "Attestation re-issuance: counter increments, fresh attestations verify, session delivers",
           ok, f"counter {old_counter} -> {rec.att_counter}")


def t_reissue_superseded_replay_denied():
    """Re-issuance supersession: attestations captured before a
    re-issuance, replayed onto the record afterwards, do not verify
    (they are bound to the old counter), and admission under them is
    denied fail-closed."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    old_k, old_a = rec.att_k, rec.att_a
    assert chip.reissue_attestations((0, 1))
    rec.att_k, rec.att_a = old_k, old_a           # replay the superseded pair
    ok = (not chip.attestation_valid(rec) and chip.forwarding(rec) == 0
          and chip.send(make_request(ag, seq=0), 0x22) is False)
    chip.run_until_idle()
    ok = ok and chip.packets_delivered == 0 and rec.open
    report("T-REISSUE-02", "Attestation re-issuance: replayed superseded attestations do not verify; admission denied",
           ok)


def t_reissue_counter_monotonic():
    """Re-issuance counter monotonicity: successive re-issuances
    increment the counter by exactly one each time and never reuse a
    value; re-issuance against a closed or absent record is refused
    and moves nothing."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    counters = [rec.att_counter]
    for _ in range(3):
        assert chip.reissue_attestations((0, 1))
        counters.append(rec.att_counter)
    mono = counters == [0, 1, 2, 3]
    chip.schedule_revocation((0, 1))
    chip.tick()                                   # record now closed
    refused_closed = chip.reissue_attestations((0, 1)) is False \
        and rec.att_counter == 3
    refused_absent = chip.reissue_attestations((3, 4)) is False
    ok = mono and refused_closed and refused_absent
    report("T-REISSUE-03", "Attestation re-issuance: counter strictly monotonic; closed/absent records refused",
           ok, f"counters {counters}")


def _auth_chip():
    key = bytes(range(32, 64))
    return Chip(authority_key=key, require_authority=True), key


from octigard_app.devices import DeviceNetwork
from octigard_app.persistence import RollbackError, StateStore
from octigard_app.provisioning import InstallSecrets, load_or_create
from octigard_app.server import OctigardApp, make_server


_REF_GUARD_NAMES = ["LOCKED", "VALIDATING", "AUTHORISED", "EXECUTING",
                    "REVOKING", "EXPIRING", "CLEARING"]


def _ref_att_valid(chip, rec):
    """Independent recomputation of G-13 validity from the spec's
    canonical encoding (section 19.2), not via Chip's own verifier."""
    a = rec.agreement
    if rec.att_k is None or rec.att_a is None \
            or chip.tick_count >= rec.t_exp:
        return False
    fields = ["OCTIGARD-V1-ATT", str(a.epoch), repr(a.job), str(a.source),
              str(a.dest), str(a.classification), str(a.quota),
              str(a.expiry), str(rec.tau_g), str(rec.t_exp),
              str(rec.issue_tick), str(rec.att_counter),
              "1" if a.id_attested else "0",
              "1" if a.ctx_ok else "0",
              "1" if a.atomic else "0"]
    enc = "|".join(fields).encode("utf-8")
    k = hmac.new(chip.guard_keys[a.source], b"K" + enc,
                 hashlib.sha256).digest()
    aa = hmac.new(chip.guard_keys[a.dest], b"A" + enc + rec.att_k,
                  hashlib.sha256).digest()
    return hmac.compare_digest(k, rec.att_k) \
        and hmac.compare_digest(aa, rec.att_a)


def _ref_snapshot(app, expected_inboxes):
    """The dashboard payload recomputed from raw engine and device
    state, written independently of OctigardApp.snapshot()."""
    chip = app.chip
    cells = []
    for i in range(8):
        cells.append({
            "id": i,
            "registers": list(chip.cpus[i].reg),
            "halted": chip.cpus[i].halted,
            "instructions": chip.cpus[i].instructions_executed,
            "guard": _REF_GUARD_NAMES[chip.guards[i].state],
            "received": {str(k): v for k, v in chip.memories[i].received.items()},
            "ingress": len(chip.ingress[i]),
            "ingress_packets": [
                {"src": p.source, "seq": p.seq, "word": p.word}
                for p in chip.ingress[i]],
            "device": app.network.device_on_cell(i),
        })
    sessions = []
    for (s, d), rec in sorted(chip.sessions.items()):
        sessions.append({
            "key": f"{s}->{d}", "src": s, "dst": d,
            "job": rec.agreement.job, "epoch": rec.agreement.epoch,
            "cls": rec.agreement.classification,
            "atomic": rec.agreement.atomic,
            "open": rec.open, "authorised": rec.authorised,
            "R": rec.R, "tau_g": rec.tau_g, "t_exp": rec.t_exp,
            "Q": rec.Q, "gate": rec.Q & (1 if rec.R > 0 else 0),
            "quota_used": rec.quota_used, "quota": rec.agreement.quota,
            "next_seq": rec.next_seq,
            "outstanding": (rec.outstanding.word
                            if rec.outstanding is not None else None),
            "outstanding_seq": (rec.outstanding.seq
                                if rec.outstanding is not None else None),
            "batch": len(rec.batch),
            "att_valid": _ref_att_valid(chip, rec),
            "quenched": rec.quenched,
            "src_guard": _REF_GUARD_NAMES[rec.src_guard.state],
            "dst_guard": _REF_GUARD_NAMES[rec.dst_guard.state],
            "snap_src": rec.snap_src, "snap_dst": rec.snap_dst,
            "src_device": app.network.device_on_cell(s),
            "dst_device": app.network.device_on_cell(d),
        })
    devices = []
    for dev in app.network.devices.values():
        dsessions = []
        for (s, d), rec in sorted(chip.sessions.items()):
            if s == dev.cell or d == dev.cell:
                dsessions.append({
                    "peer_cell": d if s == dev.cell else s,
                    "direction": "out" if s == dev.cell else "in",
                    "open": rec.open, "authorised": rec.authorised,
                    "att_valid": _ref_att_valid(chip, rec),
                    "quota_used": rec.quota_used,
                    "quota": rec.agreement.quota,
                    "R": rec.R, "tau_g": rec.tau_g,
                    "Q": rec.Q, "gate": rec.Q & (1 if rec.R > 0 else 0),
                })
        devices.append({
            "id": dev.id, "type": dev.type, "name": dev.name,
            "cell": dev.cell, "connected": dev.connected,
            "connected_tick": dev.connected_tick,
            "connected_wall": dev.connected_wall,
            "sessions": dsessions,
            "inbox": expected_inboxes[dev.id],
            "delivered_to_device": len(expected_inboxes[dev.id]),
        })
    held = sum(rec.inflight_count() for rec in chip.sessions.values()) \
        + sum(len(q) for q in chip.ingress.values())
    return {
        "tick": chip.tick_count, "epoch": chip.epoch, "lanes": chip.lanes,
        "cells": cells, "sessions": sessions, "devices": devices,
        "counters": {
            "admitted": chip.packets_admitted,
            "delivered": chip.packets_delivered,
            "bytes": chip.bytes_delivered,
            "cleared": dict(chip.packets_cleared),
            "held": held,
            "lane_loads": list(chip.lane_loads),
            "peak_queue": dict(chip.peak_queue),
        },
        "deliveries": [list(e) for e in chip.delivery_log[-16:]],
    }


def t_telemetry_matches_engine():
    """Telemetry enforcement (spec 28): across a scripted scenario
    driven through the application's own actions, the dashboard
    state payload equals, field for field, an independent
    recomputation from raw engine state -- attestation validity
    included, recomputed from the spec's encoding rather than the
    chip's verifier. The payload's only non-state member is the
    event log, which is checked to be a list and excluded."""
    keys = {i: bytes([i + 11]) * 32 for i in range(8)}
    secrets_obj = InstallSecrets(keys, "tok", "now", None, False,
                                 authority_key=bytes([77]) * 32)
    app = OctigardApp(secrets_obj, seed_devices=True)
    inboxes = {dev_id: [] for dev_id in app.network.devices}

    def check(label):
        snap = app.snapshot()
        ref = _ref_snapshot(app, inboxes)
        same = all(snap[k] == ref[k] for k in ref) \
            and isinstance(snap["events"], list)
        return same, label

    steps = []
    steps.append(check("initial"))
    app.do_open({"src": 0, "dst": 1, "quota": 64, "job": "J"})
    steps.append(check("open"))
    app.do_send({"src": 0, "dst": 1, "word": 0xAA})
    steps.append(check("send"))
    app.do_tick({"n": 1})
    inboxes["LAPTOP-1"].append(
        {"tick": app.chip.tick_count, "from_cell": 0, "seq": 0,
         "word": 0xAA})
    steps.append(check("delivered"))
    app.do_device_open({"device": "PHONE-1", "target": "CAMERA-1"})
    steps.append(check("device open"))
    app.do_device_send({"device": "PHONE-1", "target": "CAMERA-1", "word": 7})
    app.do_tick({"n": 1})
    inboxes["CAMERA-1"].append(
        {"tick": app.chip.tick_count, "from_cell": 0, "seq": 0, "word": 7})
    steps.append(check("device delivered"))
    app.do_quell({"src": 0, "dst": 1})
    app.do_send({"src": 0, "dst": 1, "word": 0xBB})
    app.do_tick({"n": 1})
    steps.append(check("quell held"))
    app.do_restore({"src": 0, "dst": 1})
    app.do_tick({"n": 1})
    inboxes["LAPTOP-1"].append(
        {"tick": app.chip.tick_count, "from_cell": 0, "seq": 1,
         "word": 0xBB})
    steps.append(check("quell restored, delivered"))
    app.do_open({"src": 3, "dst": 4, "quota": 16, "job": "Q"})
    app.do_quota({"src": 3, "dst": 4, "quota": 128})
    steps.append(check("quota changed + re-issued"))
    app.do_reissue({"src": 3, "dst": 4})
    steps.append(check("re-issued"))
    app.do_revoke({"src": 0, "dst": 1})
    app.do_tick({"n": 1})
    steps.append(check("revoked"))
    app.do_epoch({"epoch": 2})
    steps.append(check("epoch 2"))
    app.do_reset({})
    steps.append(check("reset"))
    failed = [label for same, label in steps if not same]
    ok = not failed and len(steps) == 13
    report("T-TELEM-01", "Telemetry enforcement: dashboard payload equals independent recomputation from engine state at all 13 scenario steps",
           ok, f"mismatched steps: {failed if failed else 'none'}")


from formal_checks import ACTIONS_A, ACTIONS_B, explore, \
    randomised_invariant_run


def t_formal_exhaustive_a():
    """Formal groundwork (spec 29): exhaustive exploration of the
    two-cell configuration to depth 7 (the standalone harness,
    formal_checks.py, runs depth 8). Every visited state satisfies
    all five properties."""
    states, transitions, violations, done = explore(ACTIONS_A, 1, 7)
    ok = (done == 7 and states >= 3000 and transitions >= 10000
          and not violations)
    report("T-FORMAL-01", "Formal groundwork: exhaustive state-space exploration, two-cell configuration, all five properties at every state",
           ok, f"states={states} transitions={transitions} violations={len(violations)}")


def t_formal_exhaustive_b_and_randomised():
    """Formal groundwork: exhaustive exploration of the three-cell
    ring to depth 6, plus randomised workloads with all five
    properties asserted after every tick (seeds 11 and 23)."""
    states, transitions, violations, done = explore(ACTIONS_B, 2, 6)
    v1, d1 = randomised_invariant_run(11)
    v2, d2 = randomised_invariant_run(23)
    ok = (done == 6 and states >= 3000 and not violations
          and not v1 and not v2 and d1 > 0 and d2 > 0)
    report("T-FORMAL-02", "Formal groundwork: three-cell ring exploration + per-tick property assertions on randomised workloads",
           ok, f"ring states={states} violations={len(violations)}; "
               f"seed 11 deliveries={d1}, seed 23 deliveries={d2}, "
               f"per-tick violations={len(v1) + len(v2)}")


def t_job_binding():
    """Job binding (spec 7; closes D-V1-2): a driven LOAD/STORE
    executes under the job bound to the cell. Unbound, it is denied
    (the V1 behaviour); bound to the region's job, it stores and
    loads; bound to a different job, it is denied again."""
    chip = Chip()
    mem = chip.memories[0]
    mem.add_region("J", 0, 64, 1)
    chip.drive(0, ("MOVI", 1, 0x55))
    chip.drive(0, ("MOVI", 2, 8))
    chip.drive(0, ("STORE", 1, 2))
    chip.tick()
    unbound_denied = bytes(mem.data[8:12]) == b"\x00" * 4
    chip.bind_job(0, "J")
    chip.drive(0, ("STORE", 1, 2))
    chip.tick()
    stored = int.from_bytes(mem.data[8:12], "little") == 0x55
    chip.drive(0, ("LOAD", 3, 2))
    chip.tick()
    loaded = chip.cpus[0].reg[3] == 0x55
    chip.bind_job(0, "X")
    chip.drive(0, ("MOVI", 1, 0x66))
    chip.drive(0, ("STORE", 1, 2))
    chip.tick()
    wrong_job_denied = int.from_bytes(mem.data[8:12], "little") == 0x55
    ok = unbound_denied and stored and loaded and wrong_job_denied
    report("T-JOB-01", "Job binding: driven LOAD/STORE executes under the cell's bound job; unbound and wrong-job denied",
           ok)


def t_standalone_guard_decision():
    """The standalone per-cell guard G_i (spec 8 decision; closes
    D-V1-1): session traffic runs on the per-record endpoint
    machines and does NOT drive G_i. Pinned: across establishment,
    delivery and revocation, every cell's standalone guard remains
    LOCKED with an untouched history, while the record's endpoint
    guards traverse the machine; G_i remains operable standalone."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag), 0x51)
    chip.run_until_idle()
    chip.schedule_revocation((0, 1))
    chip.tick()
    standalone = all(chip.guards[i].state == Guard.LOCKED
                     and chip.guards[i].history == [Guard.LOCKED]
                     for i in range(8))
    endpoint = (Guard.AUTHORISED in rec.src_guard.history
                and Guard.REVOKING in rec.src_guard.history
                and rec.src_guard.state == Guard.LOCKED)
    g = chip.guards[3]
    g.begin_validation()
    operable = g.validate(True) and g.state == Guard.AUTHORISED
    ok = standalone and endpoint and operable
    report("T-JOB-02", "Standalone guard decision pinned: session traffic never drives G_i; endpoint machines carry the traffic; G_i operable standalone",
           ok)


def t_rtl_guard_pilot():
    """RTL groundwork (spec 30): the guard_admission SystemVerilog
    module's decision logic, transliterated bit-accurately, agrees
    with the golden model's admission outcome on all 10,000 cases
    of the published randomised guard workload (seed 42) -- the
    model's exact 3,311 accepts and 6,689 denies included."""
    from rtl.check_guard_rtl import run_check
    compared, agreements, disagreements = run_check()
    ok = (compared == 10000 and agreements == 10000
          and disagreements == 0)
    report("T-RTL-01", "RTL groundwork: guard admission module agrees with the golden model on all 10,000 published-workload cases",
           ok, f"compared={compared} agreements={agreements} "
               f"disagreements={disagreements}")


def t_rtl_fabric_forwarding():
    """RTL groundwork, second block (spec 33): the fabric_forwarding
    SystemVerilog module's decision logic, transliterated
    bit-accurately, agrees with the golden model's live forwarding
    decision and its fabric-phase B2 gate on all 4,096 combinations
    of the decision's twelve boolean inputs -- the exhaustive input
    space, with the model's exact splits (F = 1 in 4, move_ok in 1,
    quench_event in 2) reproduced."""
    from rtl.check_fabric_rtl import run_check
    compared, agreements, disagreements, splits = run_check()
    ok = (compared == 4096 and agreements == 4096
          and disagreements == 0
          and splits == {"fwd": 4, "move_ok": 1, "quench_event": 2})
    report("T-RTL-02", "RTL groundwork: fabric forwarding module agrees with the golden model on all 4,096 exhaustive input combinations",
           ok, f"compared={compared} agreements={agreements} "
               f"disagreements={disagreements} splits={splits}")


def t_rtl_memory_admission():
    """RTL groundwork, third block (spec 34): the memory_admission
    SystemVerilog module's decision logic, transliterated
    bit-accurately and composed over the region table as its OR,
    agrees with the golden model's Memory._authorised on all 1,833
    cases of the published workload -- the model's published
    two-region table (jobs J/K/X, addresses 0..260) plus a
    single-region boundary sweep over interval edges, empty
    regions, job mismatch and unaligned addresses -- with the
    model's exact authorised split (128) reproduced."""
    from rtl.check_memory_rtl import run_check
    compared, agreements, disagreements, splits = run_check()
    ok = (compared == 1833 and agreements == 1833
          and disagreements == 0
          and splits == {"authorised": 128})
    report("T-RTL-03", "RTL groundwork: memory admission module agrees with the golden model on all 1,833 published-table and boundary-sweep cases",
           ok, f"compared={compared} agreements={agreements} "
               f"disagreements={disagreements} splits={splits}")


def t_rtl_guard_state_machine():
    """RTL groundwork, fourth block (spec 35): the
    guard_state_machine SystemVerilog module's transition logic,
    transliterated bit-accurately, agrees with the golden model's
    Guard machine on all 54 cases of the exhaustive workload --
    the six resting states x the nine operations -- comparing
    resting state, refusal (the model's AssertionError) and the
    exact visited-state sequence (the model's history delta) for
    each case, with the model's exact outcome split (16
    transitioned, 37 refused, 1 no-op) reproduced. The module's
    CLEARING resting behaviour, unreachable in the model, is
    pinned separately (10 hardware-only checks)."""
    from rtl.check_guard_fsm_rtl import run_check
    compared, agreements, disagreements, splits, hw = run_check()
    ok = (compared == 54 and agreements == 54
          and disagreements == 0
          and splits == {"transitioned": 16, "refused": 37,
                         "noop": 1}
          and hw == 10)
    report("T-RTL-04", "RTL groundwork: guard state machine module agrees with the golden model on all 54 exhaustive resting-state x operation cases",
           ok, f"compared={compared} agreements={agreements} "
               f"disagreements={disagreements} splits={splits} "
               f"hardware-only={hw}/10")


def t_rtl_session_epoch():
    """RTL groundwork, fifth block (spec 36): the session_epoch
    SystemVerilog module's lifetime logic, transliterated
    bit-accurately, agrees with the golden model on all 244 cases
    of the published workload -- tick operations over open x R_0 x
    record epoch x chip epoch x in-flight (96), epoch advances with
    the authority satisfied over open x record epoch x chip epoch
    x new epoch x in-flight x R_0 (144), and epoch advances denied
    by the authority (4) -- comparing open flag, R_n, chip epoch,
    cleared count and cause, advance done and refusal for each
    case, with the model's exact outcome split (24 tick expiry
    closes, 72 advances done, 72 advances refused on ordering, 4
    advances denied by the authority) reproduced."""
    from rtl.check_session_epoch_rtl import run_check
    compared, agreements, disagreements, splits = run_check()
    ok = (compared == 244 and agreements == 244
          and disagreements == 0
          and splits == {"tick_expiry_close": 24, "advance_done": 72,
                         "advance_refused_order": 72,
                         "advance_denied_auth": 4})
    report("T-RTL-05", "RTL groundwork: session/epoch module agrees with the golden model on all 244 published-workload cases",
           ok, f"compared={compared} agreements={agreements} "
               f"disagreements={disagreements} splits={splits}")


def t_rtl_region_table_walk():
    """RTL groundwork, sixth block (spec 37): the
    region_table_walk SystemVerilog module's walk logic,
    transliterated bit-accurately, agrees with the golden model
    on all 4,053 cases of the published workload -- five tables
    (empty, single-region, the published two-region table, three
    overlapping regions, and a table with an empty region, a gap
    and two regions over one interval under different jobs) x
    jobs {J, K, X} x addresses 0..260 (3,915), plus a full
    eight-slot tiling table x jobs {J, K} x 69 addresses (138) --
    comparing authorised against Memory._authorised over the
    whole table and the first-hit index against the first region
    that admits on its own, in table order, with the model's
    exact authorised split (302) reproduced."""
    from rtl.check_region_table_rtl import run_check
    compared, agreements, disagreements, splits = run_check()
    ok = (compared == 4053 and agreements == 4053
          and disagreements == 0
          and splits == {"authorised": 302})
    report("T-RTL-06", "RTL groundwork: region-table walk module agrees with the golden model on all 4,053 published-workload cases",
           ok, f"compared={compared} agreements={agreements} "
               f"disagreements={disagreements} splits={splits}")


def t_solver_discharge():
    """Solver discharge over a stated abstraction (spec 38): the
    five properties of section 29, encoded as invariants over an
    abstract transition system and discharged by z3 induction
    (17 queries, every negation UNSAT), with the abstraction
    grounded concretely against the golden model -- a
    single-record abstract simulator stepped side by side with
    the model over three seeded 400-step action sequences, the
    observable state compared after every step (1,200 comparisons,
    0 mismatches, 91 deliveries observed). The grounding is pinned
    exactly here. The solver half is pinned where z3 is present
    (27/27 discharged since the section 44 extension added its
    10 queries to this harness's 17); where z3 is absent the
    harness reports solver_available=False and this test asserts
    exactly that state -- an unavailable solver is never reported
    as a discharge. The discharge is a proof about the
    abstraction, not about the code or any RTL; section 25
    item 2 stays open."""
    from solver_checks import run_check
    res = run_check()
    grounding_ok = (res["grounding_comparisons"] == 1200
                    and res["grounding_mismatches"] == 0
                    and res["grounding_deliveries"] == 91)
    if res["solver_available"]:
        solver_ok = (res["queries"] == 27
                     and res["discharged"] == 27)
        solver_desc = (f"z3 {res['z3_version']}: "
                       f"{res['discharged']}/{res['queries']} "
                       f"queries discharged")
    else:
        solver_ok = (res["queries"] == 0
                     and res["discharged"] == 0
                     and res["lemmas"] is None)
        solver_desc = "z3 unavailable: no discharge claimed"
    report("T-SOLVER-01", "Solver discharge (spec 38): five properties proved by induction over the stated abstraction, grounded against the golden model on 1,200 compared states",
           grounding_ok and solver_ok,
           f"grounding={res['grounding_comparisons']} comparisons, "
           f"{res['grounding_mismatches']} mismatches, "
           f"{res['grounding_deliveries']} deliveries; {solver_desc}")


def t_solver_extension():
    """Solver extension (spec 44): the section 38 abstraction is
    deepened in the three directions its own remains named --
    P1 and P5 carried to two records (L-P1M, L-P5M: per-record
    invariants plus the global form over the sums) and P3
    carried to atomic batch reservations (L-P3B: the reservation
    as one consecutive sequence block, delivered head first).
    10 further queries, every negation UNSAT where z3 is present
    (L-P1M 4, L-P5M 3, L-P3B 3). The new lemmas are grounded
    concretely: a two-record abstract simulator (pairs 0 -> 1
    and 2 -> 3, 2 lanes; seeds 7/19 x 300 steps, 600 comparisons,
    0 mismatches, 57 deliveries) and a batch abstract simulator
    (one atomic record; seeds 13/31 x 250 steps, 500 comparisons,
    0 mismatches, 32 deliveries), each compared against the
    golden model after every step. Where z3 is absent the
    groundings are pinned exactly and no discharge is claimed.
    A proof about the stated abstraction, not about the code
    or any RTL; section 25 item 2 stays open."""
    from solver_checks import run_check
    res = run_check()
    grounding_ok = (res["multi_comparisons"] == 600
                    and res["multi_mismatches"] == 0
                    and res["multi_deliveries"] == 57
                    and res["batch_comparisons"] == 500
                    and res["batch_mismatches"] == 0
                    and res["batch_deliveries"] == 32)
    if res["solver_available"]:
        lem = res["lemmas"]
        solver_ok = (lem["L-P1M"] == (4, 4)
                     and lem["L-P5M"] == (3, 3)
                     and lem["L-P3B"] == (3, 3))
        solver_desc = (f"z3 {res['z3_version']}: L-P1M 4/4, "
                       f"L-P5M 3/3, L-P3B 3/3 discharged")
    else:
        solver_ok = (res["queries"] == 0
                     and res["discharged"] == 0
                     and res["lemmas"] is None)
        solver_desc = "z3 unavailable: no discharge claimed"
    report("T-SOLVER-02", "Solver extension (spec 44): multi-record P1/P5 and batch P3 discharged over the extended abstraction, grounded on 1,100 compared states",
           grounding_ok and solver_ok,
           f"multi={res['multi_comparisons']} comparisons, "
           f"{res['multi_mismatches']} mismatches, "
           f"{res['multi_deliveries']} deliveries; "
           f"batch={res['batch_comparisons']} comparisons, "
           f"{res['batch_mismatches']} mismatches, "
           f"{res['batch_deliveries']} deliveries; {solver_desc}")


def t_fetch_sequential_and_loop():
    """Instruction fetch and branching (spec 39): a loaded program
    executes one instruction per tick in the Compute phase under
    its job binding -- sequential flow, a BNZ loop, a taken BZ
    skipping an instruction, and HALT. The loop program sums
    5+4+3+2+1: 3 setup instructions, 5 iterations of 3, and HALT
    -- 19 instructions over 19 ticks, ending halted at pc 7."""
    chip = Chip()
    chip.bind_job(0, "J")
    chip.load_program(0, [
        ("MOVI", 0, 0), ("MOVI", 1, 5), ("MOVI", 3, 1),
        ("ADD", 0, 0, 1), ("SUB", 1, 1, 3), ("BNZ", 1, 3),
        ("HALT",)], "J")
    for _ in range(19):
        chip.tick()
    cpu = chip.cpus[0]
    loop_ok = (cpu.reg[0] == 15 and cpu.reg[1] == 0 and cpu.halted
               and cpu.pc == 7 and cpu.instructions_executed == 19
               and chip.fetch_stalls[0] == 0 and chip.fetch_faults[0] == 0)
    chip.tick()
    halted_stays = cpu.instructions_executed == 19
    chip2 = Chip()
    chip2.bind_job(1, "J")
    chip2.load_program(1, [
        ("MOVI", 0, 0), ("BZ", 0, 3), ("MOVI", 1, 99),
        ("MOVI", 1, 7), ("HALT",)], "J")
    for _ in range(4):
        chip2.tick()
    cpu2 = chip2.cpus[1]
    bz_ok = (cpu2.reg[1] == 7 and cpu2.instructions_executed == 4
             and cpu2.halted and cpu2.pc == 5)
    report("T-FETCH-01", "Instruction fetch: sequential flow, BNZ loop (sum 15 in 19 ticks), taken BZ, HALT",
           loop_ok and halted_stays and bz_ok,
           f"r0={cpu.reg[0]} executed={cpu.instructions_executed} pc={cpu.pc}; "
           f"BZ cell r1={cpu2.reg[1]} executed={cpu2.instructions_executed}")


def t_fetch_binding_stall_and_faults():
    """Instruction fetch gating (spec 39): with no binding, or a
    binding for another job, fetch stalls -- nothing executes and
    the counter does not move. A fetched LOAD denied by memory
    admission stalls and is retried, executing once its region
    exists. Fetch past the end of a program and a branch target
    outside it halt fail-closed and count a fault, executing
    nothing."""
    chip = Chip()
    chip.load_program(0, [("MOVI", 0, 1), ("HALT",)], "J")
    for _ in range(3):
        chip.tick()
    cpu = chip.cpus[0]
    unbound = (cpu.instructions_executed == 0 and cpu.pc == 0
               and chip.fetch_stalls[0] == 3)
    chip.bind_job(0, "X")
    chip.tick()
    wrong_job = (cpu.instructions_executed == 0 and cpu.pc == 0
                 and chip.fetch_stalls[0] == 4)
    chip.bind_job(0, "J")
    chip.tick()
    bound_runs = cpu.reg[0] == 1 and cpu.pc == 1
    # Denied LOAD stalls and retries.
    chip2 = Chip()
    chip2.bind_job(0, "J")
    chip2.load_program(0, [("MOVI", 2, 8), ("LOAD", 1, 2), ("HALT",)], "J")
    chip2.tick()
    chip2.tick()
    cpu2 = chip2.cpus[0]
    denied = (cpu2.pc == 1 and cpu2.instructions_executed == 1
              and chip2.fetch_stalls[0] == 1)
    chip2.memories[0].add_region("J", 0, 256, 1)
    chip2.memories[0].data[8:12] = (0x1234).to_bytes(4, "little")
    chip2.tick()
    retried = cpu2.reg[1] == 0x1234 and cpu2.pc == 2
    # Fail-closed halts.
    chip3 = Chip()
    chip3.bind_job(0, "J")
    chip3.load_program(0, [("MOVI", 0, 1)], "J")
    chip3.tick()
    chip3.tick()
    past_end = (chip3.cpus[0].halted and chip3.fetch_faults[0] == 1
                and chip3.cpus[0].instructions_executed == 1)
    chip4 = Chip()
    chip4.bind_job(0, "J")
    chip4.load_program(0, [("BRA", 99), ("HALT",)], "J")
    chip4.tick()
    bad_branch = (chip4.cpus[0].halted and chip4.fetch_faults[0] == 1
                  and chip4.cpus[0].instructions_executed == 0)
    report("T-FETCH-02", "Instruction fetch gating: unbound/wrong-job stall, denied LOAD retries, past-end and bad-branch halt fail-closed",
           unbound and wrong_job and bound_runs and denied and retried
           and past_end and bad_branch,
           f"stalls={chip.fetch_stalls[0]} denied_pc={cpu2.pc} "
           f"faults={chip3.fetch_faults[0]}/{chip4.fetch_faults[0]}")


def t_sensor_sampling_and_quell():
    """Hardware S_i telemetry, model form (spec 40): S_i samples
    once per tick at the end of the tick and derives each cell's
    health from engine facts only. A fresh chip samples OK at
    tick 0; a delivery lands in the destination's counter with
    health unchanged; a QUELL hold degrades both endpoint cells
    (and no other) while it stands, and the restore returns them
    to OK, with every transition logged. Reading sensor_state is
    a pure read: the full chip state is identical before and
    after a read."""
    chip = Chip()
    fresh = all(chip.sensor_state(i)["health"] == "OK"
                and chip.sensor_state(i)["sample_tick"] == 0
                and chip.sensor_state(i)["deliveries"] == 0
                for i in range(8))
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag), 0x51)
    chip.tick()
    s1 = chip.sensor_state(1)
    delivered = (s1["deliveries"] == 1 and s1["sample_tick"] == 1
                 and s1["health"] == "OK"
                 and chip.sensor_state(0)["deliveries"] == 0
                 and chip.sensor_events == [])
    before = (chip.cell_state(0), chip.cell_state(1),
              chip.packets_delivered, chip.tick_count,
              list(chip.sensor_events))
    chip.sensor_state(0)
    chip.sensor_state(1)
    pure_read = before == (chip.cell_state(0), chip.cell_state(1),
                           chip.packets_delivered, chip.tick_count,
                           list(chip.sensor_events))
    assert chip.send(make_request(ag, seq=1, tick=1), 0x52)
    chip.schedule_quell_revocation((0, 1))
    chip.tick()
    degraded = (chip.sensor_state(0)["health"] == "DEGRADED"
                and chip.sensor_state(1)["health"] == "DEGRADED"
                and chip.sensor_state(2)["health"] == "OK"
                and chip.sensor_state(0)["quell_held"] == 1
                and chip.sensor_state(1)["quell_held"] == 1
                and chip.packets_delivered == 1)
    chip.quell_restore((0, 1))
    chip.tick()
    restored = (chip.sensor_state(0)["health"] == "OK"
                and chip.sensor_state(1)["health"] == "OK"
                and chip.packets_delivered == 2)
    events = chip.sensor_events
    logged = (len(events) == 4
              and events[0][1:] == (0, "OK", "DEGRADED")
              and events[1][1:] == (1, "OK", "DEGRADED")
              and events[2][1:] == (0, "DEGRADED", "OK")
              and events[3][1:] == (1, "DEGRADED", "OK"))
    ok = fresh and delivered and pure_read and degraded and restored and logged
    report("T-SENSOR-01", "Sensor system S_i: per-tick sampling, delivery counters, QUELL degradation and restore, transition log, pure read",
           ok, f"events={events} delivered={chip.packets_delivered}")


def t_sensor_fault_revocation_and_reset():
    """Hardware S_i telemetry, fault side (spec 40): a revocation
    close degrades both endpoint cells for the tick it lands in;
    an authorised record whose attestations no longer verify
    against the live record is a FAULT on both endpoint cells
    and on no other; a DEGRADED cell's fabric service is
    unaffected (telemetry never gates -- a cell degraded by a
    latched fetch fault still sends and receives); reset
    returns every cell to OK with zeroed counters, an empty
    event log and sample tick 0."""
    chip = Chip()
    ag = make_agreement(0, 1)
    chip.open_session(ag)
    assert chip.send(make_request(ag), 0x61)
    chip.schedule_revocation((0, 1))
    chip.tick()
    revoked = (chip.sensor_state(0)["health"] == "DEGRADED"
               and chip.sensor_state(1)["health"] == "DEGRADED"
               and chip.sensor_state(0)["clears"] == 1
               and chip.sensor_state(1)["clears"] == 1
               and chip.sensor_state(3)["clears"] == 0)
    chip.tick()
    settled = chip.sensor_state(0)["health"] == "OK"
    chip2 = Chip()
    ag2 = make_agreement(2, 3)
    rec2 = chip2.open_session(ag2)
    rec2.agreement.quota += 1          # covered field: attestation breaks
    chip2.tick()
    fault = (chip2.sensor_state(2)["health"] == "FAULT"
             and chip2.sensor_state(3)["health"] == "FAULT"
             and chip2.sensor_state(2)["attestation_faults"] == 1
             and chip2.sensor_state(0)["health"] == "OK")
    chip3 = Chip()
    chip3.bind_job(4, "J")
    chip3.load_program(4, [("BRA", 99), ("HALT",)], "J")
    chip3.tick()
    ag3 = make_agreement(4, 5)
    chip3.open_session(ag3)
    assert chip3.send(make_request(ag3), 0x63)
    chip3.tick()
    not_gated = (chip3.sensor_state(4)["health"] == "DEGRADED"
                 and chip3.packets_delivered == 1
                 and chip3.sensor_state(5)["deliveries"] == 1)
    chip2.reset()
    reset_ok = all(chip2.sensor_state(i)["health"] == "OK"
                   and chip2.sensor_state(i)["sample_tick"] == 0
                   and chip2.sensor_state(i)["clears"] == 0
                   and chip2.sensor_state(i)["attestation_faults"] == 0
                   for i in range(8)) and chip2.sensor_events == []
    ok = revoked and settled and fault and not_gated and reset_ok
    report("T-SENSOR-02", "Sensor system S_i: revocation degradation, attestation FAULT, telemetry never gates, reset restores OK",
           ok, f"revoked={revoked} settled={settled} fault={fault} "
               f"not_gated={not_gated} reset={reset_ok}")


def t_clock_domain_independence_and_h2c():
    """Multi-clock integration (spec 41): the host domain's clock
    advances nothing in the core domain -- no tick, no TTL
    decrement, no delivery, no S_i sample -- and a host -> core
    message crosses only on core ticks, landing after exactly
    CDC_SYNC_STAGES of them, in FIFO order, exactly once, while
    the core domain's own work proceeds on its own clock in the
    same ticks. clock_state is a pure read."""
    chip = Chip()
    ag = make_agreement(0, 1)
    rec = chip.open_session(ag)
    assert chip.send(make_request(ag), 0x71)
    r_before = rec.R
    chip.host_tick(5)
    independent = (chip.tick_count == 0 and chip.host_tick_count == 5
                   and rec.R == r_before and chip.packets_delivered == 0
                   and chip.sensor_sample_tick == 0)
    chip2 = Chip()
    seqs = (chip2.cdc_post_host("HELLO"), chip2.cdc_post_host("WORLD"))
    chip2.tick()
    first_tick = (chip2.cdc_core_inbox == []
                  and chip2.clock_state()["pending_h2c"] == 2)
    chip2.tick()
    crossed = (chip2.cdc_core_inbox == [(0, "HELLO", 2), (1, "WORLD", 2)]
               and chip2.clock_state()["pending_h2c"] == 0)
    chip2.tick()
    exactly_once = (chip2.cdc_core_inbox == [(0, "HELLO", 2),
                                              (1, "WORLD", 2)])
    before = chip2.clock_state()
    chip2.clock_state()
    pure_read = before == chip2.clock_state()
    ok = (independent and seqs == (0, 1) and first_tick and crossed
          and exactly_once and pure_read
          and CDC_SYNC_STAGES == 2)
    report("T-CLOCK-01", "Multi-clock: host ticks move no core state; host->core crossing lands after 2 core ticks, FIFO, exactly once; pure clock read",
           ok, f"independent={independent} seqs={seqs} crossed={crossed} "
               f"once={exactly_once}")


def t_clock_c2h_overflow_and_reset():
    """Multi-clock integration, reverse direction and bounds
    (spec 41): a core -> host message counts host ticks alone --
    core ticks do not move it; each FIFO is bounded at CDC_DEPTH
    with a full post refused and counted, nothing queued and
    nothing already queued disturbed (source-held, not dropped);
    a crossing message admits and delivers no packet and opens
    no session (no side door, section 31); host_tick refuses a
    non-positive or non-integer count; reset returns both clocks
    to zero, empties FIFOs and inboxes, and restarts the
    per-direction sequence numbers."""
    chip = Chip()
    assert chip.cdc_post_core("STATUS") == 0
    chip.tick()
    chip.tick()
    core_ticks_do_not_cross = (chip.cdc_host_inbox == []
                               and chip.clock_state()["pending_c2h"] == 1)
    chip.host_tick()
    still_pending = chip.cdc_host_inbox == []
    chip.host_tick()
    crossed = chip.cdc_host_inbox == [(0, "STATUS", 2)]
    chip2 = Chip()
    posted = [chip2.cdc_post_host(i) for i in range(CDC_DEPTH)]
    refused = chip2.cdc_post_host("EXTRA")
    overflow = (posted == [0, 1, 2, 3] and refused is None
                and chip2.cdc_overflow_h2c == 1
                and chip2.clock_state()["pending_h2c"] == CDC_DEPTH)
    chip2.tick()
    chip2.tick()
    drained = (chip2.cdc_core_inbox
               == [(i, i, 2) for i in range(CDC_DEPTH)]
               and chip2.cdc_post_host("AFTER") == CDC_DEPTH)
    no_side_door = (chip2.packets_admitted == 0
                    and chip2.packets_delivered == 0
                    and chip2.sessions == {})
    refusals = []
    for bad in (0, -1, True, "2"):
        try:
            chip2.host_tick(bad)
            refusals.append(False)
        except ValueError:
            refusals.append(True)
    chip2.reset()
    reset_ok = (chip2.clock_state() == {"core_tick": 0, "host_tick": 0,
                                        "pending_h2c": 0, "pending_c2h": 0,
                                        "core_inbox": 0, "host_inbox": 0,
                                        "overflow_h2c": 0, "overflow_c2h": 0}
                and chip2.cdc_core_inbox == []
                and chip2.cdc_post_host("FRESH") == 0)
    ok = (core_ticks_do_not_cross and still_pending and crossed
          and overflow and drained and no_side_door
          and all(refusals) and reset_ok and CDC_DEPTH == 4)
    report("T-CLOCK-02", "Multi-clock: core->host counts host ticks alone; FIFO bound with counted source-held refusal; no side door; reset restarts both domains",
           ok, f"c2h={crossed} overflow={overflow} drained={drained} "
               f"refusals={refusals} reset={reset_ok}")


def t_timing_decision_paths():
    """Model-level timing analysis (spec 32, as amended by spec
    42): the admission decision is constant-work -- exactly 2 MACs
    and 2 compares in every scenario, admitted or denied -- and
    forwarding attestation verification is now constant-work too:
    exactly 2 MACs and 2 compares in every attestation state
    (valid, forged, unissued, expired), with F = 1 only for the
    valid state. (Before spec 42 the forwarding counts were
    data-dependent, 2 / 1 / 0.)"""
    from timing_analysis import run_analysis
    admission, forwarding = run_analysis()
    adm_ok = all(macs == 2 and compares == 2
                 for _n, _o, macs, compares in admission) \
        and len(admission) == 6
    fwd_ok = len(forwarding) == 6 and all(
        macs == 2 and compares == 2
        for _n, _f, macs, compares in forwarding) and all(
        f == 1 for _n, f, _m, _c in forwarding
        if _n == "valid attestations") and all(
        f == 0 for _n, f, _m, _c in forwarding
        if _n != "valid attestations")
    ok = adm_ok and fwd_ok
    report("T-TIMING-01", "Timing analysis: admission and forwarding verification both constant-work (2 MACs, 2 compares, all scenarios)",
           ok, f"admission MACs={[m for _n, _o, m, _c in admission]}, "
               f"forwarding={[(n, f, m, c) for n, f, m, c in forwarding]}")


def t_constant_work_verification():
    """Constant-work forwarding verification (spec 42): a direct
    count of Chip._attestations_verify in each attestation state
    performs exactly 2 MACs and 2 compares, and its truth value is
    exactly the pre-42 short-circuit form's -- True only for a
    valid, unexpired pair; False for a forged key attestation, a
    forged countersignature, an unissued key attestation, an
    unissued countersignature and an expired pair."""
    from timing_analysis import _counted

    def fresh(**kw):
        chip = Chip()
        rec = chip.open_session(make_agreement(0, 1, **kw))
        return chip, rec

    states = []
    chip, rec = fresh()
    states.append(("valid", chip, rec, True))
    chip, rec = fresh()
    rec.att_k = bytes([rec.att_k[0] ^ 0xFF]) + rec.att_k[1:]
    states.append(("forged key", chip, rec, False))
    chip, rec = fresh()
    rec.att_a = bytes([rec.att_a[0] ^ 0xFF]) + rec.att_a[1:]
    states.append(("forged counter", chip, rec, False))
    chip, rec = fresh(key_valid=False)
    states.append(("no key attestation", chip, rec, False))
    chip, rec = fresh(authenticated=False)
    states.append(("no countersignature", chip, rec, False))
    chip, rec = fresh()
    chip.tick_count = rec.t_exp
    states.append(("expired", chip, rec, False))

    rows = []
    all_ok = True
    for name, chip, rec, want_truth in states:
        truth, macs, compares = _counted(
            lambda chip=chip, rec=rec: chip._attestations_verify(rec))
        good = (truth == want_truth and macs == 2 and compares == 2
                and chip.attestation_valid(rec) == want_truth)
        rows.append((name, truth, macs, compares))
        all_ok = all_ok and good
    report("T-CWORK-01", "Constant-work verification: 2 MACs and 2 compares in all six attestation states; truth values unchanged",
           all_ok, f"states={rows}")


def t_figures_audit():
    """V0.6 unreproduced figures audit (spec 43): the published tick
    model measured in the golden model gives all-to-all ticks
    56/28/14/7 and peak queues per-cell 1, per-session 1, aggregate
    equal to the lane count; a stated family of 133 alternative tick
    rules contains no rule producing v0.6's 56/29/17/13 (closest
    total distance 5) and no staged variant produces its peak
    queues 32/32/27/26; the published pipeline listing measures
    7 instructions / 7 ticks while two mutually incompatible
    accounts fit v0.6's 30/37 exactly. The figures are retired,
    not reproduced (FIGURES-RESULTS.md)."""
    import figures_audit
    r = figures_audit.run()
    pub = r["published"]
    pub_ok = all(
        pub[p]["ticks"] == {1: 56, 2: 28, 4: 14, 8: 7}[p]
        and pub[p]["delivered"] == 56 and pub[p]["bytes"] == 224
        and pub[p]["peak_per_cell"] == 1
        and pub[p]["peak_per_session"] == 1
        and pub[p]["peak_aggregate"] == p
        for p in (1, 2, 4, 8))
    staged_peaks = [tuple(res[p][1] for p in (1, 2, 4, 8))
                    for res in r["staged"].values()]
    ok = (pub_ok
          and r["rules_tried"] == 133 and r["exact_matches"] == 0
          and r["closest"][0] == 5
          and (32, 32, 27, 26) not in staged_peaks
          and r["pipeline"]["instructions"] == 7
          and r["pipeline"]["ticks"] == 7
          and r["pipeline"]["final"] == 19
          and r["pipeline_fits_ok"])
    report("T-FIG-01", "V0.6 figures audit: published model measured; 133 alternative rules, 0 exact matches; pipeline totals underdetermined -- figures retired (spec 43)",
           ok, f"closest={r['closest']} staged={r['staged']}")


def t_persist_restart_restores():
    """Anti-rollback persistence (spec 27): a session revoked and an
    epoch advanced in one power cycle are still in force after a
    restart -- the new chip starts at the persisted epoch floor, and
    re-establishing the revoked identity yields an unauthorised
    record, while a fresh identity in the current epoch authorises."""
    with tempfile.TemporaryDirectory() as d:
        install = os.path.join(d, "install.json")
        load_or_create(install)
        store = StateStore(install)
        chip = Chip()
        ag = make_agreement(0, 1, job="J", epoch=1)
        rec = chip.open_session(ag)
        assert rec.authorised
        chip.schedule_revocation((0, 1))
        chip.tick()
        assert not rec.open
        chip.advance_epoch(3)
        store.save(chip.export_protected_state())
        mode = store.state_file_mode()
        # Restart: a brand-new chip imports the persisted state.
        chip2 = Chip()
        floor = chip2.import_protected_state(store.load())
        ag_old = make_agreement(0, 1, job="J", epoch=1)
        rec_old = chip2.open_session(ag_old)
        ag_new = make_agreement(0, 1, job="K", epoch=3)
        rec_new = chip2.open_session(ag_new)
        ok = (floor == 3 and chip2.epoch == 3 and mode == 0o600
              and rec_old is not None and not rec_old.authorised
              and chip2.send(make_request(ag_old), 1) is False
              and rec_new.authorised)
    report("T-PERSIST-01", "Anti-rollback persistence: restart restores the epoch floor and the revocation state",
           ok, f"floor={floor} state file mode={oct(mode) if mode else None}")


def t_persist_rollback_rejected():
    """Anti-rollback persistence: a state file whose floor is below
    the floor recorded in the install file is rejected on load, and
    a save from a stale chip (epoch below the stored floor) is
    refused and writes nothing."""
    import json as _json
    with tempfile.TemporaryDirectory() as d:
        install = os.path.join(d, "install.json")
        load_or_create(install)
        store = StateStore(install)
        chip = Chip()
        chip.advance_epoch(3)
        store.save(chip.export_protected_state())
        # Forge an older state file (floor rolled back to 1).
        forged = {"version": 1, "epoch_floor": 1, "revoked": []}
        with open(store.state_path, "w", encoding="utf-8") as fh:
            fh.write(_json.dumps(forged) + "\n")
        load_rejected = False
        try:
            store.load()
        except RollbackError:
            load_rejected = True
        # A save from a fresh, never-imported chip is also refused.
        stale = Chip()
        save_rejected = False
        try:
            store.save(stale.export_protected_state())
        except RollbackError:
            save_rejected = True
    ok = load_rejected and save_rejected
    report("T-PERSIST-02", "Anti-rollback persistence: rolled-back state file rejected on load; stale save refused",
           ok)


def t_persist_app_restart():
    """Anti-rollback persistence in the shipped application: an app
    that revokes a session and advances the epoch persists both; a
    second app instance on the same install starts at the persisted
    epoch, and its attempt to re-open the revoked identity produces
    an unauthorised record."""
    with tempfile.TemporaryDirectory() as d:
        install = os.path.join(d, "install.json")
        secrets1 = load_or_create(install)
        app1 = OctigardApp(secrets1, seed_devices=False,
                           state_store=StateStore(install))
        opened = app1.do_open({"src": 0, "dst": 1, "job": "J"})
        app1.do_revoke({"src": 0, "dst": 1})
        app1.do_tick({"n": 1})                    # revocation processed, persisted
        app1.do_epoch({"epoch": 2})               # persisted
        secrets2 = load_or_create(install)
        app2 = OctigardApp(secrets2, seed_devices=False,
                           state_store=StateStore(install))
        epoch_at_start = app2.chip.epoch
        # The revoked identity (epoch 1, job J) stays revoked across
        # the restart, even when the authority itself re-presents it.
        ag_old = make_agreement(0, 1, job="J", epoch=1)
        rec_old = app2.chip.open_session(
            ag_old, proof=app2._proof_for_open(ag_old))
        # The same pair and job in the new epoch is a new identity:
        # service is restored by the epoch advance, as specified.
        reopened = app2.do_open({"src": 2, "dst": 3, "job": "J"})
        ok = (opened.get("authorised") and epoch_at_start == 2
              and rec_old is not None and not rec_old.authorised
              and reopened.get("ok") and reopened.get("authorised"))
    report("T-PERSIST-03", "Anti-rollback persistence: the application carries epoch floor and revocations across restarts",
           ok, f"epoch at restart={epoch_at_start}")


def t_auth_open_gated():
    """Agreement authority (spec 26): with enforcement on, agreement
    creation without a proof, and with a wrong proof, is denied and
    logged and creates no record; with the authority's proof over
    the exact terms it succeeds. A proof over different terms (a
    larger quota) does not authorise the agreement presented."""
    chip, key = _auth_chip()
    ag = make_agreement(0, 1, quota=64)
    no_proof = chip.open_session(ag)
    wrong = chip.open_session(ag, proof=b"\x00" * 32)
    proof = authority_mac(key, "open", ag.epoch, repr(ag.job), ag.source,
                          ag.dest, ag.classification, ag.quota, ag.expiry)
    rec = chip.open_session(ag, proof=proof)
    other_terms = authority_mac(key, "open", ag.epoch, repr(ag.job),
                                ag.source, ag.dest, ag.classification,
                                4096, ag.expiry)
    chip2, _k2 = _auth_chip()
    mismatched = chip2.open_session(ag, proof=other_terms)
    ok = (no_proof is None and wrong is None and mismatched is None
          and rec is not None and rec.authorised
          and (0, 1) not in chip2.sessions
          and len(chip.authority_denials) == 2
          and len(chip2.authority_denials) == 1
          and chip.send(make_request(ag), 0x31))
    report("T-AUTH-01", "Agreement authority: agreement creation requires the authority's proof over the exact terms; denials logged",
           ok, f"denials={len(chip.authority_denials)}")


def t_auth_epoch_gated():
    """Agreement authority: epoch advance without a valid proof is
    denied and logged, the epoch does not move, and sessions are not
    closed; with the proof it advances and closes prior sessions."""
    chip, key = _auth_chip()
    ag = make_agreement(0, 1)
    proof = authority_mac(key, "open", ag.epoch, repr(ag.job), ag.source,
                          ag.dest, ag.classification, ag.quota, ag.expiry)
    rec = chip.open_session(ag, proof=proof)
    denied = chip.advance_epoch(2) is False and chip.epoch == 1 and rec.open
    denied_wrong = chip.advance_epoch(2, proof=b"\x01" * 32) is False
    done = chip.advance_epoch(2, proof=authority_mac(key, "epoch", 2))
    ok = (denied and denied_wrong and done and chip.epoch == 2
          and not rec.open and len(chip.authority_denials) == 2)
    report("T-AUTH-02", "Agreement authority: epoch advance requires the authority's proof; denials logged, state unmoved",
           ok)


def t_auth_quota_gated():
    """Agreement authority: a quota change without a proof is denied;
    with the proof it applies, re-issues the attestations over the
    new record (counter increments), and the session delivers up to
    the new quota. A quota below the bytes already used is refused
    even with a proof."""
    chip, key = _auth_chip()
    ag = make_agreement(0, 1, quota=8)
    proof = authority_mac(key, "open", ag.epoch, repr(ag.job), ag.source,
                          ag.dest, ag.classification, ag.quota, ag.expiry)
    rec = chip.open_session(ag, proof=proof)
    assert chip.send(make_request(ag, seq=0), 0x41)
    chip.run_until_idle()                          # 4 of 8 bytes used
    denied = chip.set_quota((0, 1), 64) is False and rec.agreement.quota == 8
    done = chip.set_quota((0, 1), 64,
                          proof=authority_mac(key, "quota", 0, 1, 64))
    grown = (done and rec.agreement.quota == 64 and rec.att_counter == 1
             and chip.attestation_valid(rec) and rec.authorised)
    below_used = chip.set_quota(
        (0, 1), 2, proof=authority_mac(key, "quota", 0, 1, 2)) is False
    ok = denied and grown and below_used and rec.agreement.quota == 64
    report("T-AUTH-03", "Agreement authority: quota setting requires the authority's proof and re-issues attestation; below-used refused",
           ok, f"counter={rec.att_counter} denials={len(chip.authority_denials)}")


def t_auth_reissue_gated():
    """Agreement authority: attestation re-issuance (an act that
    re-endorses a record) without a proof is denied and the counter
    does not move; with the proof bound to the next counter value it
    proceeds; a proof minted for counter 1 does not authorise the
    re-issuance to counter 2."""
    chip, key = _auth_chip()
    ag = make_agreement(0, 1)
    proof = authority_mac(key, "open", ag.epoch, repr(ag.job), ag.source,
                          ag.dest, ag.classification, ag.quota, ag.expiry)
    rec = chip.open_session(ag, proof=proof)
    denied = chip.reissue_attestations((0, 1)) is False \
        and rec.att_counter == 0
    p1 = authority_mac(key, "reissue", 0, 1, 1)
    first = chip.reissue_attestations((0, 1), proof=p1) \
        and rec.att_counter == 1
    replay = chip.reissue_attestations((0, 1), proof=p1) is False \
        and rec.att_counter == 1
    ok = denied and first and replay and len(chip.authority_denials) == 2
    report("T-AUTH-04", "Agreement authority: re-issuance requires a proof bound to the next counter; replayed proofs denied",
           ok)


def t_auth_app_enforced():
    """Agreement authority in the shipped application: the app's chip
    runs with enforcement on; the application's own opens and epoch
    advances (signed with the install's authority key) succeed, while
    a raw unauthenticated call on the same chip is denied and logged.
    A different install's authority key does not authorise this
    install's chip."""
    keys = {i: bytes([i + 7]) * 32 for i in range(8)}
    auth = bytes([99]) * 32
    secrets_obj = InstallSecrets(keys, "tok", "now", None, False,
                                 authority_key=auth)
    app = OctigardApp(secrets_obj, seed_devices=False)
    opened = app.do_open({"src": 0, "dst": 1, "quota": 64})
    raw = app.chip.open_session(make_agreement(2, 3))
    foreign = app.chip.open_session(
        make_agreement(2, 3),
        proof=authority_mac(bytes([5]) * 32, "open", 1, repr("J"), 2, 3,
                            1, 1 << 20, 10 ** 9))
    epoch = app.do_epoch({"epoch": 2})
    ok = (app.chip.require_authority and opened.get("ok")
          and opened.get("authorised") and raw is None and foreign is None
          and epoch.get("ok") and app.chip.epoch == 2
          and len(app.chip.authority_denials) == 2)
    report("T-AUTH-05", "Agreement authority: the application enforces it; its signed acts succeed, raw and foreign-key acts denied",
           ok)


def t_sec_install_migration():
    """Provisioning migration: a v1 install file (guard keys + token
    only) loads with its keys and token preserved exactly, gains a
    freshly generated authority key and an epoch floor of 1, and is
    rewritten at file version 2, still 0600."""
    import json as _json
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "install.json")
        keys = {i: bytes([i + 3]) * 32 for i in range(8)}
        v1 = {"version": 1, "created": "2026-12-15T00:00:00+00:00",
              "guard_keys": {str(i): keys[i].hex() for i in range(8)},
              "access_token": "v1-token"}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, (_json.dumps(v1) + "\n").encode("utf-8"))
        os.close(fd)
        s = load_or_create(path)
        with open(path, encoding="utf-8") as fh:
            on_disk = _json.load(fh)
        mode = stat.S_IMODE(os.stat(path).st_mode)
    ok = (not s.created_now and s.guard_keys == keys
          and s.access_token == "v1-token"
          and isinstance(s.authority_key, bytes)
          and len(s.authority_key) == 32 and s.epoch_floor == 1
          and on_disk["version"] == 2 and mode == 0o600)
    report("T-SEC-05", "Provisioning: v1 install files migrate to v2 (authority key added, secrets preserved, 0600 kept)",
           ok)


# ==========================================================================
# APPLICATION TESTS -- the device layer (T-DEV-*) and per-install
# provisioning / dashboard access control (T-SEC-*), added with the
# OCTIGARD software build. The device layer reuses the engine's
# session/agreement machinery; these tests exercise the behaviour
# rules through the device API only.
# ==========================================================================

from octigard_app.devices import DeviceNetwork
from octigard_app.provisioning import InstallSecrets, load_or_create
from octigard_app.server import OctigardApp, make_server


def _dev_net():
    chip = Chip()
    events = []
    net = DeviceNetwork(chip, event_sink=lambda k, d: events.append((k, d)))
    net.add_device("PHONE-1", "PHONE", 0)
    net.add_device("CAMERA-1", "CAMERA", 2)
    return chip, net, events


def t_dev_no_agreement_denied():
    chip, net, events = _dev_net()
    net.connect("PHONE-1")
    ok_send = net.send("PHONE-1", "CAMERA-1", 0x1)
    denied_logged = any(k == "DEVICE DENIED" and "no agreement" in d
                        for k, d in events)
    ok = ok_send is False and denied_logged and chip.packets_delivered == 0
    report("T-DEV-01", "Device: connected but no agreement in force -> send denied and logged", ok)


def t_dev_quota_midstream():
    chip, net, _events = _dev_net()
    net.connect("PHONE-1")
    net.open_agreement("PHONE-1", "CAMERA-1", quota=8)   # exactly 2 packets
    results = []
    for w in (0xA, 0xB, 0xC):
        results.append(net.send("PHONE-1", "CAMERA-1", w))
        chip.run_until_idle()
    ok = results == [True, True, False] and chip.packets_delivered == 2
    report("T-DEV-02", "Device: quota exhaustion stops the stream mid-stream (2 of 3 delivered)", ok)


def t_dev_expiry_midstream():
    chip, net, _events = _dev_net()
    net.connect("PHONE-1")
    net.open_agreement("PHONE-1", "CAMERA-1", ttl_req=1)  # tau_g = 1 tick
    admitted = net.send("PHONE-1", "CAMERA-1", 0xD)
    chip.tick()        # clock: R -> 0; expiry clears the in-flight packet
    after = net.send("PHONE-1", "CAMERA-1", 0xE)
    ok = (admitted and chip.packets_delivered == 0
          and chip.packets_cleared["expiry"] == 1 and after is False)
    report("T-DEV-03", "Device: agreement expiry stops the stream; in-flight packet cleared, never delivered", ok)


def t_dev_quell_hold_restore():
    chip, net, _events = _dev_net()
    net.connect("PHONE-1")
    net.connect("CAMERA-1")
    net.open_agreement("PHONE-1", "CAMERA-1")
    admitted = net.send("PHONE-1", "CAMERA-1", 0xF00D)
    net.quell_off("PHONE-1", "CAMERA-1")
    chip.tick()
    held = chip.held_packets() == 1 and chip.packets_delivered == 0
    net.quell_restore("PHONE-1", "CAMERA-1")
    chip.tick()
    net.sync_inboxes()
    inbox = net.get("CAMERA-1").inbox
    ok = (admitted and held and chip.packets_delivered == 1
          and len(inbox) == 1 and inbox[0]["word"] == 0xF00D)
    report("T-DEV-04", "Device: QUELL holds the packet without clearing it; restore delivers it", ok)


def t_dev_revocation():
    chip, net, _events = _dev_net()
    net.connect("PHONE-1")
    net.open_agreement("PHONE-1", "CAMERA-1")
    admitted = net.send("PHONE-1", "CAMERA-1", 0x5)
    net.revoke("PHONE-1", "CAMERA-1")
    chip.tick()
    after = net.send("PHONE-1", "CAMERA-1", 0x6)
    rec = chip.sessions.get((0, 2))
    ok = (admitted and chip.packets_delivered == 0
          and chip.packets_cleared["revocation"] == 1
          and rec is not None and not rec.open and after is False)
    report("T-DEV-05", "Device: revocation stops the device immediately; in-flight cleared; later sends denied", ok)


def t_dev_epoch_closes():
    chip, net, _events = _dev_net()
    net.connect("PHONE-1")
    net.open_agreement("PHONE-1", "CAMERA-1")
    admitted = net.send("PHONE-1", "CAMERA-1", 0x7)
    chip.advance_epoch(2)
    denied = net.send("PHONE-1", "CAMERA-1", 0x8) is False
    net.open_agreement("PHONE-1", "CAMERA-1")       # new epoch, new agreement
    resumed = net.send("PHONE-1", "CAMERA-1", 0x9)
    chip.run_until_idle()
    ok = (admitted and chip.packets_cleared["epoch"] == 1 and denied
          and resumed and chip.packets_delivered == 1
          and chip.received[2].get(0) == 0x9)
    report("T-DEV-06", "Device: epoch advance closes the device's sessions; a new-epoch agreement resumes delivery", ok)


def t_dev_device_to_device():
    chip, net, _events = _dev_net()
    net.connect("PHONE-1")
    net.connect("CAMERA-1")
    net.open_agreement("PHONE-1", "CAMERA-1")
    ok_send = net.send("PHONE-1", "CAMERA-1", 0xBEEF)
    chip.run_until_idle()
    net.sync_inboxes()
    inbox = net.get("CAMERA-1").inbox
    ok = (ok_send and chip.received[2].get(0) == 0xBEEF
          and len(inbox) == 1 and inbox[0]["word"] == 0xBEEF
          and inbox[0]["from_cell"] == 0)
    report("T-DEV-07", "Device: device-to-device delivery lands in the target device's inbox", ok)


def t_dev_lifecycle():
    chip, net, events = _dev_net()
    # disconnected: denied even before any agreement question arises
    d0 = net.send("PHONE-1", "CAMERA-1", 0x1) is False
    net.connect("PHONE-1")
    # connected, no agreement: denied (connectivity is not authorization)
    d1 = net.send("PHONE-1", "CAMERA-1", 0x1) is False
    net.open_agreement("PHONE-1", "CAMERA-1")
    net.disconnect("PHONE-1")
    # disconnected with a live agreement: denied
    d2 = net.send("PHONE-1", "CAMERA-1", 0x1) is False
    net.connect("PHONE-1")
    # reconnected, agreement still live: delivery resumes
    ok_send = net.send("PHONE-1", "CAMERA-1", 0x2)
    chip.run_until_idle()
    logged = (any(k == "DEVICE CONNECT" for k, _ in events)
              and any(k == "DEVICE DISCONNECT" for k, _ in events)
              and any(k == "DEVICE DENIED" for k, _ in events))
    ok = (d0 and d1 and d2 and ok_send and logged
          and chip.packets_delivered == 1 and chip.received[2].get(0) == 0x2)
    report("T-DEV-08", "Device lifecycle: connect w/o agreement denied; disconnect denied; reconnect + agreement delivers", ok)


def t_sec_keys_differ_across_installs():
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        s1 = load_or_create(os.path.join(d1, "install.json"))
        s2 = load_or_create(os.path.join(d2, "install.json"))
    ok = (s1.created_now and s2.created_now
          and all(s1.guard_keys[i] != s2.guard_keys[i] for i in range(8))
          and s1.access_token != s2.access_token)
    report("T-SEC-01", "Provisioning: two fresh installs generate different guard keys and tokens", ok)


def t_sec_key_file_permissions():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "install.json")
        load_or_create(path)
        mode = stat.S_IMODE(os.stat(path).st_mode)
    ok = mode == 0o600
    report("T-SEC-02", "Provisioning: the install file is created with 0600 permissions", ok,
           f"mode={oct(mode)}")


def t_sec_keys_persist_per_install():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "install.json")
        s1 = load_or_create(path)
        s2 = load_or_create(path)
    ok = (s1.created_now and not s2.created_now
          and s1.guard_keys == s2.guard_keys
          and s1.access_token == s2.access_token)
    report("T-SEC-03", "Provisioning: an existing install reloads its own keys and token", ok)


def t_sec_control_endpoints_require_token():
    keys = {i: bytes([i + 1]) * 32 for i in range(8)}
    secrets_obj = InstallSecrets(keys, "test-token-123", "now", None, False)
    app = OctigardApp(secrets_obj, seed_devices=False)
    server = make_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        def post(path, token=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            headers = {"Content-Type": "application/json"}
            if token is not None:
                headers["X-Octigard-Token"] = token
            conn.request("POST", path, json.dumps({"n": 1}), headers)
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            return resp.status, body

        no_token, _ = post("/api/tick")
        wrong_token, _ = post("/api/tick", "wrong")
        good_token, _ = post("/api/tick", "test-token-123")
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/state")
        resp = conn.getresponse()
        state_body = resp.read().decode("utf-8")
        state_status = resp.status
        conn.close()
        leaks = ("test-token-123" in state_body
                 or any(k.hex() in state_body for k in keys.values()))
        ok = (no_token == 403 and wrong_token == 403 and good_token == 200
              and state_status == 200 and not leaks)
        report("T-SEC-04", "Dashboard: control endpoints reject missing/wrong token; state leaks no token or key material", ok)
    finally:
        server.shutdown()
        server.server_close()


# ==========================================================================
# RED-TEAM PASS 1 (2026-12-15) -- regression tests for the confirmed
# findings. Each test is the attack, re-run against the patched code:
# it must now fail. Full record: ~/workspace/octigard/RED-TEAM-LOG.md.
# ==========================================================================

def t_rt_nbytes_lie_refused():
    """RT C2/C3: a request declaring a size other than the packet's
    fixed 4 bytes is refused by send, so a packet can never move on
    quota it did not account for (zero-size) or inflate the account
    (negative size)."""
    chip = Chip()
    ag = make_agreement(0, 1, quota=4)      # room for exactly one packet
    rec = chip.open_session(ag)
    zero = make_request(ag, seq=0, tick=0); zero.nbytes = 0
    neg = make_request(ag, seq=0, tick=0); neg.nbytes = -400
    big = make_request(ag, seq=0, tick=0); big.nbytes = 8192
    refused = (chip.send(zero, 1) is False and chip.send(neg, 1) is False
               and chip.send(big, 1) is False)
    honest = chip.send(make_request(ag, seq=0, tick=0), 1)
    chip.tick()
    second = chip.send(make_request(ag, seq=1, tick=chip.tick_count), 2)
    ok = (refused and honest and chip.packets_delivered == 1
          and rec.quota_used == WORD_BYTES and second is False
          and chip.quota_invariant_held)
    report("T-RT-01", "Red team: zero/negative/oversized declared size refused; quota charged exactly the packet size",
           ok, f"delivered={chip.packets_delivered} quota_used={rec.quota_used}")


def t_rt_open_on_open_refused():
    """RT C4/C5: opening a session on a pair whose record is open is
    refused; the live record (quota account, in-flight packet)
    stands, and packet conservation (section 29, P5) holds."""
    chip = Chip()
    ag = make_agreement(0, 1, quota=8)
    rec = chip.open_session(ag)
    chip.send(make_request(ag, seq=0, tick=0), 0xA)
    again = chip.open_session(make_agreement(0, 1, quota=8))
    same = chip.sessions[(0, 1)] is rec and rec.quota_used == 4
    chip.tick()
    held = chip.held_packets()
    cleared = sum(chip.packets_cleared.values())
    conserved = (chip.packets_admitted
                 == chip.packets_delivered + held + cleared)
    ok = (again is None and same and chip.packets_delivered == 1
          and conserved)
    report("T-RT-02", "Red team: open on an open pair refused; live record and conservation stand",
           ok, f"again={again} delivered={chip.packets_delivered} "
               f"admitted={chip.packets_admitted} held={held} cleared={cleared}")


def t_rt_device_reopen_keeps_record():
    """RT C6: the device layer's re-open of a live pair returns the
    existing record; the quota account is not reset."""
    chip = Chip()
    net = DeviceNetwork(chip)
    net.add_device("PHONE-1", "PHONE", 0)
    net.connect("PHONE-1")
    r1 = net.open_agreement("PHONE-1", 1, quota=8)
    for w in (1, 2):
        net.send("PHONE-1", 1, w)
        chip.tick()
    r2 = net.open_agreement("PHONE-1", 1, quota=8)
    third = net.send("PHONE-1", 1, 3)
    ok = (r2 is r1 and r1.quota_used == 8 and third is False
          and chip.packets_delivered == 2)
    report("T-RT-03", "Red team: device-layer re-open keeps the live record; quota not reset",
           ok, f"same record={r2 is r1} delivered={chip.packets_delivered}")


def t_rt_revocation_rollback_resisted():
    """RT F2: a state file restored with the same epoch floor but an
    emptied revocation set no longer drops the revocation -- the
    install file's committed set is unioned back in on load, and the
    revoked identity still establishes unauthorised."""
    import json as _json
    with tempfile.TemporaryDirectory() as d:
        install = os.path.join(d, "install.json")
        load_or_create(install)
        store = StateStore(install)
        store.save({"epoch_floor": 3, "revoked": [[0, 1, 3, "'J'"]]})
        data = _json.loads(store.state_path.read_text())
        data["revoked"] = []
        store.state_path.write_text(_json.dumps(data))
        loaded = store.load()
        chip = Chip()
        chip.import_protected_state(loaded)
        rec = chip.open_session(make_agreement(0, 1, job="J", epoch=3))
    ok = (loaded["revoked"] == [[0, 1, 3, "'J'"]]
          and rec is not None and not rec.authorised)
    report("T-RT-04", "Red team: revocation-set rollback via a restored state file is resisted",
           ok, f"loaded revoked={loaded['revoked']} "
               f"re-established authorised={rec.authorised if rec else None}")


def t_rt_key_validation():
    """RT B5/F9: the model refuses a non-32-byte authority or guard
    key (an empty authority key would make every proof publicly
    computable), and provisioning refuses an install file whose
    access token is not a string."""
    import json as _json
    raised = []
    for build in (lambda: Chip(authority_key=b""),
                  lambda: Chip(authority_key=b"short"),
                  lambda: Chip(guard_keys={i: b"x" * 8
                                           for i in range(8)})):
        try:
            build()
            raised.append(False)
        except ValueError:
            raised.append(True)
    token_rejected = False
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "install.json")
        load_or_create(path)
        data = _json.loads(open(path).read())
        data["access_token"] = 12345
        with open(path, "w") as fh:
            fh.write(_json.dumps(data))
        try:
            load_or_create(path)
        except ValueError:
            token_rejected = True
    ok = all(raised) and token_rejected
    report("T-RT-05", "Red team: short/empty keys and malformed install tokens refused at construction/load",
           ok, f"key refusals={raised} token refused={token_rejected}")


# ==========================================================================
# RED-TEAM PASS 2 (2026-12-16) -- regression tests for the confirmed
# findings. Each test is the attack, re-run against the patched code:
# it must now fail. Full record: ~/workspace/octigard/RED-TEAM-LOG.md.
# ==========================================================================

def t_rt_reissue_no_resurrection():
    """RT-06: re-issuance (and a quota change, which re-issues) must
    recompute authorisation on the establishment terms -- LV AND LC
    AND the section 27 persisted-revocation set. Pre-patch,
    _do_reissue checked LV only: a persisted-revoked identity, a
    self-pair (LC G failure) and a destination-fault record (LC S
    failure), all established unauthorised, were re-authorised by
    reissue_attestations / set_quota and DELIVERED."""
    outcomes = []

    # (a) persisted revocation (spec section 27), via reissue
    chip = Chip()
    chip.import_protected_state(
        {"epoch_floor": 1, "revoked": [[0, 1, 1, repr("J")]]})
    ag = make_agreement(0, 1, quota=4096, job="J", epoch=1)
    rec = chip.open_session(ag)
    reissued = chip.reissue_attestations((0, 1))
    sent = chip.send(make_request(ag, seq=rec.next_seq,
                                  tick=chip.tick_count), 0x21)
    chip.tick()
    outcomes.append(not rec.authorised and reissued is False
                    and not sent and chip.packets_delivered == 0)

    # (b) persisted revocation, via set_quota (which re-issues)
    chip = Chip()
    chip.import_protected_state(
        {"epoch_floor": 1, "revoked": [[0, 1, 1, repr("J")]]})
    ag = make_agreement(0, 1, quota=4096, job="J", epoch=1)
    rec = chip.open_session(ag)
    quota_done = chip.set_quota((0, 1), 8192)
    sent = chip.send(make_request(ag, seq=rec.next_seq,
                                  tick=chip.tick_count), 0x22)
    chip.tick()
    outcomes.append(not rec.authorised and quota_done is False
                    and not sent and chip.packets_delivered == 0)

    # (c) self-pair: LC's G term failed at establishment
    chip = Chip()
    ag = make_agreement(0, 0, quota=4096, job="J", epoch=1)
    rec = chip.open_session(ag)
    reissued = chip.reissue_attestations((0, 0))
    sent = chip.send(make_request(ag, seq=rec.next_seq,
                                  tick=chip.tick_count), 0x23)
    chip.tick()
    outcomes.append(not rec.authorised and reissued is False
                    and not sent and chip.packets_delivered == 0)

    # (d) destination fault: LC's S term failed at establishment
    chip = Chip()
    ag = make_agreement(0, 1, quota=4096, job="J", epoch=1)
    rec = chip.open_session(ag, dst_fault=True)
    reissued = chip.reissue_attestations((0, 1))
    sent = chip.send(make_request(ag, seq=rec.next_seq,
                                  tick=chip.tick_count), 0x24)
    chip.tick()
    outcomes.append(not rec.authorised and reissued is False
                    and not sent and chip.packets_delivered == 0)

    # (e) sanity: a record authorised at establishment still
    # re-issues and delivers (the patch must not break re-issuance)
    chip = Chip()
    ag = make_agreement(0, 1, quota=4096, job="J", epoch=1)
    rec = chip.open_session(ag)
    reissued = chip.reissue_attestations((0, 1))
    sent = chip.send(make_request(ag, seq=rec.next_seq,
                                  tick=chip.tick_count), 0x25)
    chip.tick()
    outcomes.append(rec.authorised and reissued is True and sent
                    and chip.packets_delivered == 1)

    ok = all(outcomes)
    report("T-RT-06", "Red team: re-issuance / quota change cannot resurrect a record unauthorised at establishment (persisted revocation, self-pair, destination fault)",
           ok, f"vectors resisted={outcomes}")


def t_rt_nonascii_token_rejected():
    """RT-07: a control request whose token header carries a
    non-ASCII character must get a 403 response. Pre-patch,
    hmac.compare_digest on str raised TypeError outside the
    handler's error path and the connection was dropped with no
    response at all."""
    keys = {i: bytes([i + 1]) * 32 for i in range(8)}
    secrets_obj = InstallSecrets(keys, "test-token-123", "now", None, False)
    app = OctigardApp(secrets_obj, seed_devices=False)
    server = make_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        def post(token):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("POST", "/api/tick", json.dumps({"n": 1}),
                             {"Content-Type": "application/json",
                              "X-Octigard-Token": token})
                resp = conn.getresponse()
                resp.read()
                return resp.status
            finally:
                conn.close()

        status = None
        try:
            status = post("tok\xe9n")
        except Exception:
            status = None     # connection dropped without a response
        alive = post("test-token-123")
        ok = status == 403 and alive == 200
        report("T-RT-07", "Red team: non-ASCII token header is rejected with 403, connection answered, server alive",
               ok, f"non-ascii token status={status} valid token status={alive}")
    finally:
        server.shutdown()
        server.server_close()


def t_rt_guard_key_set_complete():
    """RT-08: the model refuses a guard-key provisioning that does
    not cover exactly the eight cells. Pre-patch, a partial set was
    accepted at construction and the first establishment on an
    unprovisioned cell raised KeyError instead of the chip failing
    closed at construction (provisioning._read already requires
    the full set; the model did not)."""
    refused = []
    for keys in ({0: b"k" * 32},
                 {i: b"k" * 32 for i in range(7)},
                 {i: b"k" * 32 for i in range(9)}):
        try:
            Chip(guard_keys=keys)
            refused.append(False)
        except ValueError:
            refused.append(True)
    ok = all(refused)
    report("T-RT-08", "Red team: incomplete or over-complete guard-key provisioning refused at construction",
           ok, f"refusals={refused}")


def t_rt_negative_quota():
    """RT-09 (external test, Grok Test Set 2, 2026-12-17): an
    agreement carrying a negative authorised quota established
    authorised pre-patch; every admission then failed arithmetically
    (fail-closed, nothing delivered), but the record itself reported
    authorised. Post-patch the record establishes unauthorised, the
    same disposition as every other invalid establishment."""
    chip = Chip()
    ag = make_agreement(0, 1, quota=-1, job="J", epoch=chip.epoch)
    rec = chip.open_session(ag)
    sent = chip.send(make_request(ag), 7)
    chip.run_until_idle()
    ok = (rec is not None and not rec.authorised and not sent
          and chip.packets_delivered == 0)
    report("T-RT-09", "External test: negative-quota agreement establishes unauthorised, nothing admitted or delivered",
           ok, f"authorised={rec.authorised if rec is not None else None} "
               f"sent={sent} delivered={chip.packets_delivered}")


def t_rt_revocation_entry_validation():
    """RT-10 (red-team pass 3, 2026-12-17): revocation identities in
    the protected-state files and at the model's import boundary
    were checked for length only (install file) or not at all
    (state file, Chip.import_protected_state). A hand-edited entry
    with a string source cell loaded cleanly and then never matched
    the integer-keyed identity check, so the revocation silently
    stopped binding -- the identity established authorised. The
    RT-05 rule (malformed install data fails closed at load) now
    covers revocation entries at all three layers: every entry must
    be (int, int, int, str), bools excluded, or the load/import
    raises ValueError. A well-formed entry still loads and binds."""
    import json as _json
    from pathlib import Path
    refusals = []

    def refused(fn):
        try:
            fn()
            return False
        except ValueError:
            return True
        except Exception:
            return False

    with tempfile.TemporaryDirectory() as d:
        install = os.path.join(d, "install.json")
        load_or_create(install)
        store = StateStore(install)
        store.save({"epoch_floor": 3, "revoked": [[0, 1, 3, "'J'"]]})
        good_state = store.state_path.read_text()
        good_install = Path(install).read_text()

        # (a) install file: string-typed source cell in an entry
        data = _json.loads(good_install)
        data["revoked"] = [["0", 1, 3, "'J'"]]
        Path(install).write_text(_json.dumps(data))
        refusals.append(refused(lambda: load_or_create(install)))
        Path(install).write_text(good_install)

        # (b) state file: entry of the wrong length
        data = _json.loads(good_state)
        data["revoked"] = [[0, 1]]
        store.state_path.write_text(_json.dumps(data))
        refusals.append(refused(lambda: store.load()))

        # (c) state file: entry given as a bare string
        data = _json.loads(good_state)
        data["revoked"] = ["abcd"]
        store.state_path.write_text(_json.dumps(data))
        refusals.append(refused(lambda: store.load()))

        # (d) state file: top level is not an object
        store.state_path.write_text(_json.dumps([1, 2, 3]))
        refusals.append(refused(lambda: store.load()))
        store.state_path.write_text(good_state)

        # (e) model import: malformed entries refused there too
        chip = Chip()
        refusals.append(refused(
            lambda: chip.import_protected_state(
                {"epoch_floor": 1, "revoked": [[0, 1]]})))
        refusals.append(refused(
            lambda: chip.import_protected_state(
                {"epoch_floor": 1, "revoked": ["abcd"]})))
        refusals.append(refused(
            lambda: chip.import_protected_state(
                {"epoch_floor": 1, "revoked": [[True, 1, 1, "'J'"]]})))

        # sanity: the well-formed state still loads, and its
        # revocation still binds at establishment
        loaded = store.load()
        chip2 = Chip()
        chip2.import_protected_state(loaded)
        rec = chip2.open_session(make_agreement(0, 1, job="J", epoch=3))
        binds = rec is not None and not rec.authorised
    ok = all(refusals) and binds
    report("T-RT-10", "Red team: malformed revocation entries refused at load/import; well-formed entries still bind",
           ok, f"refusals={refusals} well-formed binds={binds}")


def t_rt_inbox_word_attribution():
    """RT-11 (red-team pass 4, 2026-12-18): DeviceNetwork.sync_inboxes
    read the delivered word from the destination memory's received
    record, which holds only the LATEST word per source cell. When
    two deliveries from the same pair landed before a sync, every
    inbox entry from that pair was stamped with the latest word --
    the entry for seq 0 reported a word that was never delivered
    under seq 0. The engine delivered both words correctly (delivery
    log and received record exact); the device layer's per-delivery
    telemetry fabricated the earlier word. The chip now records the
    word of each delivery beside the delivery log, and the inbox is
    built from that record."""
    chip = Chip()
    net = DeviceNetwork(chip)
    net.add_device("PHONE-1", "PHONE", 0)
    net.add_device("CAMERA-1", "CAMERA", 2)
    net.connect("PHONE-1")
    net.connect("CAMERA-1")
    net.open_agreement("PHONE-1", "CAMERA-1")
    net.send("PHONE-1", "CAMERA-1", 0x1111)
    chip.tick()
    net.send("PHONE-1", "CAMERA-1", 0x2222)
    chip.tick()
    net.sync_inboxes()          # one sync, after both deliveries
    inbox = net.get("CAMERA-1").inbox
    ok = (chip.packets_delivered == 2 and len(inbox) == 2
          and inbox[0]["seq"] == 0 and inbox[0]["word"] == 0x1111
          and inbox[1]["seq"] == 1 and inbox[1]["word"] == 0x2222)
    report("T-RT-11", "Red team: device inbox stamps each delivery with its own word, even on a deferred sync",
           ok, f"inbox={inbox}")


def t_rt_memory_physical_bound():
    """RT-13 (red-team pass 6, 2026-12-20): Memory._authorised checked
    a region's interval only, never the physical memory size, and
    Memory.write used an unbounded slice assignment. A region defined
    past MEM_BYTES (or from a negative start) therefore authorised
    accesses outside the 256-byte memory: the write silently GREW the
    bytearray and the word landed at the append point, readable at a
    different address than the one addressed -- silent corruption and
    cross-address aliasing through the sanctioned compute path. The
    physical bound now gates every access: an address outside
    [0, MEM_BYTES) fails closed whatever the region table claims,
    and the memory never changes size."""
    from octigard import MEM_BYTES
    ok = True
    # Region claiming far more than the physical memory.
    mem = Memory(0)
    mem.add_region("J", 0, 4096, 1)
    ok &= mem.write(None, 1000, 0xDEADBEEF, "J", "J") is False
    ok &= len(mem.data) == MEM_BYTES
    ok &= mem.read(None, 1000, "J", "J") is None
    ok &= mem.read(None, 256, "J", "J") is None   # no aliased word
    # Region straddling the top of memory: the in-bounds word works,
    # the word starting at MEM_BYTES does not.
    mem2 = Memory(0)
    mem2.add_region("J", 252, 8, 1)
    ok &= mem2.write(None, 252, 0xAA, "J", "J") is True
    ok &= mem2.read(None, 252, "J", "J") == 0xAA
    ok &= mem2.write(None, 256, 0xBB, "J", "J") is False
    ok &= len(mem2.data) == MEM_BYTES
    # Negative-start region cannot authorise a negative address.
    mem3 = Memory(0)
    mem3.add_region("J", -64, 128, 1)
    ok &= mem3.write(None, -4, 0x99, "J", "J") is False
    ok &= len(mem3.data) == MEM_BYTES
    # The driven compute path: a STORE to an out-of-physical address
    # under a bound job and an oversized region executes nothing.
    chip = Chip()
    chip.memories[0].add_region("J", 0, 4096, 1)
    chip.bind_job(0, "J")
    chip.drive(0, ("MOVI", 1, 1000))
    chip.drive(0, ("MOVI", 2, 0x1234))
    chip.drive(0, ("STORE", 2, 1))
    chip.tick()
    ok &= len(chip.memories[0].data) == MEM_BYTES
    ok &= chip.cpus[0].instructions_executed == 2   # MOVIs only
    report("T-RT-13", "Red team: memory accesses are bounded by the physical memory size; an oversized or negative region cannot grow or alias it",
           ok, f"MEM_BYTES={MEM_BYTES} sizes={[len(m.data) for m in (mem, mem2, mem3)]}")


def t_rt_inbox_bounded():
    """RT-14 (red-team pass 7, 2026-12-21): a device's inbox grew
    without bound -- every delivery ever observed was retained and
    folded in full into every dashboard snapshot (Device.status),
    so snapshot size and server work per snapshot grew linearly
    with total deliveries over a run (pre-patch: 2,000 deliveries
    -> a 2,000-entry inbox and a 115,072-byte status payload for
    one device), while the application's event log is capped at
    400 and the snapshot's delivery log is sliced to 16. The inbox
    now retains the most recent INBOX_LIMIT entries; the total
    deliveries observed are counted in full, separately."""
    from octigard_app.devices import DeviceNetwork, INBOX_LIMIT
    chip = Chip()
    net = DeviceNetwork(chip)
    net.add_device("PHONE-1", "PHONE", 0)
    net.add_device("CAMERA-1", "CAMERA", 2)
    net.connect("PHONE-1")
    net.connect("CAMERA-1")
    rec = net.open_agreement("PHONE-1", 2, quota=1 << 20)
    n = INBOX_LIMIT + 50
    sent = 0
    for i in range(n):
        if net.send("PHONE-1", 2, i):
            sent += 1
        chip.tick()
    net.sync_inboxes()
    dev = net.get("CAMERA-1")
    st = dev.status()
    ok = (rec is not None and rec.authorised and sent == n
          and chip.packets_delivered == n
          and len(dev.inbox) == INBOX_LIMIT
          and st["delivered_to_device"] == n
          and dev.inbox[0]["seq"] == n - INBOX_LIMIT
          and dev.inbox[-1]["seq"] == n - 1
          and dev.inbox[-1]["word"] == n - 1)
    report("T-RT-14", "Red team: device inbox is bounded; total deliveries observed are counted in full",
           ok, f"deliveries={n} retained={len(dev.inbox)} total={st['delivered_to_device']}")


def t_rt_fetch_program_validation():
    """RT-15 (red-team pass 8, 2026-12-22): Chip.load_program
    validated only an instruction's opcode name. Malformed fetched
    instructions loaded cleanly and then raised IndexError /
    TypeError out of Chip.tick's fetch phase -- the tick crashed,
    no fault was counted, the CPU never halted, and every later
    tick crashed the same way (pre-patch: ("MOVI", 1), ("BRA",),
    ("ADD", 0, 1) and nine more shapes). A negative register index
    was worse: ("MOVI", -1, 0xAB) silently wrote register 7. The
    cell argument was likewise unvalidated: load_program(-1, ...)
    loaded a program that could never fetch and reset cell 7's
    program counter and halt flag (cpus[-1]). load_program now
    refuses, with ValueError and nothing loaded: a cell that is
    not an integer in range, any instruction of the wrong arity,
    any register operand that is not an integer in 0..7, and a
    non-integer MOVI value. Branch targets keep their section 39
    fetch-time semantics (an out-of-range target loads, then
    halts fail-closed with a fault counted -- T-FETCH-02)."""
    bad_programs = [
        [("MOVI", 1)], [("MOVI",)], [("BRA",)], [("BZ", 0)],
        [("ADD", 0, 1)], [("LOAD", 0)], [("HALT", 99)],
        [("MOVI", 99, 7)], [("MOVI", -1, 0xAB)],
        [("MOVI", "r1", 7)], [("MOVI", True, 7)],
        [("MOVI", 1, "x")], [("BZ", 99, 0)],
        [("MOVI", 1, 4), ("STORE", 99, 1)],
    ]
    refusals = []
    for prog in bad_programs:
        chip = Chip()
        chip.bind_job(0, "J")
        try:
            chip.load_program(0, prog, "J")
            refusals.append(False)
        except ValueError:
            refusals.append(not chip.cell_programs)
        # A refused program must leave tick() intact.
        chip.tick()
    bad_cells = []
    for cell in (-1, 8, 99, "0", 1.5, True):
        chip = Chip()
        chip.cpus[7].halted = True
        try:
            chip.load_program(cell, [("HALT",)], "J")
            bad_cells.append(False)
        except ValueError:
            bad_cells.append(not chip.cell_programs
                             and chip.cpus[7].halted)
    # Sanity: a valid program still loads and runs, and an
    # out-of-range branch target still loads and halts at fetch.
    chip = Chip()
    chip.bind_job(0, "J")
    chip.load_program(0, [("MOVI", 0, 5), ("HALT",)], "J")
    chip.tick()
    ran = chip.cpus[0].reg[0] == 5
    chip2 = Chip()
    chip2.bind_job(0, "J")
    chip2.load_program(0, [("BRA", 99), ("HALT",)], "J")
    chip2.tick()
    branch_fault = (chip2.cpus[0].halted and chip2.fetch_faults[0] == 1)
    ok = all(refusals) and all(bad_cells) and ran and branch_fault
    report("T-RT-15", "Red team: fetched-program validation -- malformed instructions and cells refused at load; tick never crashes",
           ok, f"program refusals={refusals} cell refusals={bad_cells} "
               f"valid ran={ran} branch fault preserved={branch_fault}")


def t_rt_drive_cell_validation():
    """Red-team pass 9 (RT-16): Chip.drive never validated its cell
    argument. Cells 99 / "1" / 1.5 raised IndexError / TypeError
    inside tick's compute phase (pass 6, informational), but a
    NEGATIVE cell did not raise at all: drive(-1, ("MOVI", 0, 0xAB))
    silently executed on cell 7 (Python negative indexing of the
    CPU list) and wrote register 7's file, and drive(True, ...)
    executed on cell 1 -- a driven instruction landed on a cell the
    caller never named, including under another pair's session key.
    drive now refuses, with ValueError at presentation time and
    nothing queued: any cell that is not an integer (bools
    excluded) in 0..7. Valid driven instructions are unchanged."""
    refusals = []
    for cell in (-1, -7, 8, 99, "1", 1.5, True, None):
        chip = Chip()
        try:
            chip.drive(cell, ("MOVI", 0, 0xAB))
            refusals.append(False)
        except ValueError:
            refusals.append(not chip._pending_compute)
        chip.tick()  # a refused drive must leave tick() intact
        refusals[-1] = refusals[-1] and all(
            chip.cpus[i].reg[0] == 0 for i in range(8))
    # queue_compute (the kept alias) goes through the same gate.
    chip = Chip()
    try:
        chip.queue_compute(-1, ("MOVI", 0, 0xAB))
        alias_refused = False
    except ValueError:
        alias_refused = not chip._pending_compute
    chip.tick()
    alias_clean = all(chip.cpus[i].reg[0] == 0 for i in range(8))
    # Sanity: a valid driven instruction still executes on its cell.
    chip = Chip()
    chip.drive(7, ("MOVI", 0, 0xAB))
    chip.tick()
    ran = chip.cpus[7].reg[0] == 0xAB
    ok = all(refusals) and alias_refused and alias_clean and ran
    report("T-RT-16", "Red team: driven-instruction cell validation -- negative/bool/out-of-range cells refused at drive time; no wrong-cell execution",
           ok, f"refusals={refusals} alias refused={alias_refused} "
               f"alias clean={alias_clean} valid ran={ran}")


def t_rt_cdc_payload_snapshot():
    """Red-team pass 10 (RT-17): the section 41 CDC posts stored the
    payload by reference. A poster that mutated or reused its buffer
    between post and crossing silently rewrote an accepted message:
    a dict posted as {'v': 1} and then set to {'v': 2} was delivered
    as {'v': 2} under sequence 0, and two posts of one reused buffer
    delivered the second content twice -- section 41 states an
    accepted message is never overwritten. The posts now snapshot
    the payload at post time (a synchroniser FIFO copies its input);
    later mutation of the poster's object changes nothing in
    flight or delivered, in either direction."""
    chip = Chip()
    buf = {"v": 1}
    seq_a = chip.cdc_post_host(buf)
    buf["v"] = 2
    seq_b = chip.cdc_post_host(buf)
    chip.tick()
    chip.tick()
    h2c = (seq_a == 0 and seq_b == 1
           and chip.cdc_core_inbox[0][1] == {"v": 1}
           and chip.cdc_core_inbox[1][1] == {"v": 2}
           and chip.cdc_core_inbox[0][1] is not buf
           and chip.cdc_core_inbox[0][1] is not chip.cdc_core_inbox[1][1])
    buf["v"] = 3  # mutation after delivery changes nothing delivered
    h2c = h2c and chip.cdc_core_inbox[0][1] == {"v": 1}
    chip2 = Chip()
    lst = [1]
    chip2.cdc_post_core(lst)
    lst.append(99)
    chip2.host_tick(2)
    c2h = chip2.cdc_host_inbox == [(0, [1], 2)]
    chip3 = Chip()
    chip3.cdc_post_host("PLAIN")
    chip3.tick()
    chip3.tick()
    plain = chip3.cdc_core_inbox == [(0, "PLAIN", 2)]
    ok = h2c and c2h and plain
    report("T-RT-17", "Red team: CDC payload is snapshotted at post time -- a reused/mutated buffer cannot rewrite an accepted crossing message",
           ok, f"h2c={h2c} c2h={c2h} plain={plain} inbox={chip.cdc_core_inbox}")


def t_rt_cell_identity_aliasing():
    """Red-team pass 12 (RT-18): two cell-taking acts still accepted
    a cell identity that is not an integer in 0..7, and Python's
    equality made it alias a real cell instead of failing closed.
    bind_job(True, 'J') and bind_job(1.0, 'J') bound cell 1 (the
    dict lookup cell_jobs.get(1) matches both keys): a driven STORE
    on cell 1 then executed under job J, and a fetched program on
    cell 1 ran under a binding no valid bind call had made --
    pass 9's S5 note tested only bind_job(-1), which is inert.
    open_session with agreement source True (or dest True)
    established authorised and delivered: the bool indexed the
    point list and the guard-key dict as cell 1 / cell 0. drive
    (RT-16) and load_program (RT-15) already refuse such cells at
    presentation; bind_job and open_session now do the same --
    ValueError, nothing bound, no session created."""
    def store_word(chip, cell):
        chip.memories[cell].add_region("J", 0, 64, 1)
        chip.drive(cell, ("MOVI", 0, 0xBEEF))
        chip.drive(cell, ("MOVI", 1, 0))
        chip.drive(cell, ("STORE", 0, 1))
        chip.tick()
        return int.from_bytes(chip.memories[cell].data[0:4], "little")

    bind_refusals = []
    for bad in (True, 1.0, 7.0, -1, 8, "1", 1.5, None):
        chip = Chip()
        try:
            chip.bind_job(bad, "J")
            bind_refusals.append(False)
        except ValueError:
            bind_refusals.append(not chip.cell_jobs)
    # The alias executions are refused: no binding, STORE denied.
    chip = Chip()
    try:
        chip.bind_job(True, "J")
    except ValueError:
        pass
    alias_bind_clean = store_word(chip, 1) == 0
    chip = Chip()
    try:
        chip.bind_job(7.0, "J")
    except ValueError:
        pass
    alias_bind7_clean = store_word(chip, 7) == 0
    # Sanity: a valid binding still executes.
    chip = Chip()
    chip.bind_job(1, "J")
    bind_ran = store_word(chip, 1) == 0xBEEF

    open_refusals = []
    for src, dst in ((True, 2), (0, True), (1.0, 2), (0, 2.0),
                     (-1, 2), (0, 8), ("0", 2)):
        chip = Chip()
        ag = make_agreement(src, dst, quota=1024, expiry=10 ** 9)
        try:
            chip.open_session(ag)
            open_refusals.append(False)
        except ValueError:
            open_refusals.append(not chip.sessions
                                 and chip.packets_delivered == 0)
    # Sanity: a valid pair still establishes and delivers, and a
    # self-pair still opens (unauthorised, as LC decides).
    chip = Chip()
    ag = make_agreement(0, 1, quota=1024, expiry=10 ** 9)
    rec = chip.open_session(ag)
    sent = chip.send(make_request(ag), 0x77)
    chip.tick()
    open_ran = (rec is not None and rec.authorised and sent
                and chip.packets_delivered == 1)
    chip = Chip()
    self_rec = chip.open_session(make_agreement(0, 0))
    self_ok = self_rec is not None and not self_rec.authorised
    ok = (all(bind_refusals) and alias_bind_clean and alias_bind7_clean
          and bind_ran and all(open_refusals) and open_ran and self_ok)
    report("T-RT-18", "Red team: cell identity is validated at bind_job and open_session -- bool/float/out-of-range cells refused, no aliased binding or session",
           ok, f"bind refusals={bind_refusals} alias clean={alias_bind_clean}/{alias_bind7_clean} "
               f"bind ran={bind_ran} open refusals={open_refusals} open ran={open_ran} self={self_ok}")


def t_rt_agreement_field_types():
    """Red-team pass 13 (RT-19): open_session validated the
    agreement's cells (RT-18) but not the types of its numeric
    fields. A bool epoch or classification established authorised
    and delivered (True == 1 in every comparison, but 'True' in the
    attestation and revocation encodings -- and a revoked
    bool-epoch identity exports a revocation entry the section-27
    validator itself refuses, so the protected-state save raises);
    a float quota / epoch / ttl delivered under a non-integer
    agreement; string fields raised TypeError inside establishment,
    and because the section-26 authority encoding joins str()
    fields with '|', a string classification or expiry carrying
    the separator made two different agreements share one encoding
    -- a proof issued for one passed the gate for the other.
    Every numeric agreement field (epoch, classification, quota,
    expiry, and each TTL component when present) must now be an
    integer (bools excluded) at presentation, else ValueError,
    no record created, and the gate is never reached."""
    refusals = []
    for over in (dict(epoch=True), dict(epoch=1.0), dict(epoch="1"),
                 dict(cls=True), dict(cls=1.0), dict(cls="1|4096"),
                 dict(quota=True), dict(quota=4096.9), dict(quota="4096"),
                 dict(expiry="999999"), dict(expiry=10.0 ** 9),
                 dict(ttl_req=True), dict(ttl_req=2.5), dict(ttl_lv="5")):
        chip = Chip()
        ag = make_agreement(0, 1, **over)
        try:
            chip.open_session(ag)
            refusals.append(False)
        except ValueError:
            refusals.append(not chip.sessions
                            and chip.packets_delivered == 0)
    # The authority collision is refused before the gate: a proof
    # issued for the string-classification agreement no longer
    # reaches verification for any other agreement.
    key = b"K" * 32
    chip = Chip(authority_key=key, require_authority=True)
    ag_s = make_agreement(0, 2, cls="1|4096", quota=7, expiry=10 ** 9)
    proof_s = authority_mac(key, "open", ag_s.epoch, repr(ag_s.job),
                            ag_s.source, ag_s.dest, ag_s.classification,
                            ag_s.quota, ag_s.expiry)
    ag_t = make_agreement(0, 2, cls=1, quota=4096, expiry="7|1000000000")
    collision_refused = False
    try:
        chip.open_session(ag_t, proof=proof_s)
    except ValueError:
        collision_refused = not chip.sessions
    # Sanity: a plain integer agreement still establishes, delivers,
    # and its revocation identity passes the section-27 validator.
    chip = Chip()
    ag = make_agreement(0, 1, quota=1024, expiry=10 ** 9)
    rec = chip.open_session(ag)
    sent = chip.send(make_request(ag), 0x77)
    chip.tick()
    ran = (rec is not None and rec.authorised and sent
           and chip.packets_delivered == 1)
    chip.schedule_revocation((0, 1))
    chip.tick()
    from octigard_app.provisioning import validate_revocation_entry
    try:
        for e in chip.export_protected_state()["revoked"]:
            validate_revocation_entry(e)
        export_valid = True
    except ValueError:
        export_valid = False
    ok = all(refusals) and collision_refused and ran and export_valid
    report("T-RT-19", "Red team: agreement numeric fields are type-validated at open_session -- bool/float/string epoch, classification, quota, expiry and TTL refused; authority-encoding collision closed",
           ok, f"refusals={refusals} collision refused={collision_refused} "
               f"valid ran={ran} export valid={export_valid}")


def main():
    print("OCTIGARD V1 TEST SUITE -- stdlib only")
    print("Suites: v0.7 carried over (24 v0.6 regression + 8 C2B + 20 "
          "upgrade + 2 completeness + 5 properties = 59) + V1 (13) "
          "+ application (8 device + 5 security = 13) "
          "+ evolution 2026-12-15 (19) + red-team pass 1 (5)"
          " + daily development 2026-12-16 (1)"
          " + red-team pass 2 (3)"
          " + daily development 2026-12-17 (1)"
          " + external test 2026-12-17 (1)"
          " + red-team pass 3 (1)"
          " + red-team pass 4 (1)"
          " + daily development 2026-12-19 (1)"
          " + red-team pass 6 (1)"
          " + daily development 2026-12-21 (1)"
          " + red-team pass 7 (1)"
          " + daily development 2026-12-22 (2)"
          " + red-team pass 8 (1)"
          " + daily development 2026-12-23 (2)"
          " + red-team pass 9 (1)"
          " + daily development 2026-12-24 (2)"
          " + red-team pass 10 (1)"
          " + daily development 2026-12-25 (1)"
          " + daily development 2026-12-26 (1)"
          " + red-team pass 12 (1)"
          " + red-team pass 13 (1)")
    print("=" * 72)
    # v0.6 regression
    t_core()
    t_alu_directed()
    t_arithmetic_document_scale()
    t_guard_default_deny()
    t_guard_admit_valid()
    t_guard_each_condition()
    t_guard_state_machine()
    t_guard_revocation_path()
    t_revocation_before_delivery()
    t_revocation_not_bypassed()
    t_expiry()
    t_quota()
    t_one_outstanding()
    t_sequence_epoch()
    t_memory()
    for lanes in (1, 2, 4, 8):
        t_all_to_all(lanes)
    t_round_robin()
    t_randomised_guard()
    t_randomised_memory()
    t_randomised_fabric()
    t_pipeline_reconstruction()
    # C2B integration
    t_c2b_lv_lc_zero_delivery()
    t_c2b_ttl_expiry_exact_tick()
    t_c2b_revocation_blocks_queued()
    t_c2b_j_never_unauthorised()
    t_c2b_b2_quench_and_restore()
    t_c2b_all_to_all_gated()
    t_c2b_tau_g_and_gate()
    t_c2b_access_64()
    # Upgrade items
    t_u01_point()
    t_u02_connect_one_object()
    t_u03_drive()
    t_u04_state_and_delta()
    t_u04_guard_machine_completed()
    t_u05_queue_scopes()
    t_u06_tick_model()
    t_u07_overflow_source_held()
    t_u07_contention_order()
    t_u08_packet_format()
    t_u09_factored_transfer()
    t_u10_memory_conditions()
    t_u11_no_forwarding()
    t_u12_perf_symbols()
    t_u13_local_program()
    t_u15_session_lifecycle()
    t_u16_batch_atomic()
    t_u16_batch_all_or_none()
    t_u16_batch_bound()
    t_u16_batch_clears_as_unit()
    # Completeness
    t_edge_tick_boundary()
    t_quell_restore_live()
    # Properties
    t_prop_f_at_delivery()
    t_prop_ttl_and_sequence()
    t_prop_queue_bounds()
    t_prop_conservation()
    t_prop_quota_invariant()
    # V1 additions
    t_def_constants()
    t_def_ttl_sizing()
    t_def_quota_sizing()
    t_reset_full()
    t_reset_conservation_restart()
    t_ue_move_instant()
    t_gamma_calibration()
    t_att_valid_accepted()
    t_att_forged_denied()
    t_att_tampered_record_denied()
    t_att_wrong_key_denied()
    t_att_expiry()
    t_att_epoch_binding()
    t_reissue_valid()
    t_reissue_superseded_replay_denied()
    t_reissue_counter_monotonic()
    t_auth_open_gated()
    t_auth_epoch_gated()
    t_auth_quota_gated()
    t_auth_reissue_gated()
    t_auth_app_enforced()
    t_sec_install_migration()
    t_persist_restart_restores()
    t_persist_rollback_rejected()
    t_persist_app_restart()
    t_telemetry_matches_engine()
    t_formal_exhaustive_a()
    t_formal_exhaustive_b_and_randomised()
    t_job_binding()
    t_standalone_guard_decision()
    t_rtl_guard_pilot()
    t_rtl_fabric_forwarding()
    t_rtl_memory_admission()
    t_rtl_guard_state_machine()
    t_rtl_session_epoch()
    t_rtl_region_table_walk()
    t_solver_discharge()
    t_solver_extension()
    t_fetch_sequential_and_loop()
    t_fetch_binding_stall_and_faults()
    t_sensor_sampling_and_quell()
    t_sensor_fault_revocation_and_reset()
    t_clock_domain_independence_and_h2c()
    t_clock_c2h_overflow_and_reset()
    t_timing_decision_paths()
    t_constant_work_verification()
    t_figures_audit()
    # Application: device layer + provisioning/dashboard security
    t_dev_no_agreement_denied()
    t_dev_quota_midstream()
    t_dev_expiry_midstream()
    t_dev_quell_hold_restore()
    t_dev_revocation()
    t_dev_epoch_closes()
    t_dev_device_to_device()
    t_dev_lifecycle()
    t_sec_keys_differ_across_installs()
    t_sec_key_file_permissions()
    t_sec_keys_persist_per_install()
    t_sec_control_endpoints_require_token()
    # Red-team pass 1 regression tests
    t_rt_nbytes_lie_refused()
    t_rt_open_on_open_refused()
    t_rt_device_reopen_keeps_record()
    t_rt_revocation_rollback_resisted()
    t_rt_key_validation()
    # Red-team pass 2 regression tests
    t_rt_reissue_no_resurrection()
    t_rt_nonascii_token_rejected()
    t_rt_guard_key_set_complete()
    # External test regression tests (Grok Test Set 2, 2026-12-17)
    t_rt_negative_quota()
    # Red-team pass 3 regression tests
    t_rt_revocation_entry_validation()
    # Red-team pass 4 regression tests
    t_rt_inbox_word_attribution()
    t_rt_memory_physical_bound()
    # Red-team pass 7 regression tests
    t_rt_inbox_bounded()
    # Red-team pass 8 regression tests
    t_rt_fetch_program_validation()
    # Red-team pass 9 regression tests
    t_rt_drive_cell_validation()
    # Red-team pass 10 regression tests
    t_rt_cdc_payload_snapshot()
    # Red-team pass 12 regression tests
    t_rt_cell_identity_aliasing()
    t_rt_agreement_field_types()
    print("=" * 72)
    passed = sum(1 for r in RESULTS if r[2])
    failed = [r for r in RESULTS if not r[2]]
    print(f"SUMMARY: {passed}/{len(RESULTS)} tests passed, {len(failed)} failed")
    for tid, name, _ok, detail in failed:
        print(f"  FAILED: {tid} {name} -- {detail}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
