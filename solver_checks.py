#!/usr/bin/env python3
"""
OCTIGARD V1 -- SOLVER DISCHARGE OVER A STATED ABSTRACTION (spec 38)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Spec section 25 item 2 closes when the five properties of section
29 are stated as assertions over an implementation and discharged
by a solver. This harness takes the step the model supports:

  (1) SOLVER DISCHARGE (requires z3; not stdlib). Each of the five
      properties is encoded as an invariant over an ABSTRACT
      transition system whose transitions are the model's own
      rules, stated rule by rule in spec section 38, and discharged
      by INDUCTION: for every lemma the solver is asked for a
      counterexample to the base case and to the inductive step
      (invariant AND one abstract transition AND NOT invariant').
      Every query must return UNSAT -- no counterexample exists, at
      any state and any horizon. This is a proof about the
      abstraction, NOT about the Python code, NOT about any RTL,
      and NOT the closure of section 25 item 2: the gap between the
      abstraction and an implementation is exactly what remains
      open, and it is named in section 38, not hidden.

  (2) CONCRETE GROUNDING (stdlib only, always run). The abstraction
      is not left floating: a single-record abstract simulator
      implementing the same tick-phase rules (clock -> revocation
      -> expiry -> fabric -> compute, spec section 13) is driven
      side by side with the golden model over seeded randomised
      action sequences, and the observable state -- admitted,
      delivered and cleared counters, held packets, the record's
      open flag, R_n, Q_n and next sequence -- is compared after
      every step. A drift between the abstraction and the model is
      a mismatch here, in finite but stated coverage.

The solver is z3 (this run: z3 5.5.0, in an isolated environment;
the shipped suite stays standard-library only). Where z3 is not
importable, run_check reports solver_available=False and NO
discharge is claimed -- the grounding still runs. The suite's
T-SOLVER-01 pins the grounding exactly and accepts either the
discharged state or the explicitly unavailable state; it never
presents the unavailable state as a discharge.

EXTENSION (spec 44, 2026-12-27): three further lemmas deepen the
same discharge -- L-P1M and L-P5M carry P1 and P5 to TWO records
(per-record invariants plus the global form over the sums), and
L-P3B carries P3 to atomic batch reservations (the reservation
as one consecutive sequence block, delivered head first). Two
further concrete groundings bind them: a two-record simulator
(pairs 0 -> 1 and 2 -> 3, 2 lanes) and a batch simulator (one
atomic record), each compared against the golden model after
every step on published seeds. The scope is unchanged in kind:
a proof about the stated abstraction, not about the code or
any RTL; section 25 item 2 remains open.

Python standard library only, apart from the optional z3 import.
"""

import random
import sys

from octigard import Chip, make_agreement, make_request

try:
    import z3
    HAVE_Z3 = True
    Z3_VERSION = z3.get_version_string()
except Exception:  # ImportError, or a broken native library
    z3 = None
    HAVE_Z3 = False
    Z3_VERSION = None

WORD = 0xA5


# ==========================================================================
# (1) Solver discharge -- inductive lemmas over the abstraction
# ==========================================================================
#
# Each lemma function returns a list of (query_name, negation) pairs
# over fresh z3 variables. A query is DISCHARGED when its negation
# is UNSAT. The encodings use unbounded integers (z3 Int) except the
# gate lemma's snapshot bits, which are 0/1 integers as in the
# model. The transition relations are disjunctions of the abstract
# actions named in spec section 38.

def _unsat(*exprs):
    s = z3.Solver()
    s.add(*exprs)
    return s.check() == z3.unsat


def _lemma_gate():
    """L-GATE (the move gate behind P1): move_ok = F AND B2 = 1,
    with B2 = (s_src + s_dst) / 2 over 0/1 snapshots (spec 12, 33).
    Queries: a move implies F = 1; a move is never a quench event;
    a quench event is never a move; B2 = 0 never moves."""
    F, ss, sd = z3.Ints("F ss sd")
    bits = z3.And(ss >= 0, ss <= 1, sd >= 0, sd <= 1,
                  F >= 0, F <= 1)
    move = z3.And(F == 1, ss + sd == 2)
    quench = z3.And(F == 1, ss + sd == 1)
    return [
        ("gate: move -> F = 1",
         z3.And(bits, move, F != 1)),
        ("gate: move -> not quench",
         z3.And(bits, move, quench)),
        ("gate: quench -> not move",
         z3.And(bits, quench, move)),
        ("gate: B2 = 0 -> not move",
         z3.And(bits, ss + sd == 0, move)),
    ]


def _lemma_p1():
    """L-P1 (no delivery without F = 1): the model's fabric phase
    increments deliveries_with_F1 in the same act as the move it
    counted as a delivery (Chip.tick), and no other transition
    touches either counter. Invariant: delivered == with_F1.
    Abstract transitions: deliver-under-F (the only delivery
    transition; its precondition is the evaluating F = 1), and
    other (admissions, clears, ticks: both counters unchanged)."""
    d, f, d2, f2 = z3.Ints("d f d2 f2")
    Fb = z3.Bool("Fb")
    inv = z3.And(d == f, d >= 0, f >= 0)
    inv2 = z3.And(d2 == f2, d2 >= 0, f2 >= 0)
    deliver = z3.And(Fb, d2 == d + 1, f2 == f + 1)
    other = z3.And(d2 == d, f2 == f)
    trans = z3.Or(deliver, other)
    return [
        ("P1 base", z3.And(d == 0, f == 0, z3.Not(inv))),
        ("P1 step", z3.And(inv, trans, z3.Not(inv2))),
        # The precondition is load-bearing: with F false the
        # delivery transition does not exist.
        ("P1 no-F-no-deliver",
         z3.And(inv, z3.Not(Fb), d2 == d + 1, f2 == f,
                z3.Or(deliver, other))),
    ]


def _lemma_p2():
    """L-P2 (no delivery after t_exp): one record issued at tick
    `issue` with tau >= 1, t_exp = issue + tau. State: s = ticks
    since issue, R = remaining lifetime. The tick transition is
    the model's clock + expiry phases (spec 12/13): an open record
    decrements R saturating at 0 and closes in the same tick when
    the decremented R is 0; a closed record is frozen. Invariant:
    open -> R + s = tau AND R >= 1; closed -> R = 0 AND s >= tau.
    A delivery move in a tick is possible only in the state the
    tick's clock/expiry phases leave: open with R > 0 (the fabric
    phase runs after expiry). Query: that state has s < tau, i.e.
    the delivery tick issue + s is before t_exp."""
    tau, s, R, s2, R2 = z3.Ints("tau s R s2 R2")
    op, cl, op2, cl2 = z3.Bools("op cl op2 cl2")

    def inv(s_, R_, op_, cl_):
        return z3.And(
            tau >= 1, s_ >= 0, R_ >= 0,
            z3.Or(op_, cl_), z3.Not(z3.And(op_, cl_)),
            z3.Implies(op_, z3.And(R_ + s_ == tau, R_ >= 1)),
            z3.Implies(cl_, z3.And(R_ == 0, s_ >= tau)))

    tick_open = z3.And(
        op, s2 == s + 1, R2 == R - 1,
        cl2 == (R2 == 0), op2 == z3.Not(cl2))
    tick_closed = z3.And(cl, s2 == s, R2 == R, cl2, z3.Not(op2))
    trans = z3.Or(tick_open, tick_closed)
    return [
        ("P2 base",
         z3.And(tau >= 1, s == 0, R == tau, op, z3.Not(cl),
                z3.Not(inv(s, R, op, cl)))),
        ("P2 step",
         z3.And(inv(s, R, op, cl), trans,
                z3.Not(inv(s2, R2, op2, cl2)))),
        ("P2 move-before-t_exp",
         z3.And(inv(s, R, op, cl), trans, op2, R2 > 0, s2 >= tau)),
    ]


def _lemma_p3():
    """L-P3 (per-session sequence integrity): one record generation,
    the one-outstanding rule (spec 9/14). State: nxt = next sequence
    to admit, last = last delivered sequence (-1 = none), out = a
    packet is outstanding, oseq = its sequence. Invariant:
    last < nxt AND (out -> oseq = nxt - 1 AND oseq > last).
    Transitions: admit (only at seq = nxt, only when not out),
    deliver (the outstanding packet; last becomes oseq), clear
    (the outstanding packet is cleared, undelivered), idle.
    Query: a delivery's sequence exceeds every previous delivery's
    (oseq > last at the deliver transition) -- delivered sequences
    strictly increase."""
    nxt, last, oseq = z3.Ints("nxt last oseq")
    nxt2, last2, oseq2 = z3.Ints("nxt2 last2 oseq2")
    out, out2 = z3.Bools("out out2")

    def inv(n_, l_, o_, os_):
        return z3.And(
            n_ >= 0, l_ >= -1, l_ < n_,
            z3.Implies(o_, z3.And(os_ == n_ - 1, os_ > l_)))

    admit = z3.And(z3.Not(out), out2, oseq2 == nxt,
                   nxt2 == nxt + 1, last2 == last)
    deliver = z3.And(out, z3.Not(out2), last2 == oseq,
                     nxt2 == nxt, oseq2 == oseq)
    clear = z3.And(out, z3.Not(out2), last2 == last,
                   nxt2 == nxt, oseq2 == oseq)
    idle = z3.And(out2 == out, oseq2 == oseq, nxt2 == nxt,
                  last2 == last)
    trans = z3.Or(admit, deliver, clear, idle)
    return [
        ("P3 base",
         z3.And(nxt == 0, last == -1, z3.Not(out),
                z3.Not(inv(nxt, last, out, oseq)))),
        ("P3 step",
         z3.And(inv(nxt, last, out, oseq), trans,
                z3.Not(inv(nxt2, last2, out2, oseq2)))),
        ("P3 deliver-increases",
         z3.And(inv(nxt, last, out, oseq), deliver, oseq <= last)),
    ]


def _lemma_p4():
    """L-P4 (ingress bound): one cell's ingress occupancy q,
    QUEUE_DEPTH = 4 (spec 13). The fabric phase moves a packet
    into the queue only when it has room (the model's move is
    guarded by len(ingress) < QUEUE_DEPTH); the compute phase
    drains. Abstract per-event transitions: move (q < 4 -> q + 1),
    drain (q >= 1 -> q - 1), idle. Invariant: 0 <= q <= 4."""
    q, q2 = z3.Ints("q q2")
    inv = z3.And(q >= 0, q <= 4)
    inv2 = z3.And(q2 >= 0, q2 <= 4)
    trans = z3.Or(z3.And(q < 4, q2 == q + 1),
                  z3.And(q >= 1, q2 == q - 1),
                  q2 == q)
    return [
        ("P4 base", z3.And(q == 0, z3.Not(inv))),
        ("P4 step", z3.And(inv, trans, z3.Not(inv2))),
    ]


def _lemma_p5():
    """L-P5 (packet conservation): counters over one power cycle
    (spec 29): admitted a, delivered d, held h, cleared c.
    Transitions are the model's accounting acts: admit n packets
    (1 <= n <= QUEUE_DEPTH -- a single send or one atomic
    reservation, spec 15), deliver one held packet, clear ALL
    held packets of the record as one unit on close (revocation /
    expiry / epoch, spec 14), idle. Invariant: a = d + h + c with
    all counters >= 0."""
    a, d, h, c = z3.Ints("a d h c")
    a2, d2, h2, c2, n = z3.Ints("a2 d2 h2 c2 n")

    def inv(a_, d_, h_, c_):
        return z3.And(a_ == d_ + h_ + c_,
                      a_ >= 0, d_ >= 0, h_ >= 0, c_ >= 0)

    admit = z3.And(n >= 1, n <= 4, a2 == a + n, h2 == h + n,
                   d2 == d, c2 == c)
    deliver = z3.And(h >= 1, h2 == h - 1, d2 == d + 1,
                     a2 == a, c2 == c)
    clear_all = z3.And(c2 == c + h, h2 == 0, a2 == a, d2 == d)
    idle = z3.And(a2 == a, d2 == d, h2 == h, c2 == c)
    trans = z3.Or(admit, deliver, clear_all, idle)
    return [
        ("P5 base",
         z3.And(a == 0, d == 0, h == 0, c == 0,
                z3.Not(inv(a, d, h, c)))),
        ("P5 step",
         z3.And(inv(a, d, h, c), trans,
                z3.Not(inv(a2, d2, h2, c2)))),
    ]


def _lemma_p1m():
    """L-P1M (multi-record P1, spec 44): TWO records, each with its
    own delivery counters (d_i, f_i) under the L-P1 rule -- the
    only delivery transition for record i is preconditioned on
    that record's evaluated F_i = 1 and increments both of its
    counters in the same act. Invariant: d_i = f_i for each record
    (which implies the global form D = F over the sums). Queries:
    base, per-record step, global step, and the joint no-F query
    (with both F_i false, no transition delivers for either)."""
    d1, f1, d2, f2 = z3.Ints("d1 f1 d2 f2")
    e1, g1, e2, g2 = z3.Ints("e1 g1 e2 g2")
    F1, F2 = z3.Bools("F1 F2")

    def inv(a, b, c, dd):
        return z3.And(a == b, c == dd,
                      a >= 0, b >= 0, c >= 0, dd >= 0)

    glob = z3.And(d1 + d2 == f1 + f2)
    glob2 = z3.And(e1 + e2 == g1 + g2)
    deliver1 = z3.And(F1, e1 == d1 + 1, g1 == f1 + 1,
                      e2 == d2, g2 == f2)
    deliver2 = z3.And(F2, e2 == d2 + 1, g2 == f2 + 1,
                      e1 == d1, g1 == f1)
    other = z3.And(e1 == d1, g1 == f1, e2 == d2, g2 == f2)
    trans = z3.Or(deliver1, deliver2, other)
    return [
        ("P1M base",
         z3.And(d1 == 0, f1 == 0, d2 == 0, f2 == 0,
                z3.Not(inv(d1, f1, d2, f2)))),
        ("P1M step",
         z3.And(inv(d1, f1, d2, f2), trans,
                z3.Not(inv(e1, g1, e2, g2)))),
        ("P1M global step",
         z3.And(inv(d1, f1, d2, f2), trans, z3.Not(glob2))),
        ("P1M no-F-no-deliver",
         z3.And(inv(d1, f1, d2, f2), z3.Not(F1), z3.Not(F2),
                z3.Or(e1 == d1 + 1, e2 == d2 + 1), trans)),
    ]


def _lemma_p5m():
    """L-P5M (multi-record P5, spec 44): TWO records, each under
    the L-P5 accounting acts (admit n, 1 <= n <= QUEUE_DEPTH;
    deliver one held; clear ALL held of that record as one unit;
    idle), each act touching only its own record's counters.
    Invariant: a_i = d_i + h_i + c_i per record, which implies
    the global conservation A = D + H + C over the sums -- the
    form section 29's P5 takes over the whole chip. Queries:
    base, per-record step, global step."""
    a1, d1, h1, c1 = z3.Ints("a1 d1 h1 c1")
    a2, d2, h2, c2 = z3.Ints("a2 d2 h2 c2")
    b1, e1, k1, m1 = z3.Ints("b1 e1 k1 m1")
    b2, e2, k2, m2 = z3.Ints("b2 e2 k2 m2")
    n1, n2 = z3.Ints("n1 n2")

    def inv(a, d, h, c, aa, dd, hh, cc):
        return z3.And(a == d + h + c, aa == dd + hh + cc,
                      a >= 0, d >= 0, h >= 0, c >= 0,
                      aa >= 0, dd >= 0, hh >= 0, cc >= 0)

    glob = (a1 + a2) == (d1 + d2) + (h1 + h2) + (c1 + c2)
    glob2 = (b1 + b2) == (e1 + e2) + (k1 + k2) + (m1 + m2)
    same2 = z3.And(b2 == a2, e2 == d2, k2 == h2, m2 == c2)
    same1 = z3.And(b1 == a1, e1 == d1, k1 == h1, m1 == c1)
    admit1 = z3.And(n1 >= 1, n1 <= 4, b1 == a1 + n1,
                    k1 == h1 + n1, e1 == d1, m1 == c1, same2)
    deliver1 = z3.And(h1 >= 1, k1 == h1 - 1, e1 == d1 + 1,
                      b1 == a1, m1 == c1, same2)
    clear1 = z3.And(m1 == c1 + h1, k1 == 0, b1 == a1, e1 == d1,
                    same2)
    admit2 = z3.And(n2 >= 1, n2 <= 4, b2 == a2 + n2,
                    k2 == h2 + n2, e2 == d2, m2 == c2, same1)
    deliver2 = z3.And(h2 >= 1, k2 == h2 - 1, e2 == d2 + 1,
                      b2 == a2, m2 == c2, same1)
    clear2 = z3.And(m2 == c2 + h2, k2 == 0, b2 == a2, e2 == d2,
                    same1)
    idle = z3.And(same1, same2)
    trans = z3.Or(admit1, deliver1, clear1,
                  admit2, deliver2, clear2, idle)
    return [
        ("P5M base",
         z3.And(a1 == 0, d1 == 0, h1 == 0, c1 == 0,
                a2 == 0, d2 == 0, h2 == 0, c2 == 0,
                z3.Not(inv(a1, d1, h1, c1, a2, d2, h2, c2)))),
        ("P5M step",
         z3.And(inv(a1, d1, h1, c1, a2, d2, h2, c2), trans,
                z3.Not(inv(b1, e1, k1, m1, b2, e2, k2, m2)))),
        ("P5M global step",
         z3.And(inv(a1, d1, h1, c1, a2, d2, h2, c2), trans,
                z3.Not(glob2))),
    ]


def _lemma_p3b():
    """L-P3B (batch sequences in P3, spec 44): one record
    generation under the atomic-reservation rule (spec 15 / U-16).
    State: nxt = next sequence to admit, last = last delivered
    sequence (-1 = none), k = packets in the reservation
    (0 <= k <= QUEUE_DEPTH = 4). Invariant: k = nxt - last - 1 --
    the reservation, when present, is exactly the consecutive
    block last+1 .. nxt-1, its head is last+1, and nothing else
    is outstanding (a batch is admitted only into an empty
    reservation, and a single send is the n = 1 case).
    Transitions: batch-admit n (1 <= n <= 4, only when k = 0;
    nxt and k grow by n), deliver-head (k >= 1; last becomes
    the head last+1, k shrinks by 1), clear-generation (the
    record closes with its reservation undelivered; the
    successor state is the NEXT generation's initial state,
    because P3 quantifies within a generation), idle. Query: a
    delivery's sequence (the head, last+1) exceeds the previous
    delivery's -- delivered sequences strictly increase, batch
    members included."""
    nxt, last, k = z3.Ints("nxt last k")
    nxt2, last2, k2, n = z3.Ints("nxt2 last2 k2 n")

    def inv(nn, ll, kk):
        return z3.And(nn >= 0, ll >= -1, kk >= 0, kk <= 4,
                      kk == nn - ll - 1)

    admit = z3.And(k == 0, n >= 1, n <= 4, nxt2 == nxt + n,
                   k2 == n, last2 == last)
    deliver = z3.And(k >= 1, last2 == last + 1, k2 == k - 1,
                     nxt2 == nxt)
    clear_gen = z3.And(nxt2 == 0, last2 == -1, k2 == 0)
    idle = z3.And(nxt2 == nxt, last2 == last, k2 == k)
    trans = z3.Or(admit, deliver, clear_gen, idle)
    return [
        ("P3B base",
         z3.And(nxt == 0, last == -1, k == 0,
                z3.Not(inv(nxt, last, k)))),
        ("P3B step",
         z3.And(inv(nxt, last, k), trans,
                z3.Not(inv(nxt2, last2, k2)))),
        ("P3B deliver-increases",
         z3.And(inv(nxt, last, k), deliver, last + 1 <= last)),
    ]


_LEMMAS = (
    ("L-GATE", _lemma_gate),
    ("L-P1", _lemma_p1),
    ("L-P2", _lemma_p2),
    ("L-P3", _lemma_p3),
    ("L-P4", _lemma_p4),
    ("L-P5", _lemma_p5),
    ("L-P1M", _lemma_p1m),
    ("L-P5M", _lemma_p5m),
    ("L-P3B", _lemma_p3b),
)


def run_solver():
    """Discharge every lemma query with z3. Returns None when z3
    is unavailable (no discharge is claimed then); otherwise a
    dict {lemma: (queries, discharged)} where a query counts as
    discharged only when its negation is UNSAT."""
    if not HAVE_Z3:
        return None
    results = {}
    for name, build in _LEMMAS:
        queries = build()
        discharged = sum(1 for _q, neg in queries if _unsat(neg))
        results[name] = (len(queries), discharged)
    return results


# ==========================================================================
# (2) Concrete grounding -- abstract simulator vs the golden model
# ==========================================================================
#
# The abstract simulator implements the section 38 abstraction for
# ONE record (pair 0 -> 1, valid claims, no atomic reservation,
# quota 64, ttl_req = TAU): the same counters and record fields the
# lemmas quantify over, stepped by the model's tick-phase order.
# The driver applies one action per step to both machines and
# compares the observable state after every step.

TAU = 6
QUOTA = 64


class AbstractRecord:
    def __init__(self, tick, epoch):
        self.exists = True
        self.open = True
        self.R = TAU
        self.t_exp = tick + TAU
        self.issue = tick
        self.epoch = epoch
        self.Q = 1
        self.outstanding = False
        self.next_seq = 0
        self.quota_used = 0

    def close(self, chip_counters):
        if self.outstanding:
            chip_counters["cleared"] += 1
            self.outstanding = False
        self.open = False


def abstract_grounding_run(seed, steps=400):
    """Drive the golden model and the abstract simulator through
    one seeded action sequence. Returns (comparisons, mismatches,
    deliveries)."""
    rng = random.Random(seed)
    chip = Chip(lanes=1)
    counters = {"admitted": 0, "delivered": 0, "cleared": 0}
    abs_rec = None
    pending_revoke = False
    pending_quell = False
    comparisons = 0
    mismatches = []

    def do_open():
        nonlocal abs_rec
        ag = make_agreement(0, 1, quota=QUOTA, job="S",
                            epoch=chip.epoch, ttl_req=TAU)
        rec = chip.open_session(ag)
        assert rec is not None and rec.authorised
        abs_rec = AbstractRecord(chip.tick_count, chip.epoch)

    def do_send():
        rec = chip.sessions.get((0, 1))
        if rec is None:
            return
        ok = chip.send(make_request(rec.agreement, seq=rec.next_seq,
                                    tick=chip.tick_count), WORD)
        exp = (abs_rec is not None and abs_rec.open
               and not abs_rec.outstanding
               and chip.tick_count < abs_rec.t_exp
               and abs_rec.quota_used + 4 <= QUOTA)
        if ok != exp:
            mismatches.append(
                f"seed {seed}: send outcome model={ok} abstract={exp}")
        if exp:
            counters["admitted"] += 1
            abs_rec.outstanding = True
            abs_rec.next_seq += 1
            abs_rec.quota_used += 4

    def do_tick():
        nonlocal pending_revoke, pending_quell
        chip.tick()
        if abs_rec is not None and abs_rec.exists:
            if abs_rec.open:
                abs_rec.R = max(0, abs_rec.R - 1)
            if pending_quell:
                if abs_rec.open:
                    abs_rec.Q = 0
                pending_quell = False
            if pending_revoke:
                if abs_rec.open:
                    abs_rec.close(counters)
                pending_revoke = False
            if abs_rec.open and abs_rec.R <= 0:
                abs_rec.close(counters)
            if abs_rec.open and abs_rec.outstanding and abs_rec.Q == 1:
                counters["delivered"] += 1
                abs_rec.outstanding = False

    def compare(step, action):
        nonlocal comparisons
        comparisons += 1
        rec = chip.sessions.get((0, 1))
        got = (chip.packets_admitted, chip.packets_delivered,
               sum(chip.packets_cleared.values()), chip.held_packets(),
               rec.open if rec is not None else None,
               rec.R if rec is not None else None,
               rec.Q if rec is not None else None,
               rec.next_seq if rec is not None else None)
        exp = (counters["admitted"], counters["delivered"],
               counters["cleared"],
               1 if (abs_rec is not None and abs_rec.outstanding) else 0,
               abs_rec.open if abs_rec is not None else None,
               abs_rec.R if abs_rec is not None else None,
               abs_rec.Q if abs_rec is not None else None,
               abs_rec.next_seq if abs_rec is not None else None)
        if got != exp:
            mismatches.append(
                f"seed {seed} step {step} ({action}): "
                f"model={got} abstract={exp}")

    do_open()
    for step in range(steps):
        roll = rng.random()
        if abs_rec is None or not abs_rec.open:
            if roll < 0.45:
                do_open()
                action = "reopen"
            elif roll < 0.55:
                chip.schedule_revocation((0, 1))
                pending_revoke = True
                action = "revoke-closed"
            else:
                do_tick()
                action = "tick"
        elif roll < 0.34:
            do_send()
            action = "send"
        elif roll < 0.69:
            do_tick()
            action = "tick"
        elif roll < 0.76:
            chip.schedule_quell_revocation((0, 1))
            pending_quell = True
            action = "quell"
        elif roll < 0.83:
            chip.quell_restore((0, 1))
            if abs_rec.open:
                abs_rec.Q = 1
            action = "restore"
        elif roll < 0.90:
            chip.schedule_revocation((0, 1))
            pending_revoke = True
            action = "revoke"
        elif roll < 0.95:
            new_epoch = chip.epoch + 1
            chip.advance_epoch(new_epoch)
            if abs_rec.open:
                abs_rec.close(counters)
            action = "epoch"
        else:
            do_tick()
            action = "tick"
        compare(step, action)
        if mismatches:
            break
    return comparisons, mismatches, counters["delivered"]


def run_grounding(seeds=(5, 17, 29), steps=400):
    """Returns (comparisons, mismatches, deliveries) summed over
    the published seeds."""
    total_cmp = 0
    all_mismatches = []
    total_delivered = 0
    for seed in seeds:
        cmp_, mism, delivered = abstract_grounding_run(seed, steps)
        total_cmp += cmp_
        all_mismatches.extend(mism)
        total_delivered += delivered
    return total_cmp, all_mismatches, total_delivered


# ==========================================================================
# (3) Concrete grounding, extended (spec 44)
# ==========================================================================
#
# Two further groundings bind the section 44 lemmas to the model:
# a TWO-record simulator (pairs 0 -> 1 and 2 -> 3 on a 2-lane chip,
# so each record's movable packet moves in the same tick -- the
# multi-record lemmas quantify over per-record acts, and the lane
# count keeps the abstract tick rule, deliver every movable
# record, exact) and a BATCH simulator (one atomic record whose
# reservation is a consecutive sequence block, delivered head
# first). Each compares the observable state after every step,
# exactly as the single-record grounding does.

PAIRS2 = ((0, 1), (2, 3))


def multi_grounding_run(seed, steps=300):
    """Drive the golden model and a two-record abstract simulator
    through one seeded action sequence. Returns (comparisons,
    mismatches, deliveries)."""
    rng = random.Random(seed)
    chip = Chip(lanes=2)
    counters = {p: {"admitted": 0, "delivered": 0, "cleared": 0}
                for p in PAIRS2}
    recs = {}
    pending = {p: {"revoke": False, "quell": False} for p in PAIRS2}
    comparisons = 0
    mismatches = []

    def do_open(pair):
        ag = make_agreement(pair[0], pair[1], quota=QUOTA, job="S",
                            epoch=chip.epoch, ttl_req=TAU)
        rec = chip.open_session(ag)
        assert rec is not None and rec.authorised
        recs[pair] = AbstractRecord(chip.tick_count, chip.epoch)

    def do_send(pair):
        rec = chip.sessions.get(pair)
        if rec is None:
            return
        ok = chip.send(make_request(rec.agreement, seq=rec.next_seq,
                                    tick=chip.tick_count), WORD)
        ar = recs.get(pair)
        exp = (ar is not None and ar.open and not ar.outstanding
               and chip.tick_count < ar.t_exp
               and ar.quota_used + 4 <= QUOTA)
        if ok != exp:
            mismatches.append(
                f"seed {seed}: send {pair} model={ok} abstract={exp}")
        if exp:
            counters[pair]["admitted"] += 1
            ar.outstanding = True
            ar.next_seq += 1
            ar.quota_used += 4

    def do_tick():
        chip.tick()
        for pair in PAIRS2:
            ar = recs.get(pair)
            if ar is None or not ar.exists:
                continue
            if ar.open:
                ar.R = max(0, ar.R - 1)
            if pending[pair]["quell"]:
                if ar.open:
                    ar.Q = 0
                pending[pair]["quell"] = False
            if pending[pair]["revoke"]:
                if ar.open:
                    ar.close(counters[pair])
                pending[pair]["revoke"] = False
            if ar.open and ar.R <= 0:
                ar.close(counters[pair])
            if ar.open and ar.outstanding and ar.Q == 1:
                counters[pair]["delivered"] += 1
                ar.outstanding = False

    def compare(step, action):
        nonlocal comparisons
        comparisons += 1
        got_g = (chip.packets_admitted, chip.packets_delivered,
                 sum(chip.packets_cleared.values()),
                 chip.held_packets(), chip.deliveries_with_F1)
        exp_g = (sum(c["admitted"] for c in counters.values()),
                 sum(c["delivered"] for c in counters.values()),
                 sum(c["cleared"] for c in counters.values()),
                 sum(1 for p in PAIRS2
                     if recs.get(p) is not None
                     and recs[p].outstanding),
                 sum(c["delivered"] for c in counters.values()))
        if got_g != exp_g:
            mismatches.append(
                f"seed {seed} step {step} ({action}): global "
                f"model={got_g} abstract={exp_g}")
        for pair in PAIRS2:
            rec = chip.sessions.get(pair)
            ar = recs.get(pair)
            got = (rec.open if rec is not None else None,
                   rec.R if rec is not None else None,
                   rec.Q if rec is not None else None,
                   rec.next_seq if rec is not None else None)
            exp = (ar.open if ar is not None else None,
                   ar.R if ar is not None else None,
                   ar.Q if ar is not None else None,
                   ar.next_seq if ar is not None else None)
            if got != exp:
                mismatches.append(
                    f"seed {seed} step {step} ({action}): {pair} "
                    f"model={got} abstract={exp}")

    for pair in PAIRS2:
        do_open(pair)
    for step in range(steps):
        pair = PAIRS2[rng.randrange(2)]
        ar = recs.get(pair)
        roll = rng.random()
        if ar is None or not ar.open:
            if roll < 0.45:
                do_open(pair)
                action = f"reopen {pair}"
            else:
                do_tick()
                action = "tick"
        elif roll < 0.30:
            do_send(pair)
            action = f"send {pair}"
        elif roll < 0.62:
            do_tick()
            action = "tick"
        elif roll < 0.70:
            chip.schedule_quell_revocation(pair)
            pending[pair]["quell"] = True
            action = f"quell {pair}"
        elif roll < 0.78:
            chip.quell_restore(pair)
            if ar.open:
                ar.Q = 1
            action = f"restore {pair}"
        elif roll < 0.86:
            chip.schedule_revocation(pair)
            pending[pair]["revoke"] = True
            action = f"revoke {pair}"
        elif roll < 0.92:
            chip.advance_epoch(chip.epoch + 1)
            for p in PAIRS2:
                if recs.get(p) is not None and recs[p].open:
                    recs[p].close(counters[p])
            action = "epoch"
        else:
            do_tick()
            action = "tick"
        compare(step, action)
        if mismatches:
            break
    return (comparisons, mismatches,
            sum(c["delivered"] for c in counters.values()))


def run_grounding_multi(seeds=(7, 19), steps=300):
    total_cmp = 0
    all_mismatches = []
    total_delivered = 0
    for seed in seeds:
        cmp_, mism, delivered = multi_grounding_run(seed, steps)
        total_cmp += cmp_
        all_mismatches.extend(mism)
        total_delivered += delivered
    return total_cmp, all_mismatches, total_delivered


class BatchAbstract:
    """One atomic record generation: the reservation is the
    consecutive sequence block held in `queue` (head first)."""

    def __init__(self, tick, epoch):
        self.open = True
        self.R = TAU
        self.t_exp = tick + TAU
        self.epoch = epoch
        self.Q = 1
        self.queue = []
        self.next_seq = 0
        self.quota_used = 0

    def close(self, counters):
        counters["cleared"] += len(self.queue)
        self.queue = []
        self.open = False


def batch_grounding_run(seed, steps=250):
    """Drive the golden model and the batch abstract simulator
    through one seeded action sequence. Returns (comparisons,
    mismatches, deliveries)."""
    rng = random.Random(seed)
    chip = Chip(lanes=1)
    counters = {"admitted": 0, "delivered": 0, "cleared": 0}
    delivered_seqs = []
    pending_revoke = False
    pending_quell = False
    comparisons = 0
    mismatches = []
    ar = None

    def do_open():
        nonlocal ar
        ag = make_agreement(0, 1, quota=QUOTA, job="S",
                            epoch=chip.epoch, ttl_req=TAU,
                            atomic=True)
        rec = chip.open_session(ag)
        assert rec is not None and rec.authorised
        ar = BatchAbstract(chip.tick_count, chip.epoch)

    def do_batch():
        rec = chip.sessions.get((0, 1))
        if rec is None:
            return
        n = rng.choice((1, 2, 3))
        words = [WORD] * n
        req = make_request(rec.agreement, seq=rec.next_seq,
                           tick=chip.tick_count)
        ok = chip.send_batch(req, words)
        exp = (ar is not None and ar.open and not ar.queue
               and chip.tick_count < ar.t_exp
               and ar.quota_used + 4 * n <= QUOTA)
        if ok != exp:
            mismatches.append(
                f"seed {seed}: batch n={n} model={ok} abstract={exp}")
        if exp:
            counters["admitted"] += n
            ar.queue = list(range(ar.next_seq, ar.next_seq + n))
            ar.next_seq += n
            ar.quota_used += 4 * n

    def do_tick():
        nonlocal pending_revoke, pending_quell
        chip.tick()
        if ar is None:
            return
        if ar.open:
            ar.R = max(0, ar.R - 1)
        if pending_quell:
            if ar.open:
                ar.Q = 0
            pending_quell = False
        if pending_revoke:
            if ar.open:
                ar.close(counters)
            pending_revoke = False
        if ar.open and ar.R <= 0:
            ar.close(counters)
        if ar.open and ar.queue and ar.Q == 1:
            delivered_seqs.append(ar.queue.pop(0))
            counters["delivered"] += 1

    def compare(step, action):
        nonlocal comparisons
        comparisons += 1
        rec = chip.sessions.get((0, 1))
        got = (chip.packets_admitted, chip.packets_delivered,
               sum(chip.packets_cleared.values()), chip.held_packets(),
               rec.next_seq if rec is not None else None,
               [pkt.seq for pkt in rec.batch]
               if rec is not None else None,
               [e[2] for e in chip.delivery_log])
        exp = (counters["admitted"], counters["delivered"],
               counters["cleared"],
               len(ar.queue) if ar is not None else 0,
               ar.next_seq if ar is not None else None,
               list(ar.queue) if ar is not None else None,
               list(delivered_seqs))
        if got != exp:
            mismatches.append(
                f"seed {seed} step {step} ({action}): "
                f"model={got} abstract={exp}")

    do_open()
    for step in range(steps):
        roll = rng.random()
        if ar is None or not ar.open:
            if roll < 0.45:
                do_open()
                action = "reopen"
            else:
                do_tick()
                action = "tick"
        elif roll < 0.34:
            do_batch()
            action = "batch"
        elif roll < 0.69:
            do_tick()
            action = "tick"
        elif roll < 0.76:
            chip.schedule_quell_revocation((0, 1))
            pending_quell = True
            action = "quell"
        elif roll < 0.83:
            chip.quell_restore((0, 1))
            if ar.open:
                ar.Q = 1
            action = "restore"
        elif roll < 0.90:
            chip.schedule_revocation((0, 1))
            pending_revoke = True
            action = "revoke"
        elif roll < 0.95:
            chip.advance_epoch(chip.epoch + 1)
            if ar.open:
                ar.close(counters)
            action = "epoch"
        else:
            do_tick()
            action = "tick"
        compare(step, action)
        if mismatches:
            break
    return comparisons, mismatches, counters["delivered"]


def run_grounding_batch(seeds=(13, 31), steps=250):
    total_cmp = 0
    all_mismatches = []
    total_delivered = 0
    for seed in seeds:
        cmp_, mism, delivered = batch_grounding_run(seed, steps)
        total_cmp += cmp_
        all_mismatches.extend(mism)
        total_delivered += delivered
    return total_cmp, all_mismatches, total_delivered


def run_check():
    """Combined check. Returns a dict: grounding (comparisons,
    mismatch count, deliveries), solver_available, z3_version,
    and -- only when the solver is available -- per-lemma
    (queries, discharged) counts and their totals."""
    comparisons, mismatches, delivered = run_grounding()
    m_cmp, m_mism, m_del = run_grounding_multi()
    b_cmp, b_mism, b_del = run_grounding_batch()
    out = {
        "grounding_comparisons": comparisons,
        "grounding_mismatches": len(mismatches),
        "grounding_deliveries": delivered,
        "multi_comparisons": m_cmp,
        "multi_mismatches": len(m_mism),
        "multi_deliveries": m_del,
        "batch_comparisons": b_cmp,
        "batch_mismatches": len(b_mism),
        "batch_deliveries": b_del,
        "solver_available": HAVE_Z3,
        "z3_version": Z3_VERSION,
        "lemmas": None,
        "queries": 0,
        "discharged": 0,
    }
    solver = run_solver()
    if solver is not None:
        out["lemmas"] = solver
        out["queries"] = sum(q for q, _d in solver.values())
        out["discharged"] = sum(d for _q, d in solver.values())
    return out


def main():
    res = run_check()
    print("OCTIGARD V1 SOLVER DISCHARGE OVER A STATED ABSTRACTION "
          "(spec 38)")
    print("=" * 72)
    print(f"concrete grounding: {res['grounding_comparisons']} "
          f"state comparisons, {res['grounding_mismatches']} "
          f"mismatches, {res['grounding_deliveries']} deliveries "
          f"observed")
    print(f"multi-record grounding (spec 44): "
          f"{res['multi_comparisons']} state comparisons, "
          f"{res['multi_mismatches']} mismatches, "
          f"{res['multi_deliveries']} deliveries observed")
    print(f"batch grounding (spec 44): "
          f"{res['batch_comparisons']} state comparisons, "
          f"{res['batch_mismatches']} mismatches, "
          f"{res['batch_deliveries']} deliveries observed")
    ground_ok = (res["grounding_mismatches"] == 0
                 and res["multi_mismatches"] == 0
                 and res["batch_mismatches"] == 0)
    if not res["solver_available"]:
        print("solver: z3 NOT AVAILABLE in this environment -- "
              "no discharge is claimed")
        print("RESULT: grounding held; solver discharge not run")
        return 2
    print(f"solver: z3 {res['z3_version']}")
    for name, (queries, discharged) in res["lemmas"].items():
        print(f"  {name}: {discharged}/{queries} queries UNSAT "
              f"(discharged)")
    print("=" * 72)
    ok = (ground_ok
          and res["discharged"] == res["queries"]
          and res["queries"] > 0)
    if not ok:
        print(f"RESULT: INCOMPLETE -- {res['discharged']}/"
              f"{res['queries']} queries discharged, "
              f"grounding mismatches: single "
              f"{res['grounding_mismatches']}, multi "
              f"{res['multi_mismatches']}, batch "
              f"{res['batch_mismatches']}")
        return 1
    print(f"RESULT: all {res['queries']} solver queries discharged "
          f"(UNSAT) over the stated abstraction; grounding held at "
          f"every compared state. This is a proof about the "
          f"abstraction, not about the code or any RTL -- spec "
          f"section 25 item 2 remains open.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
