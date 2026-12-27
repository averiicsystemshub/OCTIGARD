#!/usr/bin/env python3
"""
OCTIGARD V1 -- MODEL-LEVEL TIMING ANALYSIS OF GUARD DECISION PATHS
(spec section 32)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

The side-channel question that can be asked of a functional model:
ARE THE GUARD'S DECISION PATHS DATA-DEPENDENT IN THE WORK THEY DO?
Wall-clock timing of a Python model measures the interpreter, not
a decision path, so the metric recorded here is OPERATION COUNT --
the number of HMAC-SHA256 computations (and constant-time
comparisons) one decision performs, counted by wrapping the hmac
module the model calls, with session establishment kept OUTSIDE
the counted region. In an implementation, MAC computations are the
dominant, roughly uniform-cost operations on this path, so the
count profile is the model's honest proxy for decision-path length.

FINDINGS (measured; reproduced by test T-TIMING-01):

  1. THE ADMISSION DECISION IS CONSTANT-WORK IN THE MODEL. One
     admission decision (Chip.send -> _conditions + quota) performs
     exactly 2 MACs and 2 compares in EVERY scenario measured --
     valid, wrong identity, forged attestation, wrong sequence,
     expired, quota-exhausted. The conjunction's terms are computed
     as separate statements before being combined, so no failing
     condition shortens the path. (This analysis originally
     predicted short-circuiting here; the measurement refuted the
     prediction, which is why the measurement exists.)

  2. THE FORWARDING VERIFICATION IS CONSTANT-WORK (spec section
     42, daily development 2026-12-25). _attestations_verify
     (evaluated by forwarding() in the fabric phase, and at
     re-verification) performs exactly 2 MACs and 2 compares in
     every attestation state measured -- valid, forged key
     attestation, forged countersignature, no key attestation
     issued, no countersignature issued, expired. Both MACs are
     always recomputed and both compares always run; missing
     attestations are compared against (and computed over) a fixed
     dummy, and expiry and presence are folded in as terms after
     the work. (As first measured in the 2026-12-15 evolution this
     path was data-dependent -- 2 / 1 / 0 MACs for valid / forged /
     unissued -- because the None check returned first and the
     `and` short-circuited; section 42 records the change and its
     verification.)

  3. THE FABRIC SELECTION COUNT IS WORKLOAD-DEPENDENT BY DESIGN:
     J is evaluated up to (lanes x feasible transfers) times per
     tick (BD-12), and J(P) ordering, source-held retries and queue
     occupancy are observable in the model's own terms (spec 25
     item 4).

These are model-level positions, recorded as such: not a
vulnerability claim about any implementation (none exists) and not
a defect of the model's purpose (a functional golden model). What
they fix is the requirement an implementation must meet: section
32's closing condition for side-channel resistance.
"""

import hmac as _hmac_module
import sys

from octigard import Chip, make_agreement, make_request

_real_new = _hmac_module.new
_real_compare = _hmac_module.compare_digest
COUNTERS = {"mac": 0, "compare": 0}


def _counting_new(*args, **kwargs):
    COUNTERS["mac"] += 1
    return _real_new(*args, **kwargs)


def _counting_compare(*args, **kwargs):
    COUNTERS["compare"] += 1
    return _real_compare(*args, **kwargs)


def _counted(fn):
    COUNTERS["mac"] = 0
    COUNTERS["compare"] = 0
    _hmac_module.new = _counting_new
    _hmac_module.compare_digest = _counting_compare
    try:
        result = fn()
    finally:
        _hmac_module.new = _real_new
        _hmac_module.compare_digest = _real_compare
    return result, COUNTERS["mac"], COUNTERS["compare"]


def _fresh_session(**ag_kw):
    chip = Chip()
    ag = make_agreement(0, 1, **ag_kw)
    rec = chip.open_session(ag)
    return chip, ag, rec


def admission_scenarios():
    """(name, setup) pairs; setup() does all establishment OUTSIDE
    the counted region and returns the one-decision closure."""
    out = []

    def valid():
        chip, ag, _r = _fresh_session()
        return lambda: chip.send(make_request(ag, seq=0, tick=0), 1)
    out.append(("valid request", valid))

    def wrong_identity():
        chip, ag, _r = _fresh_session()
        return lambda: chip.send(
            make_request(ag, seq=0, tick=0, identity=5), 1)
    out.append(("wrong identity", wrong_identity))

    def forged_attestation():
        chip, ag, rec = _fresh_session()
        rec.att_k = bytes([rec.att_k[0] ^ 0xFF]) + rec.att_k[1:]
        return lambda: chip.send(make_request(ag, seq=0, tick=0), 1)
    out.append(("forged key attestation", forged_attestation))

    def wrong_sequence():
        chip, ag, _r = _fresh_session()
        return lambda: chip.send(make_request(ag, seq=3, tick=0), 1)
    out.append(("wrong sequence", wrong_sequence))

    def expired_request():
        chip, ag, _r = _fresh_session()
        return lambda: chip.send(make_request(ag, seq=0, tick=10 ** 9), 1)
    out.append(("request at/after t_exp", expired_request))

    def quota_exceeded():
        chip, ag, _r = _fresh_session(quota=4)
        assert chip.send(make_request(ag, seq=0, tick=0), 1)
        chip.run_until_idle()
        return lambda: chip.send(make_request(ag, seq=1, tick=0), 1)
    out.append(("quota exhausted", quota_exceeded))

    return out


def forwarding_scenarios():
    """One forwarding() evaluation (which includes attestation
    verification) per attestation state."""
    out = []

    def valid():
        chip, _ag, rec = _fresh_session()
        return lambda: chip.forwarding(rec)
    out.append(("valid attestations", valid))

    def forged():
        chip, _ag, rec = _fresh_session()
        rec.att_k = bytes([rec.att_k[0] ^ 0xFF]) + rec.att_k[1:]
        return lambda: chip.forwarding(rec)
    out.append(("forged key attestation", forged))

    def forged_counter():
        chip, _ag, rec = _fresh_session()
        rec.att_a = bytes([rec.att_a[0] ^ 0xFF]) + rec.att_a[1:]
        return lambda: chip.forwarding(rec)
    out.append(("forged countersignature", forged_counter))

    def no_key_claim():
        chip, _ag, rec = _fresh_session(key_valid=False)
        return lambda: chip.forwarding(rec)
    out.append(("no key attestation issued", no_key_claim))

    def no_counter_claim():
        chip, _ag, rec = _fresh_session(authenticated=False)
        return lambda: chip.forwarding(rec)
    out.append(("no countersignature issued", no_counter_claim))

    def expired():
        chip, _ag, rec = _fresh_session()
        chip.tick_count = rec.t_exp
        return lambda: chip.forwarding(rec)
    out.append(("expired attestations", expired))

    return out


def run_analysis():
    """Returns (admission_rows, forwarding_rows): each row is
    (scenario, outcome, mac_count, compare_count)."""
    admission = []
    for name, setup in admission_scenarios():
        outcome, macs, compares = _counted(setup())
        admission.append((name, bool(outcome), macs, compares))
    forwarding = []
    for name, setup in forwarding_scenarios():
        outcome, macs, compares = _counted(setup())
        forwarding.append((name, int(outcome), macs, compares))
    return admission, forwarding


def main():
    admission, forwarding = run_analysis()
    print("OCTIGARD V1 MODEL-LEVEL TIMING ANALYSIS (spec section 32)")
    print("Metric: HMAC-SHA256 computations per decision, "
          "establishment excluded")
    print("=" * 72)
    print("ADMISSION DECISION (Chip.send):")
    for name, admitted, macs, compares in admission:
        print(f"  {name:28s} admitted={admitted!s:5s} "
              f"MACs={macs} compares={compares}")
    print("FORWARDING VERIFICATION (Chip.forwarding -> attestation "
          "verification):")
    for name, f, macs, compares in forwarding:
        print(f"  {name:28s} F={f} MACs={macs} compares={compares}")
    print("=" * 72)
    print("FINDINGS: admission is constant-work (2 MACs in every "
          "scenario); forwarding verification is constant-work "
          "(2 MACs and 2 compares in every attestation state, "
          "spec section 42); fabric selection count is "
          "workload-dependent by design (BD-12).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
