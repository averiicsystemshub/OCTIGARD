#!/usr/bin/env python3
"""
OCTIGARD V1 -- RTL GROUNDWORK CHECKER: GUARD STATE MACHINE (spec 35)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Checks the guard_state_machine SystemVerilog module's transition
logic against the golden model. The module itself cannot be
compiled in this environment (no EDA tools are present, and none
are claimed), so the check runs a bit-accurate Python
transliteration of the module -- written always-block by
always-block from the .sv source -- over a published exhaustive
workload, and compares every outcome against the golden model's
own Guard machine.

THE MODULE IS SEQUENTIAL, so one model operation maps to one or
two module clocks: an operation whose model's history delta passes
through CLEARING (clear, and clear_direct from an open state) takes
one clock into CLEARING and a second, operation-free clock out to
LOCKED. The comparison is therefore on the triple the model itself
defines for each operation: the resting state after the operation,
whether the operation was refused (the model raises AssertionError
and changes nothing), and the exact sequence of states the
operation visited (the model's history delta).

THE WORKLOAD (published here; deterministic, no seed):
  EXHAUSTIVE over the model's six resting states (LOCKED,
  VALIDATING, AUTHORISED, EXECUTING, REVOKING, EXPIRING -- the
  model never rests in CLEARING, which its clear operations only
  traverse) x the nine operations of the Guard method set
  (begin_validation, validate(True), validate(False),
  begin_execution, finish_execution, revoke, expire, clear,
  clear_direct): 54 cases. Each case drives a fresh model Guard to
  the resting state by the legal path, captures its state and
  history, applies the operation (catching AssertionError), and
  compares resting state, refusal and history delta against the
  transliteration run from the same resting state.
  HARDWARE-ONLY: the module's CLEARING state, unreachable as a
  resting state in the model, is pinned on the transliteration
  alone: an operation-free clock leaves it for LOCKED unrefused,
  and each of the nine operations presented in it is refused while
  the traversal still completes to LOCKED -- 10 checks, reported
  separately and never counted as model agreements.

Report: cases compared, agreements, disagreements, the model's
own outcome split (transitioned / refused / no-op), and the
hardware-only check count. Groundwork only: agreement of the
transliteration with the model is evidence the translation is
faithful; it is not synthesis, not timing closure, and not a
silicon claim of any kind.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from octigard import Guard

# State encoding: the model's own order (Guard, range(7)).
LOCKED, VALIDATING, AUTHORISED, EXECUTING, REVOKING, EXPIRING, \
    CLEARING = range(7)

# Operation codes: one per Guard transition method (module header).
EV_BEGIN_VALIDATION = 0
EV_VALIDATE = 1
EV_BEGIN_EXECUTION = 2
EV_FINISH_EXECUTION = 3
EV_REVOKE = 4
EV_EXPIRE = 5
EV_CLEAR = 6
EV_CLEAR_DIRECT = 7

# The nine operations: (name, event code, validate_ok, model call).
OPERATIONS = (
    ("begin_validation", EV_BEGIN_VALIDATION, False,
     lambda g: g.begin_validation()),
    ("validate(True)", EV_VALIDATE, True,
     lambda g: g.validate(True)),
    ("validate(False)", EV_VALIDATE, False,
     lambda g: g.validate(False)),
    ("begin_execution", EV_BEGIN_EXECUTION, False,
     lambda g: g.begin_execution()),
    ("finish_execution", EV_FINISH_EXECUTION, False,
     lambda g: g.finish_execution()),
    ("revoke", EV_REVOKE, False, lambda g: g.revoke()),
    ("expire", EV_EXPIRE, False, lambda g: g.expire()),
    ("clear", EV_CLEAR, False, lambda g: g.clear()),
    ("clear_direct", EV_CLEAR_DIRECT, False,
     lambda g: g.clear_direct()),
)

# Legal paths from LOCKED to each resting state.
_PATHS = {
    LOCKED: (),
    VALIDATING: ("begin_validation",),
    AUTHORISED: ("begin_validation", "validate(True)"),
    EXECUTING: ("begin_validation", "validate(True)",
                "begin_execution"),
    REVOKING: ("begin_validation", "validate(True)", "revoke"),
    EXPIRING: ("begin_validation", "validate(True)", "expire"),
}
_CALLS = {name: call for name, _ev, _ok, call in OPERATIONS}
RESTING_STATES = (LOCKED, VALIDATING, AUTHORISED, EXECUTING,
                  REVOKING, EXPIRING)


def sv_clock(state, event_valid, event, validate_ok):
    """One clock of guard_state_machine.sv, transliterated from its
    always_comb / always_ff pair (rst held low). Returns
    (next_state, refused, entered_clearing)."""
    next_state = state
    refused = 0
    entered_clearing = 0
    if state == CLEARING:
        next_state = LOCKED
        refused = 1 if event_valid else 0
    elif event_valid:
        if event == EV_BEGIN_VALIDATION:
            if state == LOCKED:
                next_state = VALIDATING
            else:
                refused = 1
        elif event == EV_VALIDATE:
            if state == VALIDATING:
                next_state = AUTHORISED if validate_ok else LOCKED
            else:
                refused = 1
        elif event == EV_BEGIN_EXECUTION:
            if state == AUTHORISED:
                next_state = EXECUTING
            else:
                refused = 1
        elif event == EV_FINISH_EXECUTION:
            if state == EXECUTING:
                next_state = AUTHORISED
            else:
                refused = 1
        elif event == EV_REVOKE:
            if state in (AUTHORISED, EXECUTING):
                next_state = REVOKING
            else:
                refused = 1
        elif event == EV_EXPIRE:
            if state in (AUTHORISED, EXECUTING):
                next_state = EXPIRING
            else:
                refused = 1
        elif event == EV_CLEAR:
            if state in (REVOKING, EXPIRING):
                next_state = CLEARING
                entered_clearing = 1
            else:
                refused = 1
        elif event == EV_CLEAR_DIRECT:
            if state != LOCKED:
                next_state = CLEARING
                entered_clearing = 1
        else:
            refused = 1
    return next_state, refused, entered_clearing


def sv_operation(state, event, validate_ok):
    """One model operation run on the module: the operation's clock,
    plus the operation-free clock that completes a CLEARING
    traversal. Returns (resting_state, refused, visited), where
    visited is the sequence of states the operation passed through
    -- the module's form of the model's history delta (empty for a
    refused operation and for clear_direct's LOCKED no-op)."""
    nxt, refused, entered = sv_clock(state, True, event, validate_ok)
    if refused or nxt == state:
        return state, bool(refused), []
    visited = [nxt]
    if entered:
        nxt2, refused2, _e = sv_clock(nxt, False, 0, False)
        assert nxt2 == LOCKED and not refused2
        visited.append(nxt2)
        nxt = nxt2
    return nxt, False, visited


def _model_guard_at(state):
    g = Guard(0)
    for name in _PATHS[state]:
        _CALLS[name](g)
    assert g.state == state
    return g


def run_check():
    """Compare module operations against golden-model outcomes over
    the exhaustive resting-state x operation space, and pin the
    module's CLEARING resting behaviour separately. Returns
    (compared, agreements, disagreements, splits, hw_checks)."""
    compared = agreements = disagreements = 0
    splits = {"transitioned": 0, "refused": 0, "noop": 0}

    for state in RESTING_STATES:
        for _name, event, ok, call in OPERATIONS:
            g = _model_guard_at(state)
            hist_before = len(g.history)
            refused_model = False
            try:
                call(g)
            except AssertionError:
                refused_model = True
            delta = g.history[hist_before:]
            if refused_model:
                splits["refused"] += 1
                assert g.state == state and delta == []
            elif delta:
                splits["transitioned"] += 1
            else:
                splits["noop"] += 1
            m_final, m_refused, m_visited = sv_operation(state, event,
                                                         ok)
            compared += 1
            if (m_final == g.state and m_refused == refused_model
                    and m_visited == delta):
                agreements += 1
            else:
                disagreements += 1

    # Hardware-only: CLEARING as a resting state (module header).
    hw_checks = 0
    nxt, refused, _e = sv_clock(CLEARING, False, 0, False)
    hw_checks += 1 if (nxt == LOCKED and refused == 0) else 0
    for _name, event, ok, _call in OPERATIONS:
        nxt, refused, _e = sv_clock(CLEARING, True, event, ok)
        hw_checks += 1 if (nxt == LOCKED and refused == 1) else 0
    return compared, agreements, disagreements, splits, hw_checks


def main():
    compared, agreements, disagreements, splits, hw = run_check()
    print("OCTIGARD V1 RTL GROUNDWORK CHECK -- GUARD STATE MACHINE "
          "(spec 35)")
    print("=" * 72)
    print(f"guard_state_machine vs golden model over the exhaustive "
          f"resting-state x operation space: {compared} cases, "
          f"{agreements} agreements, {disagreements} disagreements")
    print(f"model output split: {splits}")
    print(f"hardware-only CLEARING checks passed: {hw}/10")
    return 0 if disagreements == 0 and hw == 10 else 1


if __name__ == "__main__":
    sys.exit(main())
