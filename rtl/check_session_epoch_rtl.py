#!/usr/bin/env python3
"""
OCTIGARD V1 -- RTL GROUNDWORK CHECKER: SESSION / EPOCH BLOCK (spec 36)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Checks the session_epoch SystemVerilog module's lifetime logic
against the golden model. The module itself cannot be compiled in
this environment (no EDA tools are present, and none are claimed),
so the check runs a bit-accurate Python transliteration of the
module -- written always-block by always-block from the .sv
source -- over a published exhaustive workload, and compares every
outcome against the golden model's own Chip.

THE WORKLOAD (published here; deterministic, no seed). Every case
builds a live connect record on a fresh Chip (established with a
destination fault, so the record is unauthorised and the fabric
phase can never move its packets -- the tick's effect on the
record is then exactly the clock and expiry phases this block
translates), sets the record's R_n through its TTL request, its
in-flight count directly on the record, and the chip epoch
directly, then applies one operation and compares the triple the
model defines for it: the record's open flag and R_n afterwards,
the chip epoch afterwards, and the packets the operation cleared
under its cause (the model's packets_cleared[cause] delta, with
the cause itself). The module side is initialised to the same
state and clocked once with the same operation.

  A. TICK: open {no, yes} x R_0 {0, 1, 2, 4} x record epoch {1, 2}
     x chip epoch {1, 2} x in-flight {0, 1, 3} -- 96 cases.
  B. EPOCH ADVANCE (authority satisfied): open {no, yes} x record
     epoch {1, 2} x chip epoch {1, 2} x new epoch {1, 2, 3}
     x in-flight {0, 1, 3} x R_0 {0, 3} -- 144 cases.
  C. EPOCH ADVANCE DENIED BY THE AUTHORITY (a chip running with
     section 26 enforcement on, the advance presented with no
     proof): open {no, yes} x new epoch {2, 3}, record epoch 1,
     chip epoch 1, R_0 3, in-flight 1 -- 4 cases, compared against
     the model's denied advance (epoch unmoved, record untouched)
     and the transliteration's auth_ok = 0 refusal.

Report: cases compared, agreements, disagreements, and the
model's own outcome split. Groundwork only: agreement of the
transliteration with the model is evidence the translation is
faithful; it is not synthesis, not timing closure, and not a
silicon claim of any kind.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from octigard import Chip, Packet, authority_mac, make_agreement

OP_TICK = 0
OP_ADVANCE = 1
CAUSE_NONE, CAUSE_EXPIRY, CAUSE_EPOCH = 0, 1, 2

_AUTH_KEY = bytes([77]) * 32


def sv_step(state, op, new_epoch, auth_ok, inflight):
    """One clock of session_epoch.sv, transliterated from its
    always_comb / always_ff pair (rst held low, load_valid low).
    State is (rec_open, r_value, chip_epoch, rec_epoch). Returns
    (next_state, cleared_count, clear_cause, advance_done,
    advance_refused)."""
    rec_open, r_value, chip_epoch, rec_epoch = state
    next_open, next_r = rec_open, r_value
    next_chip_epoch, next_rec_epoch = chip_epoch, rec_epoch
    cleared, cause = 0, CAUSE_NONE
    adv_done = adv_refused = False
    if op == OP_TICK:
        if rec_open:
            next_r = r_value - 1 if r_value > 0 else 0
            if next_r == 0:
                next_open = False
                cleared, cause = inflight, CAUSE_EXPIRY
    else:
        if (not auth_ok) or new_epoch <= chip_epoch:
            adv_refused = True
        else:
            adv_done = True
            next_chip_epoch = new_epoch
            if rec_open and rec_epoch < new_epoch:
                next_open = False
                cleared, cause = inflight, CAUSE_EPOCH
    return (next_open, next_r, next_chip_epoch, next_rec_epoch), \
        cleared, cause, adv_done, adv_refused


def _model_record(chip_epoch, rec_epoch, r0, inflight, want_open,
                  require_authority=False):
    """A fresh chip holding one record in the published state."""
    if require_authority:
        chip = Chip(authority_key=_AUTH_KEY, require_authority=True)
    else:
        chip = Chip()
    ag = make_agreement(0, 1, quota=4096, job="J", epoch=rec_epoch,
                        ttl_req=r0)
    if require_authority:
        proof = authority_mac(_AUTH_KEY, "open", ag.epoch,
                              repr(ag.job), ag.source, ag.dest,
                              ag.classification, ag.quota, ag.expiry)
        rec = chip.open_session(ag, dst_fault=True, proof=proof)
    else:
        rec = chip.open_session(ag, dst_fault=True)
    assert rec is not None and rec.R == r0 and not rec.authorised
    if inflight:
        rec.outstanding = Packet(0, 1, 1, rec_epoch, 0, 0xAA)
        rec.batch = [Packet(0, 1, 1, rec_epoch, i + 1, 0xBB)
                     for i in range(inflight - 1)]
    assert rec.inflight_count() == inflight
    if not want_open:
        rec.open = False
    chip.epoch = chip_epoch
    return chip, rec


def _compare(state0, model, sv):
    (m_open, m_r, m_epoch, m_cleared, m_cause, m_done, m_refused) = model
    (s_state, s_cleared, s_cause, s_done, s_refused) = sv
    s_open, s_r, s_epoch, _s_rec_epoch = s_state
    return (m_open == s_open and m_r == s_r and m_epoch == s_epoch
            and m_cleared == s_cleared and m_cause == s_cause
            and m_done == s_done and m_refused == s_refused)


def run_check():
    """Compare module operations against golden-model outcomes over
    the published workload. Returns (compared, agreements,
    disagreements, splits)."""
    compared = agreements = disagreements = 0
    splits = {"tick_expiry_close": 0, "advance_done": 0,
              "advance_refused_order": 0, "advance_denied_auth": 0}

    # A. TICK
    for want_open in (False, True):
        for r0 in (0, 1, 2, 4):
            for rec_epoch in (1, 2):
                for chip_epoch in (1, 2):
                    for inflight in (0, 1, 3):
                        chip, rec = _model_record(
                            chip_epoch, rec_epoch, r0, inflight,
                            want_open)
                        chip.tick()
                        m_cleared = chip.packets_cleared["expiry"]
                        # The cause the model acted under: a tick
                        # closes an open record exactly when its
                        # decremented R_n reaches 0.
                        closed = want_open and not rec.open
                        m_cause = CAUSE_EXPIRY if closed else CAUSE_NONE
                        m_cleared = m_cleared if closed else 0
                        if closed:
                            splits["tick_expiry_close"] += 1
                        model = (rec.open, rec.R, chip.epoch, m_cleared,
                                 m_cause, False, False)
                        sv = sv_step((want_open, r0, chip_epoch,
                                      rec_epoch),
                                     OP_TICK, 0, True, inflight)
                        compared += 1
                        if _compare(None, model, sv):
                            agreements += 1
                        else:
                            disagreements += 1

    # B. EPOCH ADVANCE, authority satisfied
    for want_open in (False, True):
        for rec_epoch in (1, 2):
            for chip_epoch in (1, 2):
                for new_epoch in (1, 2, 3):
                    for inflight in (0, 1, 3):
                        for r0 in (0, 3):
                            chip, rec = _model_record(
                                chip_epoch, rec_epoch, r0, inflight,
                                want_open)
                            done = chip.advance_epoch(new_epoch)
                            closed = want_open and not rec.open
                            m_cleared = chip.packets_cleared["epoch"] \
                                if closed else 0
                            m_cause = CAUSE_EPOCH if closed \
                                else CAUSE_NONE
                            if done:
                                splits["advance_done"] += 1
                            else:
                                splits["advance_refused_order"] += 1
                            model = (rec.open, rec.R, chip.epoch,
                                     m_cleared, m_cause, bool(done),
                                     not done)
                            sv = sv_step((want_open, r0, chip_epoch,
                                          rec_epoch),
                                         OP_ADVANCE, new_epoch, True,
                                         inflight)
                            compared += 1
                            if _compare(None, model, sv):
                                agreements += 1
                            else:
                                disagreements += 1

    # C. EPOCH ADVANCE denied by the authority
    for want_open in (False, True):
        for new_epoch in (2, 3):
            chip, rec = _model_record(1, 1, 3, 1, want_open,
                                      require_authority=True)
            done = chip.advance_epoch(new_epoch)   # no proof: denied
            splits["advance_denied_auth"] += 0 if done else 1
            model = (rec.open, rec.R, chip.epoch, 0, CAUSE_NONE,
                     False, True)
            sv = sv_step((want_open, 3, 1, 1), OP_ADVANCE, new_epoch,
                         False, 1)
            compared += 1
            if (not done) and _compare(None, model, sv):
                agreements += 1
            else:
                disagreements += 1

    return compared, agreements, disagreements, splits


def main():
    compared, agreements, disagreements, splits = run_check()
    print("OCTIGARD V1 RTL GROUNDWORK CHECK -- SESSION / EPOCH BLOCK "
          "(spec 36)")
    print("=" * 72)
    print(f"session_epoch vs golden model over the published "
          f"workload: {compared} cases, {agreements} agreements, "
          f"{disagreements} disagreements")
    print(f"model output split: {splits}")
    return 0 if disagreements == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
