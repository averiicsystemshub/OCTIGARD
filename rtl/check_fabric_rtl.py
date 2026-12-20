#!/usr/bin/env python3
"""
OCTIGARD V1 -- RTL GROUNDWORK CHECKER: FABRIC FORWARDING (spec 33)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Checks the fabric_forwarding SystemVerilog module's decision logic
against the golden model. The module itself cannot be compiled in
this environment (no EDA tools are present, and none are claimed),
so the check runs a bit-accurate Python transliteration of the
module -- written assign-by-assign from the .sv source -- over the
decision's ENTIRE input space, and compares every output against
the golden model's own live forwarding decision (Chip.lv_live,
Chip.lc_live, Chip.forwarding, Connect.gate) and the fabric phase's
B2 gate as Chip.tick applies it, for every case.

THE WORKLOAD (published here; deterministic, no seed): the decision
has twelve boolean inputs -- the three LV claim bits, the two G-13
attestation-validity bits, the LC context bit, the two guard
endpoint-state bits, R_n > 0, Q_n, and the two B2 snapshot bits --
so the workload is the exhaustive enumeration of all 2^12 = 4,096
input combinations. Each combination is realised on a live connect
record of the golden model:

  * the claim and context bits are the agreement's own fields at
    establishment;
  * the attestation-validity bits are realised independently of the
    claims by placing, under the harness's own keys, either the
    correct MAC or a forged all-zero MAC in each attestation slot
    (the countersignature is computed over whichever key attestation
    the record carries, so att_a_valid is settable independently of
    att_k_valid) -- and each realised bit is read back through the
    model's own _att_k_valid / _att_a_valid before the comparison,
    so a combination the harness failed to realise is an error,
    not a silent pass;
  * the endpoint-state bits are the endpoint guard machines' states
    (AUTHORISED for 1, LOCKED for 0);
  * R_n > 0 is realised as R_n = 5 / R_n = 0; Q_n and the B2
    snapshots are the record's own fields.

The model's fabric-phase outcome (move_ok / quench_event) is taken
in the order Chip.tick applies it: F first; under F = 1, a B2 of
0.5 quenches this event only, a B2 of 0 leaves the transfer out,
and a B2 of 1 puts the transfer in the feasible set.

Report: cases compared, agreements, disagreements, and the exact
output splits. Groundwork only: agreement of the transliteration
with the model is evidence the translation is faithful; it is not
synthesis, not timing closure, and not a silicon claim of any kind.
"""

import hashlib
import hmac
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from octigard import Agreement, Chip, Guard

# Deterministic provisioning for the harness chips: reproducible
# runs, and the harness needs the keys to place attestation MACs.
_KEYS = {i: hashlib.sha256(f"OCTIGARD-RTL-FABRIC-{i}".encode()).digest()
         for i in range(8)}

# The twelve decision inputs, in enumeration order.
INPUTS = ("id_attested", "key_claim", "auth_claim",
          "att_k_valid", "att_a_valid", "ctx_ok",
          "src_ok", "dst_ok", "r_pos", "quell_q",
          "snap_src", "snap_dst")


def sv_decide(*, id_attested, key_claim, auth_claim, att_k_valid,
              att_a_valid, ctx_ok, src_ok, dst_ok, r_count, quell_q,
              snap_src, snap_dst):
    """Bit-accurate transliteration of fabric_forwarding.sv. Each
    statement mirrors one assign in the module, at the module's
    field widths."""
    r_count &= 0xFFFFFFFF
    r_pos = 1 if r_count != 0 else 0
    claims = (1 if id_attested else 0) & (1 if key_claim else 0) \
        & (1 if auth_claim else 0)
    att_verified = (1 if att_k_valid else 0) & (1 if att_a_valid else 0)
    lv = claims & att_verified & (1 if src_ok else 0)
    lc = (1 if dst_ok else 0) & r_pos & (1 if ctx_ok else 0)
    gate_n = (1 if quell_q else 0) & r_pos
    fwd = lv & lc & r_pos & (1 if quell_q else 0)
    b2_one = (1 if snap_src else 0) & (1 if snap_dst else 0)
    b2_disagree = (1 if snap_src else 0) ^ (1 if snap_dst else 0)
    move_ok = fwd & b2_one
    quench_event = fwd & b2_disagree
    return {"lv": lv, "lc": lc, "gate_n": gate_n, "fwd": fwd,
            "move_ok": move_ok, "quench_event": quench_event}


def _realise(bits):
    """Build one live connect record realising the input bits, and
    return (chip, rec). Raises if a realised attestation-validity
    bit does not read back as intended through the model."""
    v = dict(zip(INPUTS, bits))
    chip = Chip(guard_keys=_KEYS)
    ag = Agreement(1, "J", 0, 1, 1, 4096, 10 ** 9,
                   id_attested=bool(v["id_attested"]),
                   key_valid=bool(v["key_claim"]),
                   authenticated=bool(v["auth_claim"]),
                   ctx_ok=bool(v["ctx_ok"]))
    rec = chip.open_session(ag)
    # Attestation validity, set independently of the claims: the
    # correct MAC or a forged all-zero MAC in each slot. The
    # countersignature is computed over the key attestation the
    # record now carries, so the two bits are independent.
    body = chip._record_bytes(rec)
    if v["att_k_valid"]:
        rec.att_k = hmac.new(_KEYS[0], b"K" + body,
                             hashlib.sha256).digest()
    else:
        rec.att_k = b"\x00" * 32
    if v["att_a_valid"]:
        rec.att_a = hmac.new(_KEYS[1], b"A" + body + rec.att_k,
                             hashlib.sha256).digest()
    else:
        rec.att_a = b"\x00" * 32
    if chip._att_k_valid(rec) != bool(v["att_k_valid"]) \
            or chip._att_a_valid(rec) != bool(v["att_a_valid"]):
        raise AssertionError(f"attestation bits not realised: {v}")
    # Endpoint guard states, lifetime, QUELL state, B2 snapshots.
    rec.src_guard.state = Guard.AUTHORISED if v["src_ok"] else Guard.LOCKED
    rec.dst_guard.state = Guard.AUTHORISED if v["dst_ok"] else Guard.LOCKED
    rec.R = 5 if v["r_pos"] else 0
    rec.Q = 1 if v["quell_q"] else 0
    rec.snap_src = 1 if v["snap_src"] else 0
    rec.snap_dst = 1 if v["snap_dst"] else 0
    return chip, rec


def _model_decision(chip, rec):
    """The golden model's decision for the record, with the fabric
    phase's B2 gate applied in Chip.tick's order."""
    lv = chip.lv_live(rec)
    lc = chip.lc_live(rec)
    fwd = chip.forwarding(rec)
    gate_n = rec.gate()
    if fwd != 1:
        move_ok = 0
        quench_event = 0
    else:
        snap_sum = rec.snap_src + rec.snap_dst
        quench_event = 1 if snap_sum == 1 else 0
        move_ok = 1 if snap_sum == 2 else 0
    return {"lv": lv, "lc": lc, "gate_n": gate_n, "fwd": fwd,
            "move_ok": move_ok, "quench_event": quench_event}


def run_check():
    """Compare module decisions against golden-model outcomes over
    the exhaustive 4,096-combination workload. Returns (compared,
    agreements, disagreements, splits) where splits counts the
    model's own outputs over the workload."""
    compared = agreements = disagreements = 0
    splits = {"fwd": 0, "move_ok": 0, "quench_event": 0}
    for n in range(1 << len(INPUTS)):
        bits = tuple((n >> i) & 1 for i in range(len(INPUTS)))
        v = dict(zip(INPUTS, bits))
        chip, rec = _realise(bits)
        model = _model_decision(chip, rec)
        module = sv_decide(
            id_attested=v["id_attested"], key_claim=v["key_claim"],
            auth_claim=v["auth_claim"], att_k_valid=v["att_k_valid"],
            att_a_valid=v["att_a_valid"], ctx_ok=v["ctx_ok"],
            src_ok=v["src_ok"], dst_ok=v["dst_ok"],
            r_count=5 if v["r_pos"] else 0, quell_q=v["quell_q"],
            snap_src=v["snap_src"], snap_dst=v["snap_dst"])
        compared += 1
        if module == model:
            agreements += 1
        else:
            disagreements += 1
        for k in splits:
            splits[k] += model[k]
    return compared, agreements, disagreements, splits


def main():
    compared, agreements, disagreements, splits = run_check()
    print("OCTIGARD V1 RTL GROUNDWORK CHECK -- FABRIC FORWARDING (spec 33)")
    print("=" * 72)
    print(f"fabric_forwarding vs golden model over the exhaustive "
          f"input space (2^12): {compared} cases, {agreements} "
          f"agreements, {disagreements} disagreements")
    print(f"model output splits: F=1 in {splits['fwd']}, "
          f"move_ok in {splits['move_ok']}, "
          f"quench_event in {splits['quench_event']}")
    return 0 if disagreements == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
