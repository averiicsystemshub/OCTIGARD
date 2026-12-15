#!/usr/bin/env python3
"""
OCTIGARD V1 -- RTL GROUNDWORK CHECKER (spec section 30)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Checks the guard_admission SystemVerilog module's decision logic
against the golden model. The module itself cannot be compiled in
this environment (no EDA tools are present, and none are claimed),
so the check runs a bit-accurate Python transliteration of the
module -- written assign-by-assign from the .sv source, with the
same field widths and the same comparison structure -- over the
published randomised guard workload (the U-14 distribution, seed
42, the same 10,000 cases as test T-RAND-GUARD), and compares its
decision against the golden model's own admission outcome
(Chip.send on a freshly opened session) for every case.

The workload's cases are built valid and then mutated in up to two
of the eight condition fields, so the comparison exercises every
condition's accept and deny side. In these cases all evidence
claims are valid and the attestations verify, so att_k_valid /
att_a_valid / src_ok / dst_ok / ctx_ok are 1 -- the same values the
model's freshly established session presents.

Report: cases compared, agreements, disagreements. Groundwork
only: agreement of the transliteration with the model is evidence
the translation is faithful; it is not synthesis, not timing
closure, and not a silicon claim of any kind.
"""

import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from octigard import Chip, Guard
from test_octigard import _guard_case_stream

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF


def _job_id(job):
    """The fixed-width identifier encoding of a job (the module's
    req_job / ag_job fields): CRC-32 of the model's job string."""
    return zlib.crc32(str(job).encode("utf-8")) & M32


def sv_admit(*, session_open, session_authorised, id_attested,
             key_claim, auth_claim, att_k_valid, att_a_valid, ctx_ok,
             src_ok, dst_ok, req_identity, req_job, req_src, req_dst,
             req_class, req_epoch, req_seq, req_tick, req_nbytes,
             ag_source, ag_job, ag_src, ag_dst, ag_class, ag_epoch,
             next_seq, t_exp, quota_used, quota):
    """Bit-accurate transliteration of guard_admission.sv. Each
    statement mirrors one assign in the module, at the module's
    field widths."""
    req_identity &= 0x7
    ag_source &= 0x7
    req_src &= 0x7
    req_dst &= 0x7
    ag_src &= 0x7
    ag_dst &= 0x7
    req_job &= M32
    ag_job &= M32
    req_class &= M32
    ag_class &= M32
    req_epoch &= M32
    ag_epoch &= M32
    req_seq &= M32
    next_seq &= M32
    req_nbytes &= M32
    quota_used &= M32
    quota &= M32
    req_tick &= M64
    t_exp &= M64
    i_bit = 1 if (id_attested and req_identity == ag_source) else 0
    k_bit = 1 if (key_claim and att_k_valid) else 0
    a_bit = 1 if (auth_claim and att_a_valid) else 0
    lv = i_bit & k_bit & a_bit & (1 if src_ok else 0)
    g_bit = 1 if (req_src == ag_src and req_dst == ag_dst) else 0
    t_bit = 1 if (req_tick < t_exp) else 0
    c_bit = 1 if (ctx_ok and req_job == ag_job
                  and req_class == ag_class) else 0
    lc = g_bit & (1 if dst_ok else 0) & t_bit & c_bit
    sess = 1 if (req_epoch == ag_epoch and req_seq == next_seq) else 0
    quota_ok = 1 if ((quota_used + req_nbytes) & M32) <= quota else 0
    return 1 if (session_open and session_authorised
                 and lv and lc and sess and quota_ok) else 0


def run_check(cases=10000):
    """Compare module decisions against golden-model outcomes over
    the published workload. Returns (compared, agreements,
    disagreements)."""
    compared = agreements = disagreements = 0
    for ag, req, _expected in _guard_case_stream():
        if compared >= cases:
            break
        chip = Chip()
        rec = chip.open_session(ag)
        # Capture the session state the decision is made against
        # BEFORE the model's send consumes it (send advances
        # next_seq and charges quota).
        pre = {
            "session_authorised": 1 if rec.authorised else 0,
            "att_k_valid": 1 if chip._att_k_valid(rec) else 0,
            "att_a_valid": 1 if chip._att_a_valid(rec) else 0,
            "src_ok": 1 if rec.src_state in (Guard.AUTHORISED,
                                             Guard.EXECUTING) else 0,
            "dst_ok": 1 if rec.dst_state in (Guard.AUTHORISED,
                                             Guard.EXECUTING) else 0,
            "next_seq": rec.next_seq, "t_exp": rec.t_exp,
            "quota_used": rec.quota_used,
        }
        model = chip.send(req, 1)
        module = sv_admit(
            session_open=1,
            id_attested=1 if ag.id_attested else 0,
            key_claim=1 if ag.key_valid else 0,
            auth_claim=1 if ag.authenticated else 0,
            ctx_ok=1 if ag.ctx_ok else 0,
            req_identity=req.identity, req_job=_job_id(req.job),
            req_src=req.source, req_dst=req.dest,
            req_class=req.classification, req_epoch=req.epoch,
            req_seq=req.seq, req_tick=req.tick, req_nbytes=req.nbytes,
            ag_source=ag.source, ag_job=_job_id(ag.job),
            ag_src=ag.source, ag_dst=ag.dest, ag_class=ag.classification,
            ag_epoch=ag.epoch, quota=ag.quota, **pre)
        compared += 1
        if bool(module) == bool(model):
            agreements += 1
        else:
            disagreements += 1
    return compared, agreements, disagreements


def main():
    compared, agreements, disagreements = run_check()
    print("OCTIGARD V1 RTL GROUNDWORK CHECK (spec section 30)")
    print("=" * 72)
    print(f"guard_admission vs golden model over the published guard "
          f"workload (seed 42): {compared} cases, {agreements} "
          f"agreements, {disagreements} disagreements")
    return 0 if disagreements == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
