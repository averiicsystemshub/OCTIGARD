#!/usr/bin/env python3
"""
OCTIGARD V1 -- RTL GROUNDWORK CHECKER: REGION-TABLE WALK (spec 37)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Checks the region_table_walk SystemVerilog module's walk logic
against the golden model. The module itself cannot be compiled in
this environment (no EDA tools are present, and none are claimed),
so the check runs a bit-accurate Python transliteration of the
module -- written statement-by-statement from the .sv source --
over a published deterministic workload, and compares every output
against the golden model: authorised against
Memory._authorised over the whole table, and hit_index against
the first region that admits on its own (a one-region Memory per
region, scanned in table order -- the model's loop order).

THE MODULE CARRIES N_SLOTS = 8 SLOTS (its default parameter);
tables below that size are padded with invalid slots, which must
never admit. Tables larger than the slot count are outside the
module's stated contract and are not in this workload.

THE WORKLOAD (published here; deterministic, no seed):
  A. FIVE TABLES x REQUEST JOBS {J, K, X} x EVERY ADDRESS 0..260:
     (0) the empty table; (1) a single region J = [0, 128);
     (2) the model's published two-region table of spec section 22
     (the section 34 workload's table, verbatim); (3) three
     overlapping regions -- J = [0, 256), J = [64, 192),
     K = [128, 256) -- where first-hit order is observable;
     (4) an empty region, a gap, two regions over one interval
     under different jobs, and a short top region.
     5 x 3 x 261 = 3,915 cases.
  B. A FULL EIGHT-SLOT TABLE: eight 32-byte regions tiling
     [0, 256), job J on every slot except slot 5 (job K);
     request jobs {J, K} x addresses {every aligned address
     0..256, plus 1, 2, 3, 260}: 2 x 69 = 138 cases. This pins
     the walk at the module's full slot count, including a hit
     in the last slot and hits past a job-mismatched slot.

Report: cases compared, agreements, disagreements, and the
model's own authorised split over the whole workload. A case
agrees only if authorised AND the first-hit index both match.
Groundwork only: agreement of the transliteration with the model
is evidence the translation is faithful; it is not synthesis,
not timing closure, and not a silicon claim of any kind.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from octigard import Memory

N_SLOTS = 8

# Workload A tables: (job, start, length, classification).
TABLES_A = (
    (),
    (("J", 0, 128, 1),),
    (("J", 0, 128, 1), ("K", 128, 256, 2)),
    (("J", 0, 256, 1), ("J", 64, 128, 1), ("K", 128, 128, 2)),
    (("J", 0, 0, 1), ("J", 32, 32, 1), ("X", 64, 64, 1),
     ("J", 64, 64, 1), ("K", 240, 16, 2)),
)
JOBS_A = ("J", "K", "X")
ADDRS_A = range(0, 261)

# Workload B: the full eight-slot tiling table.
TABLE_B = tuple(
    ("K" if i == 5 else "J", i * 32, 32, 1) for i in range(8))
JOBS_B = ("J", "K")
ADDRS_B = tuple(range(0, 257, 4)) + (1, 2, 3, 260)


def sv_walk(*, addr, slots):
    """Bit-accurate transliteration of region_table_walk.sv.
    Each statement mirrors the module's always_comb walk, at the
    module's field widths (address fields 32 bits, end sums
    33 bits). `slots` is the full N_SLOTS array of
    (valid, job_match, start, length)."""
    addr &= 0xFFFFFFFF
    aligned = 1 if (addr & 0b11) == 0 else 0
    authorised = 0
    hit_found = 0
    hit_index = 0
    for i, (valid, job_match, start, length) in enumerate(slots):
        start &= 0xFFFFFFFF
        length &= 0xFFFFFFFF
        region_end = start + length
        addr_end = addr + 4
        in_interval = 1 if (addr >= start
                            and addr_end <= region_end) else 0
        slot_auth = (1 if valid else 0) & (1 if job_match else 0) \
            & aligned & in_interval
        if slot_auth and not hit_found:
            hit_found = 1
            hit_index = i
            authorised = 1
    return {"aligned": aligned, "authorised": authorised,
            "hit_found": hit_found, "hit_index": hit_index}


def _slots_for(regions, job):
    """Build the module's full slot array for a model table and a
    request job: real regions in table order, the rest invalid."""
    slots = []
    for (rjob, start, length, _cls) in regions:
        slots.append((True, job == rjob, start, length))
    while len(slots) < N_SLOTS:
        slots.append((False, False, 0, 0))
    return slots


def _expected(regions, job, addr):
    """Golden-model expectation: authorised from the whole-table
    Memory, first-hit index from one-region Memorys in order."""
    mem = Memory(0)
    for (rjob, start, length, cls) in regions:
        mem.add_region(rjob, start, length, cls)
    authorised = mem._authorised(job, addr)
    hit = -1
    for i, (rjob, start, length, cls) in enumerate(regions):
        one = Memory(0)
        one.add_region(rjob, start, length, cls)
        if one._authorised(job, addr):
            hit = i
            break
    return authorised, hit


def run_check():
    """Compare module decisions against golden-model outcomes over
    workloads A and B. Returns (compared, agreements,
    disagreements, splits) where splits counts the model's own
    authorised outcomes over the whole workload."""
    compared = agreements = disagreements = 0
    splits = {"authorised": 0}

    def compare(regions, job, addr):
        nonlocal compared, agreements, disagreements
        compared += 1
        exp_auth, exp_hit = _expected(regions, job, addr)
        splits["authorised"] += 1 if exp_auth else 0
        got = sv_walk(addr=addr, slots=_slots_for(regions, job))
        got_hit = got["hit_index"] if got["hit_found"] else -1
        if (1 if exp_auth else 0) == got["authorised"] \
                and exp_hit == got_hit:
            agreements += 1
        else:
            disagreements += 1

    for regions in TABLES_A:
        for job in JOBS_A:
            for addr in ADDRS_A:
                compare(regions, job, addr)
    for job in JOBS_B:
        for addr in ADDRS_B:
            compare(TABLE_B, job, addr)
    return compared, agreements, disagreements, splits


def main():
    compared, agreements, disagreements, splits = run_check()
    print("OCTIGARD V1 RTL GROUNDWORK CHECK -- REGION-TABLE WALK "
          "(spec 37)")
    print("=" * 72)
    print(f"region_table_walk vs golden model over the published "
          f"tables: {compared} cases, {agreements} agreements, "
          f"{disagreements} disagreements")
    print(f"model output split: authorised in {splits['authorised']}")
    return 0 if disagreements == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
