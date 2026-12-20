#!/usr/bin/env python3
"""
OCTIGARD V1 -- RTL GROUNDWORK CHECKER: MEMORY ADMISSION (spec 34)
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Checks the memory_admission SystemVerilog module's decision logic
against the golden model. The module itself cannot be compiled in
this environment (no EDA tools are present, and none are claimed),
so the check runs a bit-accurate Python transliteration of the
module -- written assign-by-assign from the .sv source -- over a
published deterministic workload, and compares every output against
the golden model's own memory admission decision
(Memory._authorised).

THE MODULE CARRIES ONE REGION SLOT; the model's region table admits
if any region admits, so for a multi-region table the check composes
the module's decision as the OR over the table's slots -- the same
composition the module header states.

THE WORKLOAD (published here; deterministic, no seed):
  A. THE MODEL'S PUBLISHED TABLE -- the two regions of the U-14
     memory workload (spec section 22): J = [0, 128) class 1 and
     K = [128, 256) class 2 on one cell. Request jobs {J, K, X}
     (X owns no region) against every address 0..260 -- past the
     top of memory, so the interval edges at 128 and 256 and the
     out-of-range addresses are all exercised: 3 x 261 = 783 cases,
     each compared against the two-region model Memory.
  B. SINGLE-REGION BOUNDARY SWEEP -- region starts {0, 4, 128,
     252, 256} x lengths {0, 4, 8, 128, 256} x job match {yes, no}
     x 21 addresses chosen on and around the interval edges
     (unaligned 1/2/3/5/253/255/257, edge-aligned 0/4/8/124/128/
     132/252/256/260/264, and past-the-top 384/512): 1,050 cases,
     each compared against a one-region model Memory. Length 0
     pins the empty region (admits nothing); the unaligned
     addresses pin condition (4) independently of containment.

Report: cases compared, agreements, disagreements, and the model's
own authorised split over the whole workload. Groundwork only:
agreement of the transliteration with the model is evidence the
translation is faithful; it is not synthesis, not timing closure,
and not a silicon claim of any kind.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from octigard import Memory

# Workload A: the published two-region table (spec section 22).
TABLE = (("J", 0, 128, 1), ("K", 128, 256, 2))
JOBS_A = ("J", "K", "X")
ADDRS_A = range(0, 261)

# Workload B: single-region boundary sweep.
STARTS_B = (0, 4, 128, 252, 256)
LENGTHS_B = (0, 4, 8, 128, 256)
ADDRS_B = (0, 1, 2, 3, 4, 5, 8, 124, 127, 128, 129, 132, 252, 253,
           255, 256, 257, 260, 264, 384, 512)


def sv_decide(*, job_match, addr, region_start, region_length):
    """Bit-accurate transliteration of memory_admission.sv. Each
    statement mirrors one assign in the module, at the module's
    field widths (address fields 32 bits, end sums 33 bits)."""
    addr &= 0xFFFFFFFF
    region_start &= 0xFFFFFFFF
    region_length &= 0xFFFFFFFF
    aligned = 1 if (addr & 0b11) == 0 else 0
    region_end = region_start + region_length   # 33-bit in the module
    addr_end = addr + 4                         # 33-bit in the module
    in_interval = 1 if (addr >= region_start
                        and addr_end <= region_end) else 0
    authorised = (1 if job_match else 0) & aligned & in_interval
    return {"aligned": aligned, "in_interval": in_interval,
            "authorised": authorised}


def _module_table_decision(regions, job, addr):
    """The module composed over a region table: the OR of the
    per-region decisions, as the module header states."""
    auth = 0
    for (rjob, start, length, _cls) in regions:
        d = sv_decide(job_match=(job == rjob), addr=addr,
                      region_start=start, region_length=length)
        auth |= d["authorised"]
    return auth


def run_check():
    """Compare module decisions against golden-model outcomes over
    workloads A and B. Returns (compared, agreements,
    disagreements, splits) where splits counts the model's own
    authorised outcomes over the whole workload."""
    compared = agreements = disagreements = 0
    splits = {"authorised": 0}

    def compare(model_auth, module_auth):
        nonlocal compared, agreements, disagreements
        compared += 1
        splits["authorised"] += 1 if model_auth else 0
        if (1 if model_auth else 0) == module_auth:
            agreements += 1
        else:
            disagreements += 1

    # A: the published two-region table.
    mem = Memory(0)
    for (job, start, length, cls) in TABLE:
        mem.add_region(job, start, length, cls)
    for job in JOBS_A:
        for addr in ADDRS_A:
            compare(mem._authorised(job, addr),
                    _module_table_decision(TABLE, job, addr))

    # B: single-region boundary sweep.
    for start in STARTS_B:
        for length in LENGTHS_B:
            mem_b = Memory(0)
            mem_b.add_region("J", start, length, 1)
            for match in (True, False):
                job = "J" if match else "X"
                for addr in ADDRS_B:
                    compare(mem_b._authorised(job, addr),
                            sv_decide(job_match=match, addr=addr,
                                      region_start=start,
                                      region_length=length)
                            ["authorised"])
    return compared, agreements, disagreements, splits


def main():
    compared, agreements, disagreements, splits = run_check()
    print("OCTIGARD V1 RTL GROUNDWORK CHECK -- MEMORY ADMISSION (spec 34)")
    print("=" * 72)
    print(f"memory_admission vs golden model over the published "
          f"table and boundary sweep: {compared} cases, "
          f"{agreements} agreements, {disagreements} disagreements")
    print(f"model output split: authorised in {splits['authorised']}")
    return 0 if disagreements == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
