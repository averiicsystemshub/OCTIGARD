// ==========================================================================
// OCTIGARD V1 -- RTL GROUNDWORK: REGION-TABLE WALK
// By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
//
// STATUS: GROUNDWORK. This module is a synthesizable-form description
// of the region-table search of one cell's local memory, written to
// be checked against the golden model (octigard.py). It has NOT
// been synthesised, has NOT been through any EDA flow, and supports
// no claim about timing, area, or silicon (spec sections 25 item 1
// and 37). Its purpose is narrower and verifiable: the table search
// the model performs in Memory._authorised (spec section 6) --
// walk the region list in order and admit if any region admits --
// translated into register-transfer form as a fixed-slot parallel
// walk with first-match selection, checked against the golden model
// over a published workload (check_region_table_rtl.py;
// test T-RTL-06).
//
// This is the SIXTH translated block. memory_admission (spec
// section 34) translated the per-region decision and stated the
// table search as the OR of that decision over the table's slots,
// explicitly not translating the walk itself. This block is that
// walk. The per-region decision inside each slot is section 34's,
// term for term; nothing in this block changes it.
//
// TRANSLATION NOTES -- what maps, and what is an input and why:
//   * The model's region table is an unbounded list. Hardware
//     carries a fixed number of slots: N_SLOTS is a module
//     parameter (default 8), and the block's contract covers
//     tables of at most N_SLOTS regions. A table larger than the
//     instantiated slot count is outside this block's contract and
//     must be sized by the integrator -- a hardware bound the
//     model does not impose, stated here, not hidden. Unused
//     slots carry slot_valid = 0 and never admit.
//   * Walk order is table order. The model returns on the FIRST
//     region that admits (Memory._authorised's loop); the module
//     reproduces that order observably: hit_index is the lowest
//     slot index whose per-region decision admits, and
//     authorised is exactly "a first hit exists". Later slots
//     that would also admit do not change any output.
//   * Section 6 condition (1), owning cell, is structural, as in
//     section 34: the module sits in the owning cell's memory
//     subsystem and carries no cell term.
//   * Section 6 condition (2), job match, arrives per slot as the
//     input bit slot_job_match[i] -- the equality of the request's
//     job with slot i's region job, as in section 34.
//   * Section 6 condition (3), interval containment, is computed
//     per slot with both end sums at 33 bits, as in section 34,
//     so neither sum can wrap.
//   * Section 6 condition (4), alignment, is a property of the
//     request address alone and is computed once, globally. This
//     matches the model, which tests alignment before its loop:
//     an unaligned address is denied with no hit, whatever the
//     table holds.
//   * Classification is NOT an input, as in section 34 (BD-2).
//   * The decision is purely combinational: one walk per
//     evaluation, no state. The region table contents and the
//     memory contents are held by the memory block, not here.
// ==========================================================================

module region_table_walk #(
    parameter int unsigned N_SLOTS = 8
) (
    // the requested word address
    input  logic        [31:0] addr,
    // per-slot region table entries
    input  logic                 slot_valid     [N_SLOTS],
    input  logic                 slot_job_match [N_SLOTS],
    input  logic        [31:0]   slot_start     [N_SLOTS],
    input  logic        [31:0]   slot_length    [N_SLOTS],
    // the decision and its named terms
    output logic                 aligned,
    output logic                 authorised,
    output logic                 hit_found,
    output logic [$clog2(N_SLOTS)-1:0] hit_index
);

    // Section 6 condition (4): four-byte alignment, once, globally
    // -- the model's pre-loop test.
    assign aligned = (addr[1:0] == 2'b00);

    // The walk: slots in ascending (table) order; each slot's
    // decision is section 34's per-region decision; the first
    // admitting slot is the hit, and admission is its existence.
    always_comb begin
        authorised = 1'b0;
        hit_found  = 1'b0;
        hit_index  = '0;
        for (int i = 0; i < N_SLOTS; i++) begin
            logic [32:0] region_end;
            logic [32:0] addr_end;
            logic        in_interval;
            logic        slot_auth;
            region_end  = {1'b0, slot_start[i]}
                        + {1'b0, slot_length[i]};
            addr_end    = {1'b0, addr} + 33'd4;
            in_interval = ({1'b0, addr} >= {1'b0, slot_start[i]})
                        & (addr_end <= region_end);
            slot_auth   = slot_valid[i] & slot_job_match[i]
                        & aligned & in_interval;
            if (slot_auth && !hit_found) begin
                hit_found  = 1'b1;
                hit_index  = i[$clog2(N_SLOTS)-1:0];
                authorised = 1'b1;
            end
        end
    end

endmodule
