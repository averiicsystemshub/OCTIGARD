// ==========================================================================
// OCTIGARD V1 -- RTL GROUNDWORK: MEMORY ADMISSION DECISION
// By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
//
// STATUS: GROUNDWORK. This module is a synthesizable-form description
// of the memory admission decision for one region of one cell's
// local memory, written to be checked against the golden model
// (octigard.py). It has NOT been synthesised, has NOT been through
// any EDA flow, and supports no claim about timing, area, or silicon
// (spec sections 25 item 1 and 34). Its purpose is narrower and
// verifiable: the decision logic of the model's memory admission
// (Memory._authorised, spec section 6) translated term-by-term into
// register-transfer form, with its decisions checked against the
// golden model over a published workload that includes the model's
// own published two-region table and a boundary sweep of the
// interval edges (check_memory_rtl.py; test T-RTL-03).
//
// This is the THIRD translated block. The first block,
// guard_admission (spec section 30), covers admission at the source
// guard (spec section 11); the second, fabric_forwarding (spec
// section 33), covers the fabric-phase forwarding decision (spec
// section 12). This block covers the separate, independent memory
// authority of spec section 6: whether a presented job may access
// one word of a cell's local memory. Communication authority and
// memory authority are evaluated independently (spec section 6);
// nothing from the other two blocks enters this decision.
//
// TRANSLATION NOTES -- what maps, and what is an input and why:
//   * The module carries ONE region slot. The model's region table
//     is a list, and Memory._authorised admits if ANY region in the
//     list admits; the table search is therefore the OR of this
//     module's decision over the table's slots, and that OR is the
//     composition the checker applies -- the per-region decision is
//     what is translated here, the table walk is not in the module.
//   * Section 6 condition (1), owning cell: the module is part of
//     the owning cell's memory subsystem -- a request reaches it
//     only on the memory of the cell that owns the region -- so the
//     condition is structural, exactly as in the model, where
//     _authorised is a method of the cell's own Memory object and
//     carries no cell term.
//   * Section 6 condition (2), job match: the request's job and the
//     region's job are identifiers; their equality arrives as the
//     input bit job_match, as the identifier fields did in
//     guard_admission. The comparison itself is not arithmetic and
//     is not in this module.
//   * Section 6 condition (3), interval containment: the word lies
//     fully inside [region_start, region_start + region_length).
//     Both end computations are carried at 33 bits: the model's
//     arithmetic is unbounded, and a 32-bit wrap of either sum
//     would admit words the model denies (a region starting near
//     2^32, or a word ending past it). The 33-bit form is the
//     term-for-term translation of the model's comparisons.
//   * Section 6 condition (4), alignment: addr mod 4 == 0, the
//     low two address bits zero.
//   * Classification is NOT an input. Section 6 states it is not a
//     memory admission condition (build decision BD-2): the
//     region's classification field never gates a memory request,
//     so the module has no classification port, exactly as the
//     model's _authorised ignores the field it stores.
//   * The decision is purely combinational: one admission decision
//     per evaluation, no state. The region table and the memory
//     contents are held by the memory block, not here.
// ==========================================================================

module memory_admission (
    // section 6 condition (2): request job == region job
    input  logic        job_match,
    // the requested word address
    input  logic [31:0] addr,
    // the region's interval [region_start, region_start+length)
    input  logic [31:0] region_start,
    input  logic [31:0] region_length,
    // the decision and its named terms
    output logic        aligned,
    output logic        in_interval,
    output logic        authorised
);

    // Section 6 condition (4): four-byte alignment.
    assign aligned = (addr[1:0] == 2'b00);

    // Section 6 condition (3): interval containment, ends at 33
    // bits so neither sum can wrap (see header).
    logic [32:0] region_end, addr_end;
    assign region_end  = {1'b0, region_start} + {1'b0, region_length};
    assign addr_end    = {1'b0, addr} + 33'd4;
    assign in_interval = ({1'b0, addr} >= {1'b0, region_start})
                       & (addr_end <= region_end);

    // Admission is the conjunction of the section 6 conditions:
    // owning cell (structural), job match, containment, alignment.
    // Classification has no term (BD-2).
    assign authorised = job_match & aligned & in_interval;

endmodule
