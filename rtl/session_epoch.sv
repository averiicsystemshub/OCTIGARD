// ==========================================================================
// OCTIGARD V1 -- RTL GROUNDWORK: SESSION / EPOCH BLOCK
// By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
//
// STATUS: GROUNDWORK. This module is a synthesizable-form description
// of one connect record's session-lifetime and epoch control, written
// to be checked against the golden model (octigard.py). It has NOT
// been synthesised, has NOT been through any EDA flow, and supports
// no claim about timing, area, or silicon (spec sections 25 item 1
// and 36). Its purpose is narrower and verifiable: the model's TTL
// countdown and expiry close (Chip.tick clock and expiry phases,
// spec section 12) and its epoch-advance close (Chip.advance_epoch,
// spec section 14) translated into register-transfer form, checked
// against the golden model over a published exhaustive workload
// (check_session_epoch_rtl.py; test T-RTL-05).
//
// This is the FIFTH translated block. guard_admission (section 30),
// fabric_forwarding (section 33) and memory_admission (section 34)
// are purely combinational; guard_state_machine (section 35) is
// sequential with one machine's state. This block is sequential
// with the record's lifetime state (R_n and the open flag) plus the
// chip epoch register the advance operation moves.
//
// TRANSLATION NOTES -- what maps, and what is an input and why:
//   * One module instance carries ONE connect record, as the
//     earlier blocks carry one decision / one region / one guard.
//     The chip epoch register is shown per instance for checking;
//     in an implementation it is one shared register whose value
//     every instance reads -- the advance semantics are identical.
//   * Operations arrive as one event code per clock: OP_TICK (the
//     clock phase's decrement followed, in the model's own tick
//     order, by the expiry phase's close of a record at R_n = 0)
//     and OP_ADVANCE (an epoch advance presented at a tick
//     boundary, spec section 14). The model's tick interleaves the
//     revocation and fabric phases between those two phases; for
//     THIS record's lifetime state they do not intervene -- a
//     revocation close is the guard path's act (section 35's
//     machines, driven by _close_with_guard_path), not this
//     block's, and the fabric phase never touches R_n or open.
//   * TICK on an open record: R_next = max(0, R - 1); if R_next is
//     0 the record closes in the same clock (cause = EXPIRY) and
//     its in-flight packets are reported cleared. TICK on a closed
//     record does nothing: the model decrements and expires open
//     records only. A record that opens with tau_g = 0 therefore
//     closes on its first tick, as the model's does.
//   * ADVANCE: the agreement authority's verdict arrives as the
//     input bit auth_ok, from the section 26 authority path, as
//     the MAC results arrive as input bits in the earlier blocks.
//     auth_ok = 0, or new_epoch <= chip_epoch, refuses the advance
//     (advance_refused pulses; nothing changes -- the model returns
//     False and closes nothing). Otherwise chip_epoch takes
//     new_epoch (advance_done pulses) and an open record whose own
//     epoch is below new_epoch closes in the same clock (cause =
//     EPOCH) with its in-flight packets reported cleared. A record
//     of the new epoch or later, and any closed record, is not
//     closed by the advance -- the model's loop tests exactly
//     open and agreement.epoch < new_epoch.
//   * In-flight clearing is reported, not performed: inflight_count
//     is an input (the record's outstanding + reserved count,
//     Connect.inflight_count, at most 5 -- one outstanding packet
//     plus a reservation bounded by QUEUE_DEPTH = 4), and on a
//     closing clock cleared_count repeats it beside clear_cause.
//     The packet storage itself belongs to the session datapath,
//     which is not translated; the model's _clear_inflight counts
//     the same number into packets_cleared[cause].
//   * Establishment is a load, not an operation of this block:
//     load_valid loads rec_epoch and R_n = tau_g and raises open.
//     tau_g itself -- min of the TTL components and the agreement
//     expiry bound (Connect) -- is computed where the record is
//     built and arrives as load_tau, as the MAC results arrive
//     computed in the earlier blocks. Load and an operation are
//     never presented in the same clock; load takes priority if
//     they are.
//   * Widths: epochs and R_n are 32-bit unsigned here. The model's
//     integers are unbounded; the block's contract covers values
//     below 2^32, which every published workload respects by
//     orders of magnitude. The decrement saturates at 0, so no
//     wrap is possible on the R_n path.
//   * rst is the power-on reset of spec section 17 as it applies
//     to this block: no record open, R_n = 0, chip epoch 1. Reset
//     is not an operation of the block and closes nothing -- the
//     model's reset likewise charges no close cause (section 17).
// ==========================================================================

module session_epoch (
    input  logic        clk,
    input  logic        rst,            // power-on reset (spec 17)
    input  logic        load_valid,     // establishment load
    input  logic [31:0] load_rec_epoch, // the new record's epoch
    input  logic [31:0] load_tau,       // the new record's tau_g (R_0)
    input  logic        op_valid,
    input  logic        op,             // operation code, table below
    input  logic [31:0] new_epoch,      // OP_ADVANCE: the target epoch
    input  logic        auth_ok,        // OP_ADVANCE: section 26 verdict
    input  logic [2:0]  inflight_count, // outstanding + reserved (max 5)
    output logic        rec_open,
    output logic [31:0] r_value,        // R_n
    output logic [31:0] chip_epoch,
    output logic [31:0] rec_epoch,
    output logic [2:0]  cleared_count,  // packets cleared this clock
    output logic [1:0]  clear_cause,    // cause code, table below
    output logic        advance_done,
    output logic        advance_refused
);

    // Operation codes.
    localparam logic OP_TICK    = 1'b0;
    localparam logic OP_ADVANCE = 1'b1;

    // Clear-cause codes: the model's packets_cleared keys this
    // block can raise (revocation belongs to the guard path).
    localparam logic [1:0] CAUSE_NONE   = 2'd0;
    localparam logic [1:0] CAUSE_EXPIRY = 2'd1;
    localparam logic [1:0] CAUSE_EPOCH  = 2'd2;

    logic        next_open;
    logic [31:0] next_r;
    logic [31:0] next_chip_epoch;
    logic [31:0] next_rec_epoch;

    always_comb begin
        next_open       = rec_open;
        next_r          = r_value;
        next_chip_epoch = chip_epoch;
        next_rec_epoch  = rec_epoch;
        cleared_count   = 3'd0;
        clear_cause     = CAUSE_NONE;
        advance_done    = 1'b0;
        advance_refused = 1'b0;
        if (load_valid) begin
            next_open      = 1'b1;
            next_r         = load_tau;
            next_rec_epoch = load_rec_epoch;
        end else if (op_valid) begin
            if (op == OP_TICK) begin
                if (rec_open) begin
                    next_r = (r_value > 0) ? r_value - 32'd1 : 32'd0;
                    if (next_r == 0) begin
                        next_open     = 1'b0;
                        cleared_count = inflight_count;
                        clear_cause   = CAUSE_EXPIRY;
                    end
                end
            end else begin  // OP_ADVANCE
                if (!auth_ok || new_epoch <= chip_epoch) begin
                    advance_refused = 1'b1;
                end else begin
                    advance_done    = 1'b1;
                    next_chip_epoch = new_epoch;
                    if (rec_open && rec_epoch < new_epoch) begin
                        next_open     = 1'b0;
                        cleared_count = inflight_count;
                        clear_cause   = CAUSE_EPOCH;
                    end
                end
            end
        end
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            rec_open   <= 1'b0;
            r_value    <= 32'd0;
            chip_epoch <= 32'd1;
            rec_epoch  <= 32'd0;
        end else begin
            rec_open   <= next_open;
            r_value    <= next_r;
            chip_epoch <= next_chip_epoch;
            rec_epoch  <= next_rec_epoch;
        end
    end

endmodule
