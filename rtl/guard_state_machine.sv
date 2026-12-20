// ==========================================================================
// OCTIGARD V1 -- RTL GROUNDWORK: GUARD STATE MACHINE
// By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
//
// STATUS: GROUNDWORK. This module is a synthesizable-form description
// of one guard state machine, written to be checked against the
// golden model (octigard.py). It has NOT been synthesised, has NOT
// been through any EDA flow, and supports no claim about timing,
// area, or silicon (spec sections 25 item 1 and 35). Its purpose is
// narrower and verifiable: the transition table of the model's
// Guard class (spec section 8) translated row-by-row into
// register-transfer form, with its behaviour checked against the
// golden model over the exhaustive resting-state x operation space
// (check_guard_fsm_rtl.py; test T-RTL-04).
//
// This is the FOURTH translated block, and the first SEQUENTIAL
// one. guard_admission (spec section 30), fabric_forwarding (spec
// section 33) and memory_admission (spec section 34) are purely
// combinational decisions; this block carries state -- one guard
// instance, as the model runs the same machine standalone (a cell's
// G_i) and per connect-record endpoint (build decision BD-4).
//
// TRANSLATION NOTES -- what maps, and what is an input and why:
//   * States are encoded in the model's own order (Guard's
//     range(7)): LOCKED=0, VALIDATING=1, AUTHORISED=2, EXECUTING=3,
//     REVOKING=4, EXPIRING=5, CLEARING=6.
//   * Operations arrive as one event code per clock, mirroring the
//     model's method set one-for-one: begin_validation, validate
//     (with validate_ok carrying the model's ok argument),
//     begin_execution, finish_execution, revoke, expire, clear,
//     clear_direct (the epoch-change close). event_valid low means
//     no operation this clock; the state holds.
//   * A REFUSED operation -- any (state, operation) pair not in the
//     section 8 table -- holds the state and raises refused for
//     that clock. In the model the same pair raises AssertionError
//     and changes no state; refused is the hardware form of that
//     refusal. It is an output, not a trap: the surrounding logic
//     decides what a refused operation means, exactly as the
//     model's caller decides what to do with the exception.
//   * CLEARING is traversed, never rested in, by the model: clear()
//     and clear_direct() append CLEARING then LOCKED to the history
//     within one call. In this module CLEARING is a real state that
//     lasts exactly one clock: an operation entering it moves to
//     LOCKED on the next clock with no operation required, and an
//     operation presented while in CLEARING is refused (the model
//     has no resting CLEARING state to present one to; this is the
//     one hardware-only rule of the block, stated here and pinned
//     separately by the checker). entered_clearing pulses in the
//     clock a transition enters CLEARING, so the traversal the
//     model records in its history is observable here.
//   * clear_direct from LOCKED is the model's one no-op: it is not
//     refused, it changes nothing, and it does not traverse
//     CLEARING. Every other clear_direct enters CLEARING.
//   * rst is the power-on reset of spec section 17: it returns the
//     machine to LOCKED from any state. Reset is NOT a transition
//     of this machine (section 8, section 17) -- it traverses no
//     table row, enters no CLEARING, and is refused by nothing.
// ==========================================================================

module guard_state_machine (
    input  logic       clk,
    input  logic       rst,          // power-on reset (spec 17); not a transition
    input  logic       event_valid,
    input  logic [2:0] event,        // operation code, table below
    input  logic       validate_ok,  // the ok argument of validate
    output logic [2:0] state,
    output logic       refused,
    output logic       entered_clearing
);

    // State encoding: the model's own order (Guard, range(7)).
    localparam logic [2:0] LOCKED     = 3'd0;
    localparam logic [2:0] VALIDATING = 3'd1;
    localparam logic [2:0] AUTHORISED = 3'd2;
    localparam logic [2:0] EXECUTING  = 3'd3;
    localparam logic [2:0] REVOKING   = 3'd4;
    localparam logic [2:0] EXPIRING   = 3'd5;
    localparam logic [2:0] CLEARING   = 3'd6;

    // Operation codes: one per Guard method that is a transition.
    localparam logic [2:0] EV_BEGIN_VALIDATION = 3'd0;
    localparam logic [2:0] EV_VALIDATE         = 3'd1;
    localparam logic [2:0] EV_BEGIN_EXECUTION  = 3'd2;
    localparam logic [2:0] EV_FINISH_EXECUTION = 3'd3;
    localparam logic [2:0] EV_REVOKE           = 3'd4;
    localparam logic [2:0] EV_EXPIRE           = 3'd5;
    localparam logic [2:0] EV_CLEAR            = 3'd6;
    localparam logic [2:0] EV_CLEAR_DIRECT     = 3'd7;

    logic [2:0] next_state;

    // Next-state logic: the section 8 table, row by row. Any pair
    // not in the table holds the state and raises refused.
    always_comb begin
        next_state       = state;
        refused          = 1'b0;
        entered_clearing = 1'b0;
        if (state == CLEARING) begin
            // The one-clock traversal completes (see header): any
            // operation presented here is refused.
            next_state = LOCKED;
            refused    = event_valid;
        end else if (event_valid) begin
            case (event)
                EV_BEGIN_VALIDATION: begin
                    if (state == LOCKED) next_state = VALIDATING;
                    else refused = 1'b1;
                end
                EV_VALIDATE: begin
                    if (state == VALIDATING)
                        next_state = validate_ok ? AUTHORISED : LOCKED;
                    else refused = 1'b1;
                end
                EV_BEGIN_EXECUTION: begin
                    if (state == AUTHORISED) next_state = EXECUTING;
                    else refused = 1'b1;
                end
                EV_FINISH_EXECUTION: begin
                    if (state == EXECUTING) next_state = AUTHORISED;
                    else refused = 1'b1;
                end
                EV_REVOKE: begin
                    if (state == AUTHORISED || state == EXECUTING)
                        next_state = REVOKING;
                    else refused = 1'b1;
                end
                EV_EXPIRE: begin
                    if (state == AUTHORISED || state == EXECUTING)
                        next_state = EXPIRING;
                    else refused = 1'b1;
                end
                EV_CLEAR: begin
                    if (state == REVOKING || state == EXPIRING) begin
                        next_state       = CLEARING;
                        entered_clearing = 1'b1;
                    end else refused = 1'b1;
                end
                EV_CLEAR_DIRECT: begin
                    // Epoch-change close: CLEARING -> LOCKED from
                    // any open state; from LOCKED, the model's
                    // no-op (not refused, no traversal).
                    if (state != LOCKED) begin
                        next_state       = CLEARING;
                        entered_clearing = 1'b1;
                    end
                end
                default: refused = 1'b1;
            endcase
        end
    end

    always_ff @(posedge clk) begin
        if (rst) state <= LOCKED;
        else     state <= next_state;
    end

endmodule
