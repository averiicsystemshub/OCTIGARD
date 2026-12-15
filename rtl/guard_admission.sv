// ==========================================================================
// OCTIGARD V1 -- RTL GROUNDWORK: GUARD ADMISSION PILOT
// By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
//
// STATUS: GROUNDWORK. This module is a synthesizable-form description
// of one guard's admission decision, written to be checked against
// the golden model (octigard.py). It has NOT been synthesised, has
// NOT been through any EDA flow, and supports no claim about timing,
// area, or silicon (spec sections 25 item 1 and 30). Its purpose is
// narrower and verifiable: the decision logic of the model's
// admission conjunction (Chip._conditions + admission_ok, spec
// section 11) translated field-by-field into register-transfer form,
// with its decisions checked against the golden model over the
// published randomised workload (check_guard_rtl.py; test T-RTL-01).
//
// TRANSLATION NOTES -- what maps, and what is an input and why:
//   * The eight admission conditions map one-to-one onto the
//     comparisons below. Job and classification, variable-width
//     values in the model, are fixed-width identifier fields here;
//     the comparison structure is unchanged.
//   * The G-13 attestation MACs are NOT in this module. In the model,
//     admission consumes their results as booleans
//     (Chip._att_k_valid / _att_a_valid); here they arrive as the
//     input bits att_k_valid / att_a_valid from the MAC core, which
//     is a separate block in any real implementation (spec 19, 30).
//   * Guard endpoint states arrive as src_ok / dst_ok (the endpoint
//     machine is in AUTHORISED or EXECUTING), exactly the D and S
//     terms the model reads from its guard machines.
//   * The decision is purely combinational: one admission decision
//     per evaluation, no state. The session state it reads
//     (next_seq, quota_used) is held by the session block.
// ==========================================================================

module guard_admission (
    // session preconditions (the record exists, is open, authorised)
    input  logic        session_open,
    input  logic        session_authorised,
    // LV evidence claims and attestation results (spec 19)
    input  logic        id_attested,
    input  logic        key_claim,
    input  logic        auth_claim,
    input  logic        att_k_valid,
    input  logic        att_a_valid,
    input  logic        ctx_ok,
    // guard endpoint states: AUTHORISED or EXECUTING
    input  logic        src_ok,
    input  logic        dst_ok,
    // request fields
    input  logic [2:0]  req_identity,
    input  logic [31:0] req_job,
    input  logic [2:0]  req_src,
    input  logic [2:0]  req_dst,
    input  logic [31:0] req_class,
    input  logic [31:0] req_epoch,
    input  logic [31:0] req_seq,
    input  logic [63:0] req_tick,
    input  logic [31:0] req_nbytes,
    // agreement / session fields
    input  logic [2:0]  ag_source,
    input  logic [31:0] ag_job,
    input  logic [2:0]  ag_src,
    input  logic [2:0]  ag_dst,
    input  logic [31:0] ag_class,
    input  logic [31:0] ag_epoch,
    input  logic [31:0] next_seq,
    input  logic [63:0] t_exp,
    input  logic [31:0] quota_used,
    input  logic [31:0] quota,
    // the decision
    output logic        admit
);

    // LV = I AND K AND A AND D (spec 11; C2B section 03)
    logic i_bit, k_bit, a_bit, lv;
    assign i_bit = id_attested & (req_identity == ag_source);
    assign k_bit = key_claim & att_k_valid;
    assign a_bit = auth_claim & att_a_valid;
    assign lv    = i_bit & k_bit & a_bit & src_ok;

    // LC = G AND S AND T AND C (spec 11; C2B section 04)
    logic g_bit, t_bit, c_bit, lc;
    assign g_bit = (req_src == ag_src) & (req_dst == ag_dst);
    assign t_bit = (req_tick < t_exp);
    assign c_bit = ctx_ok & (req_job == ag_job) & (req_class == ag_class);
    assign lc    = g_bit & dst_ok & t_bit & c_bit;

    // Session component: epoch and next sequence (spec 11)
    logic sess;
    assign sess = (req_epoch == ag_epoch) & (req_seq == next_seq);

    // Quota invariant: 0 <= quota_used + nbytes <= quota (spec 9)
    logic quota_ok;
    assign quota_ok = ((quota_used + req_nbytes) <= quota);

    // Admission is the conjunction, and nothing else (default-deny)
    assign admit = session_open & session_authorised
                 & lv & lc & sess & quota_ok;

endmodule
