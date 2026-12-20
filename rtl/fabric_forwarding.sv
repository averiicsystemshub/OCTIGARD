// ==========================================================================
// OCTIGARD V1 -- RTL GROUNDWORK: FABRIC FORWARDING DECISION
// By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
//
// STATUS: GROUNDWORK. This module is a synthesizable-form description
// of the fabric-phase forwarding decision for one connect record,
// written to be checked against the golden model (octigard.py). It
// has NOT been synthesised, has NOT been through any EDA flow, and
// supports no claim about timing, area, or silicon (spec sections
// 25 item 1 and 33). Its purpose is narrower and verifiable: the
// decision logic of the model's live forwarding condition
// (Chip.lv_live + Chip.lc_live + Chip.forwarding, spec section 12)
// and the fabric phase's B2 cross-verification gate (Chip.tick,
// fabric phase, spec section 12) translated term-by-term into
// register-transfer form, with its decisions checked against the
// golden model over the exhaustive input space of the decision
// (check_fabric_rtl.py; test T-RTL-02).
//
// This is the SECOND translated block. The first block,
// guard_admission (spec section 30), covers admission at the source
// guard (spec section 11). This block covers the later, separate
// decision the fabric makes for a packet already admitted and in
// flight: whether it may move in this tick. A session valid at
// admission can be invalid here; then the packet does not move.
//
// TRANSLATION NOTES -- what maps, and what is an input and why:
//   * LV(t) = claims AND attestation-verified AND D. In the model,
//     the claims are the agreement's I / K / A claim bits taken
//     together (lv_live ANDs them before combining), and the K / A
//     conditions hold only while the G-13 attestations verify. The
//     MACs are NOT in this module: their results arrive as the input
//     bits att_k_valid / att_a_valid from the MAC core, exactly as
//     the model's forwarding consumes them as booleans (and exactly
//     as in guard_admission). Each validity bit in the model also
//     carries the attestation-expiry check (current tick before
//     t_exp); that check belongs to the MAC core's validity output.
//   * LC(t) = S AND T AND C. G is structural at this point (the
//     record exists only for its agreed pair) and has no term here,
//     exactly as in lc_live. T is R_n > 0, taken here from the
//     session block's R_n counter input.
//   * F = LV(t) AND LC(t) AND (R_n > 0) AND Q_n (C2B section 06 /
//     section 18). The R_n > 0 term appears twice in the model --
//     inside LC(t) as T, and again as F's own term -- and is kept
//     twice here so the translation is term-for-term. F is binary;
//     there is no third state.
//   * Gate_n = Q_n AND (R_n > 0) (Connect.gate, C2B section 06) is
//     carried as its own output: QUELL reads it, and the fabric
//     decision subsumes it through F's Q_n and R_n terms.
//   * B2: the two guards' snapshots of session validity combine as
//     B2 = (snap_src + snap_dst) / 2 -- an evidence score, never a
//     gate state. The fabric phase's use of it, translated in the
//     model's own order: F is evaluated first (F = 0 leaves the
//     transfer out of the feasible set, and no quench is raised);
//     under F = 1, B2 = 0.5 (the guards disagree) quenches THIS
//     forwarding event only -- the packet stays in flight, the
//     session stays open -- and B2 = 0 (the guards agree the session
//     is invalid) also leaves the transfer out, without a quench.
//     Only F = 1 AND B2 = 1 puts the transfer in the feasible set
//     (move_ok). J(P) selection among feasible transfers is a
//     separate block and is NOT in this module (BD-12).
//   * The decision is purely combinational: one forwarding decision
//     per evaluation, no state. The session state it reads (R_n,
//     Q_n, the B2 snapshots) is held by the session block.
// ==========================================================================

module fabric_forwarding (
    // LV evidence claims (the agreement's I / K / A claim bits)
    input  logic        id_attested,
    input  logic        key_claim,
    input  logic        auth_claim,
    // G-13 attestation results from the MAC core (spec 19)
    input  logic        att_k_valid,
    input  logic        att_a_valid,
    // LC context claim
    input  logic        ctx_ok,
    // guard endpoint states: AUTHORISED or EXECUTING
    input  logic        src_ok,
    input  logic        dst_ok,
    // session state held by the session block
    input  logic [31:0] r_count,
    input  logic        quell_q,
    // B2 snapshots: each guard's view of session validity
    input  logic        snap_src,
    input  logic        snap_dst,
    // the decision
    output logic        lv,
    output logic        lc,
    output logic        fwd,
    output logic        gate_n,
    output logic        move_ok,
    output logic        quench_event
);

    // R_n > 0: the session lifetime has not run out (C2B section 05)
    logic r_pos;
    assign r_pos = (r_count != 32'd0);

    // LV(t) = claims AND attestation-verified AND D (spec 12;
    // C2B section 03, section 18). The model's claims term ANDs the
    // three claim bits before combining; the structure is preserved.
    logic claims, att_verified;
    assign claims       = id_attested & key_claim & auth_claim;
    assign att_verified = att_k_valid & att_a_valid;
    assign lv           = claims & att_verified & src_ok;

    // LC(t) = S AND T AND C (spec 12; C2B section 04, section 18)
    assign lc = dst_ok & r_pos & ctx_ok;

    // Gate_n = Q_n AND (R_n > 0) (C2B section 06)
    assign gate_n = quell_q & r_pos;

    // F = LV(t) AND LC(t) AND (R_n > 0) AND Q_n (C2B section 06,
    // section 18). Binary; no third state.
    assign fwd = lv & lc & r_pos & quell_q;

    // B2 cross-verification (spec 12): the guards' snapshots combine
    // as an evidence score. b2_one: both guards hold the session
    // valid (B2 = 1). b2_disagree: exactly one does (B2 = 0.5). Both
    // zero (B2 = 0) sets neither.
    logic b2_one, b2_disagree;
    assign b2_one      = snap_src & snap_dst;
    assign b2_disagree = snap_src ^ snap_dst;

    // The fabric phase's gate, in the model's order: F first, then
    // B2. move_ok is membership of the feasible set P_valid;
    // quench_event is the B2 = 0.5 fail-closed quench of this event
    // only, raised only under F = 1.
    assign move_ok      = fwd & b2_one;
    assign quench_event = fwd & b2_disagree;

endmodule
