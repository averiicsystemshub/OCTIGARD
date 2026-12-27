#!/usr/bin/env python3
"""
OCTIGARD V1 -- WORKING DIGITAL GOLDEN MODEL
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
Productised from the CELL-8 v0.7 build (cell8.py) by LéRose.

OCTIGARD is the commercial product built on the CELL-8 architecture:
8 cells, guards, fabric, lanes, sessions, with the v0.7 upgrade items
U-01..U-16 and the C2B authorization architecture, carried unchanged
in behaviour, plus the V1 changes specified in OCTIGARD-V1-SPEC.md:

  - Calibrated normative defaults (spec section on defaults):
    DELTA = 0 (measured harmful at any positive value), default lane
    count 4 (the measured zero-loss count), ALPHA = BETA = GAMMA = 1.
  - U_e resolution: the destination-ingress occupancy operand of J(P)
    is evaluated at the instant a transfer is considered for lane
    service, after earlier moves in the same Fabric phase have landed
    (in v0.7 it was pinned to Fabric-phase start, where it was
    structurally zero). Selection is therefore iterative: at each lane
    assignment the feasible transfer with the lowest live J is served.
  - Reset: Chip.reset() returns the whole chip to the defined
    power-on state; the constructor state IS the post-reset state.
  - G-13 mechanism at model level: per-guard provisioned keys and
    keyed attestation (HMAC-SHA256) over the agreement record and the
    evidence snapshot, verified at establishment, at every forwarding
    event and at re-verification. This is a model-level mechanism: it
    demonstrates the attestation logic in the golden model. It is not
    a silicon provisioning scheme and proves nothing about real key
    storage or extraction resistance (see the spec, G-13 section).

CELL-8 is a digital system and is modelled as one: a common clock,
discrete ticks, discrete states. No analogue modelling anywhere.

Definition order follows TEN's chain (2026-12-10):
  Point (p) --Connect (e)--> Cell (c in Chip H) --Drive (d)--> Delta S

Execution order per tick (v0.6 sec.06-07, carried):
  Clock -> Revocation -> Expiry -> Fabric -> Compute.
C2B placement: TTL decrement in Clock; QUELL and guard revocations in
Revocation; TTL expiry in Expiry; F, B2 and J(P) in Fabric.

Python standard library only. Deterministic: no wall clock, no
unseeded randomness anywhere in this module.
"""

import copy
import hashlib
import hmac
import math
import os

MASK = 0xFFFFFFFF
N_CELLS = 8
N_ROUTES = N_CELLS * (N_CELLS - 1)          # 56
MEM_BYTES = 256
QUEUE_DEPTH = 4                              # packets per cell, sec.01-03
WORD_BYTES = 4                               # 224 bytes / 56 packets, sec.09

# J(P) weights -- V1 NORMATIVE DEFAULTS, calibrated by the v0.7
# simulation study (SIM-RESULTS.md, Part B) and written into the V1
# spec as defaults, replacing v0.7's declared-uncalibrated unit
# weights:
#   ALPHA = 1 (throughput objective on W-CONTEND)
#   BETA  = 1 (measured null; no evidence supports another value)
#   GAMMA = 1 (calibrated 2026-12-15 under the V1 U_e definition:
#              a measured null on aggregates over gamma in [0, 8] on
#              four workloads, with a real intra-tick interleaving /
#              loss-redistribution effect -- GAMMA-RESULTS.md,
#              test T-GAMMA-01)
#   DELTA = 0 (measured harmful at any positive value: on W-CONTEND
#              delta >= 0.5 delivered 58/80 against delta = 0 at 68/80)
ALPHA = 1
BETA = 1
GAMMA = 1
DELTA = 0

# Default lane count: 4 -- the measured zero-loss count on W-CONTEND
# (deliveries 40 -> 58 -> 80 and expiry losses 40 -> 22 -> 0 at
# 1 -> 2 -> 4 lanes), and v0.6's provisional count, now calibrated.
DEFAULT_LANES = 4

# Multi-clock integration (spec section 41): the host clock domain
# crosses into the core domain (and back) through a synchroniser
# FIFO per direction. The synchroniser latency is CDC_SYNC_STAGES
# ticks of the DESTINATION domain -- the model form of a two-flop
# synchroniser -- and each FIFO holds at most CDC_DEPTH messages
# in flight; a post to a full FIFO is refused, never dropped after
# acceptance and never overwritten.
CDC_SYNC_STAGES = 2
CDC_DEPTH = 4

# U-12: the overlap factor eta carries the value the v0.6 document
# states as a scheduler target (sec.10): 15%.
ETA_OVERLAP = 0.15


# --------------------------------------------------------------------------
# Point p (U-01): an addressable endpoint of a cell's communication
# interface I_i. A connection runs from a point of one cell to a cell.
# --------------------------------------------------------------------------

class Point:
    def __init__(self, cell_id):
        self.cell_id = cell_id

    def __repr__(self):
        return f"P{self.cell_id}"


# --------------------------------------------------------------------------
# Processing environment (v0.6 sec.04-05): simplified sequential
# instructions; arithmetic modulo 2^32; aligned four-byte access.
# --------------------------------------------------------------------------

class CPU:
    OPS = ("ADD", "SUB", "MUL", "AND", "OR", "XOR", "MOVI", "LOAD", "STORE", "HALT")
    # Branch operations (spec section 39): their only effect is on
    # the program counter. BRA takes an absolute instruction index;
    # BZ / BNZ take a register and an absolute instruction index.
    BRANCH_OPS = ("BRA", "BZ", "BNZ")

    def __init__(self):
        self.reg = [0] * 8
        self.halted = False
        self.instructions_executed = 0
        self.pc = 0

    def reset(self):
        """V1 reset state: registers zeroed, halt flag cleared,
        executed-instruction count zeroed, program counter zeroed."""
        self.reg = [0] * 8
        self.halted = False
        self.instructions_executed = 0
        self.pc = 0

    def alu(self, op, a, b):
        if op == "ADD": return (a + b) & MASK
        if op == "SUB": return (a - b) & MASK
        if op == "MUL": return (a * b) & MASK
        if op == "AND": return a & b
        if op == "OR":  return a | b
        if op == "XOR": return a ^ b
        raise ValueError(op)

    def step(self, instr, memory=None, region=None, job=None):
        """Execute one instruction (one drive event, U-03)."""
        op = instr[0]
        if self.halted:
            return False
        if op == "MOVI":
            self.reg[instr[1]] = instr[2] & MASK
        elif op in ("ADD", "SUB", "MUL", "AND", "OR", "XOR"):
            self.reg[instr[1]] = self.alu(op, self.reg[instr[2]], self.reg[instr[3]])
        elif op == "LOAD":
            addr = self.reg[instr[2]]
            val = memory.read(self, addr, region, job)
            if val is None:
                return False
            self.reg[instr[1]] = val
        elif op == "STORE":
            addr = self.reg[instr[2]]
            if not memory.write(self, addr, self.reg[instr[1]], region, job):
                return False
        elif op == "BRA":
            self.pc = instr[1]
            self.instructions_executed += 1
            return True
        elif op == "BZ":
            self.pc = instr[2] if self.reg[instr[1]] == 0 else self.pc + 1
            self.instructions_executed += 1
            return True
        elif op == "BNZ":
            self.pc = instr[2] if self.reg[instr[1]] != 0 else self.pc + 1
            self.instructions_executed += 1
            return True
        elif op == "HALT":
            self.halted = True
        else:
            raise ValueError(op)
        self.pc += 1
        self.instructions_executed += 1
        return True


# --------------------------------------------------------------------------
# Local memory (v0.6 sec.06-07): regions M = (C, J, A, L, D).
# Admission conditions as enumerated by U-10: owning cell, job match,
# interval containment, four-byte alignment. Classification is NOT a
# memory admission condition in v0.7 -- its absence is stated, per U-10.
# Communication authority and memory authority are independent (sec.06-07).
# The delivered-data record is held here, in the memory subsystem: a
# delivered packet becomes data in the destination's memory system
# (U-03); only an instruction acts on it.
# --------------------------------------------------------------------------

class Memory:
    def __init__(self, cell_id):
        self.cell_id = cell_id
        self.data = bytearray(MEM_BYTES)
        self.regions = []   # (job, start, length, classification)
        self.received = {}  # src cell -> delivered word (delivery record)

    def add_region(self, job, start, length, classification):
        self.regions.append((job, start, length, classification))

    def _authorised(self, job, addr):
        if addr % 4 != 0:
            return False
        for (j, start, length, _cls) in self.regions:
            if j == job and start <= addr and addr + 4 <= start + length:
                return True
        return False

    def read(self, cpu, addr, region_job, job):
        # The physical bound gates every access, whatever the region
        # table claims: a region defined past MEM_BYTES (or from a
        # negative start) previously authorised accesses outside the
        # memory, whose slice semantics silently grew the bytearray
        # and aliased the word to the append point (red-team pass 6,
        # RT-13). An address outside [0, MEM_BYTES) fails closed.
        if addr < 0 or addr + 4 > MEM_BYTES:
            return None
        if not self._authorised(job, addr):
            return None
        return int.from_bytes(self.data[addr:addr + 4], "little")

    def write(self, cpu, addr, value, region_job, job):
        if addr < 0 or addr + 4 > MEM_BYTES:
            return False
        if not self._authorised(job, addr):
            return False
        self.data[addr:addr + 4] = (value & MASK).to_bytes(4, "little")
        return True

    def clear(self):
        self.data = bytearray(MEM_BYTES)

    def reset(self):
        """V1 reset state: contents zeroed, region table emptied,
        delivered-data record emptied."""
        self.data = bytearray(MEM_BYTES)
        self.regions = []
        self.received = {}


# --------------------------------------------------------------------------
# Guard (v0.6 sec.04-05), machine completed per U-04:
#   LOCKED -> VALIDATING -> AUTHORISED -> EXECUTING -> AUTHORISED ...
#   revocation: AUTHORISED|EXECUTING -> REVOKING -> CLEARING -> LOCKED
#   expiry:     AUTHORISED|EXECUTING -> EXPIRING -> CLEARING -> LOCKED
#   epoch close traverses CLEARING -> LOCKED (build decision, see spec).
# Invalid validation returns to LOCKED. Any other transition is refused
# (AssertionError). The machine runs standalone (a cell's G_i) and per
# connect-record endpoint (the source cell's guard at the source
# endpoint, the destination cell's guard at the destination endpoint --
# the integration document's per-endpoint reading of sec.06-07's
# G_source / G_destination split).
# --------------------------------------------------------------------------

class Guard:
    (LOCKED, VALIDATING, AUTHORISED, EXECUTING,
     REVOKING, EXPIRING, CLEARING) = range(7)

    def __init__(self, cell_id):
        self.cell_id = cell_id
        self.state = self.LOCKED
        self.history = [self.LOCKED]

    def _set(self, state):
        self.state = state
        self.history.append(state)

    def begin_validation(self):
        assert self.state == self.LOCKED
        self._set(self.VALIDATING)

    def validate(self, ok):
        assert self.state == self.VALIDATING
        self._set(self.AUTHORISED if ok else self.LOCKED)
        return ok

    def begin_execution(self):
        assert self.state == self.AUTHORISED
        self._set(self.EXECUTING)

    def finish_execution(self):
        assert self.state == self.EXECUTING
        self._set(self.AUTHORISED)

    def revoke(self):
        assert self.state in (self.AUTHORISED, self.EXECUTING)
        self._set(self.REVOKING)

    def expire(self):
        assert self.state in (self.AUTHORISED, self.EXECUTING)
        self._set(self.EXPIRING)

    def clear(self):
        assert self.state in (self.REVOKING, self.EXPIRING)
        self._set(self.CLEARING)
        self._set(self.LOCKED)

    def clear_direct(self):
        """Epoch-change close: CLEARING -> LOCKED from any open state."""
        if self.state != self.LOCKED:
            self._set(self.CLEARING)
            self._set(self.LOCKED)

    def reset(self):
        """V1 reset state: LOCKED, transition history restarted.
        Reset is not a machine transition: it is the power-on state,
        reached from any state without traversing the table."""
        self.state = self.LOCKED
        self.history = [self.LOCKED]


# --------------------------------------------------------------------------
# Packet format (U-08): a header carrying source, destination,
# classification, epoch and sequence -- the five values admission
# already checks (v0.6 sec.04-05) -- and a payload of one 32-bit word,
# 4 bytes (224 bytes / 56 packets, audit C-06).
# --------------------------------------------------------------------------

class Packet:
    __slots__ = ("source", "dest", "classification", "epoch", "seq", "word")

    def __init__(self, source, dest, classification, epoch, seq, word):
        self.source = source
        self.dest = dest
        self.classification = classification
        self.epoch = epoch
        self.seq = seq
        self.word = word & MASK

    @property
    def nbytes(self):
        return WORD_BYTES


def _revocation_identity(entry):
    """Validate one persisted revocation identity (spec section 27):
    a 4-sequence (source, dest, epoch, job) with integer cell/epoch
    fields (bools are not integers here) and a string job. Anything
    else raises ValueError -- protected state fails closed at load
    rather than carrying an entry that can never bind (red-team
    pass 3, RT-10)."""
    if isinstance(entry, (str, bytes)) \
            or not isinstance(entry, (list, tuple)):
        raise ValueError(f"malformed revocation entry: {entry!r}")
    entry = tuple(entry)
    if len(entry) != 4:
        raise ValueError(f"malformed revocation entry: {entry!r}")
    src, dst, epoch, job = entry
    if any(isinstance(v, bool) or not isinstance(v, int)
           for v in (src, dst, epoch)) \
            or not isinstance(job, str):
        raise ValueError(f"malformed revocation entry: {entry!r}")
    return entry


def _cdc_snapshot(payload):
    """Snapshot a CDC payload at post time (spec section 41;
    red-team pass 10, RT-17). A synchroniser FIFO copies its input
    at the post: the queued message is the payload as posted, and
    the poster's later mutation or reuse of its buffer cannot
    rewrite an accepted message in flight or already delivered.
    A payload that cannot be copied is carried as presented."""
    try:
        return copy.deepcopy(payload)
    except Exception:
        return payload


# --------------------------------------------------------------------------
# Agreement (v0.6 sec.04-05): A = (e, j, s, d, k, q, t_exp), retained.
# Added fields are the C2B evidence claims carried on the connect
# record. In v0.7, K and A were attestation bits only. In V1 the
# claims remain, but the bits are no longer taken on trust: the G-13
# mechanism (spec, G-13 section) issues a keyed attestation at
# establishment and the K / A conditions hold only while the
# corresponding attestation verifies against the live record.
# `atomic` marks a connection for which multi-packet atomic
# reservation (U-16) is an agreed property.
# --------------------------------------------------------------------------

class Agreement:
    def __init__(self, epoch, job, source, dest, classification, quota, expiry,
                 id_attested=True, key_valid=True, authenticated=True,
                 ctx_ok=True, quell_ok=True,
                 ttl_req=None, ttl_lv=None, ttl_lc=None, ttl_q=None,
                 ttl_r=None, atomic=False):
        self.epoch = epoch
        self.job = job
        self.source = source
        self.dest = dest
        self.classification = classification
        self.quota = quota
        self.expiry = expiry
        # C2B evidence claims (defaults: fully valid). In V1 these are
        # claims, verified by the G-13 attestation mechanism -- see
        # Connect.att_k / att_a and Chip._attestations_verify.
        self.id_attested = id_attested        # LV: I (claim side)
        self.key_valid = key_valid            # LV: K (claim; G-13 verifies)
        self.authenticated = authenticated    # LV: A (claim; G-13 verifies)
        self.ctx_ok = ctx_ok                  # LC: C (context consistency)
        self.quell_ok = quell_ok              # QUELL initial state Q_0
        # C2B sec.05 TTL components (None = not separately constrained)
        self.ttl_req = ttl_req
        self.ttl_lv = ttl_lv
        self.ttl_lc = ttl_lc
        self.ttl_q = ttl_q
        self.ttl_r = ttl_r
        # U-16: atomic reservation is an agreed property of this record
        self.atomic = atomic


class Request:
    def __init__(self, identity, job, source, dest, classification, epoch, seq, nbytes, tick):
        self.identity = identity
        self.job = job
        self.source = source
        self.dest = dest
        self.classification = classification
        self.epoch = epoch
        self.seq = seq
        self.nbytes = nbytes
        self.tick = tick


def g_transfer(agreement, session, req):
    """The transfer formula of v0.6 sec.06-07 with the factor assignment
    published by U-09:
      G_session     = epoch AND sequence AND expiry
      G_source      = identity AND job
      G_destination = direction AND class
      G_quota       = quota
    G_transfer is the product (conjunction) of the four factors. This is
    the chip-native factored form of the same eight admission conditions
    the integrated gate distributes across LV / LC / session / quota
    (CELL8-C2B-INTEGRATION.md); the conjunction is identical."""
    if agreement is None or session is None or not session.open:
        return 0
    a = agreement
    g_session = (req.epoch == a.epoch and req.seq == session.next_seq
                 and req.tick < a.expiry)
    g_source = (req.identity == a.source and req.job == a.job)
    g_destination = ((req.source, req.dest) == (a.source, a.dest)
                     and req.classification == a.classification)
    g_quota = session.quota_used + req.nbytes <= a.quota
    return 1 if (g_session and g_source and g_destination and g_quota) else 0


# --------------------------------------------------------------------------
# The connect record e (U-02): one object per directional pair holding
# route, agreement and session state, plus the C2B state: tau_g, R_n,
# Q_n, guard endpoint machines, B2 snapshots. The byte quota is a field
# of this record; the one-outstanding-packet rule (v0.6 Phase 05) and
# quota accounting are two fields of the same object (G-02 settled).
# Cancelled packets do not restore quota (v0.6 sec.06-07, carried).
# --------------------------------------------------------------------------

class Connect:
    def __init__(self, agreement, issue_tick):
        self.agreement = agreement
        self.issue_tick = issue_tick
        # C2B sec.05: tau_g = min(tau_req, tau_LV, tau_LC, tau_Q, tau_R),
        # with the agreement's own expiry as the outer bound.
        bounds = [agreement.expiry - issue_tick]
        for c in (agreement.ttl_req, agreement.ttl_lv, agreement.ttl_lc,
                  agreement.ttl_q, agreement.ttl_r):
            if c is not None:
                bounds.append(c)
        self.tau_g = min(bounds)
        self.t_exp = issue_tick + self.tau_g
        self.R = self.tau_g                   # R_0 = TTL (C2B sec.05)
        self.Q = 1 if agreement.quell_ok else 0
        # v0.6 session state (Phase 05 rule lives here)
        self.next_seq = 0
        self.outstanding = None               # Packet or None
        self.batch = []                       # U-16 reserved packets
        self.quota_used = 0
        self.open = True                      # the connection exists (C2B sec.15)
        self.authorised = False               # set at establishment
        # Guard endpoint machines (v0.6 sec.04-05 machine, per endpoint)
        self.src_guard = Guard(agreement.source)
        self.dst_guard = Guard(agreement.dest)
        # The point this connection attaches at (U-01); set by the chip
        self.point = None
        # B2 snapshots: each guard's view of session validity
        self.snap_src = 0
        self.snap_dst = 0
        self.quenched = False
        # G-13 attestation state (V1): the source guard's key
        # attestation and the destination guard's authentication
        # countersignature over this record, issued at establishment.
        # None until issued; a missing attestation is failed evidence.
        self.att_k = None
        self.att_a = None
        self.att_counter = 0
        # J(P) cost state
        self.wait = 0
        self.attempts = 0
        # The destination-fault input presented at establishment
        # (LC's S term). Establishment is the only place it is
        # known; it is stored so re-issuance can recompute LC on
        # the establishment terms (red-team pass 2, RT-06).
        self.dst_fault = False

    @property
    def src_state(self):
        return self.src_guard.state

    @property
    def dst_state(self):
        return self.dst_guard.state

    @property
    def atomic(self):
        return self.agreement.atomic

    def gate(self):
        """C2B sec.06: Gate_n = Q_n AND [R_n > 0]."""
        return self.Q & (1 if self.R > 0 else 0)

    def movable(self):
        """The packet the fabric may move for this record this tick: the
        outstanding packet, or the head of an atomic reservation."""
        if self.outstanding is not None:
            return self.outstanding
        if self.batch:
            return self.batch[0]
        return None

    def pop_movable(self):
        if self.outstanding is not None:
            pkt = self.outstanding
            self.outstanding = None
            return pkt
        return self.batch.pop(0)

    def inflight_count(self):
        return (1 if self.outstanding is not None else 0) + len(self.batch)


# --------------------------------------------------------------------------
# Performance model (v0.6 sec.10) with the symbols defined by U-12.
#   T_cell = T_c + T_m + T_f + T_g + T_p + T_e - T_o
#   T_m = D / B_m ; T_f = V_actual / B_f ; T_g = N_s*tau_g + N_b*tau_q
#   T_p = ceil(N_b / P_pace) * tau_p   (P_pace: the pacing divisor,
#          renamed so P means one thing per section)
#   T_e = N_e * tau_e ; T_o = eta * min(T_c, T_f), eta = 0.15
#   T_shared: the shared-memory baseline execution time under
#          equivalent resources -- compute plus all memory and fabric
#          traffic carried over the shared path (build definition,
#          marked as one in the spec).
#   Y_assembly = (1 - p_a)^N, N = number of attachments in the assembly.
# --------------------------------------------------------------------------

def t_cell(T_c, D, B_m, V_actual, B_f, N_s, tau_g, N_b, tau_q,
           P_pace, tau_p, N_e, tau_e, eta=ETA_OVERLAP):
    T_m = D / B_m
    T_f = V_actual / B_f
    T_g = N_s * tau_g + N_b * tau_q
    T_p = math.ceil(N_b / P_pace) * tau_p
    T_e = N_e * tau_e
    T_o = eta * min(T_c, T_f)
    return T_c + T_m + T_f + T_g + T_p + T_e - T_o


def t_shared(T_c, D, V_actual, B_shared):
    return T_c + (D + V_actual) / B_shared


def y_assembly(p_a, N):
    return (1 - p_a) ** N


# --------------------------------------------------------------------------
# The chip H: the eight cells and the guarded fabric as one set.
# Tick order per v0.6 sec.06-07:
# Clock -> Revocation -> Expiry -> Fabric -> Compute.
#
# Published tick model (U-06): in the Fabric phase, each lane moves at
# most one packet into the destination ingress queue, if the bounded
# queue has room; a packet that finds no room stays outstanding at its
# session (source-held, U-07) -- it is not dropped and not admitted to
# the queue. Delivery completes in the Compute phase of the same tick:
# the destination consumes its ingress queue and the word lands in the
# destination's delivered-data record. Selection among authorized
# transfers is by J(P) over P_valid only, ties broken round-robin
# (integration document); in V1 the selection is iterative, with J
# re-evaluated at each lane assignment so U_e is measured at the move
# instant (see Chip.j_cost). Under this model all-to-all takes
# 56 / 28 / 14 / 7 ticks at 1 / 2 / 4 / 8 lanes (measured; asserted by
# the test suite). The v0.6 document's own figures (56 / 29 / 17 / 13)
# are not reproduced by any stated rule and are not asserted (G-07
# remainder, carried open in the spec).
#
# Queue figures always carry a scope (U-05): per-cell ingress,
# per-session in-flight, or aggregate.
# --------------------------------------------------------------------------

def authority_mac(key, action, *fields):
    """The agreement-authority authorisation MAC (spec section 26):
    HMAC-SHA256 over the canonical encoding of an authority act --
    the action name and the exact parameters it authorises. Whoever
    holds the authority key can produce these; the chip verifies
    them. In a deployment the authority key is provisioned like the
    guard keys (section 19.1) and held only by the authority."""
    msg = "|".join(["OCTIGARD-V1-AUTH", str(action)]
                   + [str(f) for f in fields]).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).digest()


class Chip:
    def __init__(self, lanes=DEFAULT_LANES, guard_keys=None,
                 authority_key=None, require_authority=False):
        self.lanes = lanes
        # G-13 provisioning (model level): one key per cell guard.
        # Provisioning is configuration, not state: it survives reset.
        # Keys are explicit when the caller provisions them (the
        # OCTIGARD application provisions per-install keys from OS
        # randomness and persists them in its protected install file).
        # With no explicit keys, each Chip instance generates fresh
        # keys from OS randomness: the shipped software carries no
        # deterministic, shared, or predictable default key material.
        # Deterministic keys remain available by passing guard_keys
        # explicitly, for reproducible model experiments.
        if guard_keys is None:
            guard_keys = {i: os.urandom(32) for i in range(N_CELLS)}
        if not isinstance(guard_keys, dict) \
                or set(guard_keys) != set(range(N_CELLS)):
            # A partial provisioning was previously accepted and
            # the first establishment on an unprovisioned cell then
            # raised KeyError mid-operation. Provisioning is exact:
            # one key per cell, no more, no fewer -- the same rule
            # provisioning._read applies to the install file
            # (red-team pass 2, RT-08).
            raise ValueError(
                "guard_keys must provision exactly one key per cell")
        for cell_id, k in guard_keys.items():
            if not isinstance(k, (bytes, bytearray)) or len(k) != 32:
                raise ValueError(
                    f"guard key for cell {cell_id!r} must be 32 bytes")
        self.guard_keys = {i: bytes(k) for i, k in guard_keys.items()}
        # Agreement authority (spec section 26): the key whose MACs
        # authorise agreement creation, quota changes, epoch advances
        # and attestation re-issuance. Provisioning, like the guard
        # keys: it survives reset. With no explicit key, one is drawn
        # from OS randomness per instance. require_authority is the
        # deployment switch: where it is on (the shipped application
        # turns it on), a privileged act with no valid proof is
        # denied and logged; where it is off, the model's direct
        # caller IS the authority principal, as in V1's original
        # construction -- a supplied proof must still verify.
        if authority_key is None:
            authority_key = os.urandom(32)
        if not isinstance(authority_key, (bytes, bytearray)) \
                or len(authority_key) != 32:
            # A short or empty authority key is a proof anyone can
            # compute: enforcement over it would be decoration. The
            # key is 32 bytes (section 26) or the chip does not
            # start (red-team pass 1, finding B5).
            raise ValueError("authority_key must be 32 bytes")
        self.authority_key = bytes(authority_key)
        self.require_authority = require_authority
        # Persisted revocation identities (spec section 27), loaded
        # by import_protected_state. Like the keys, this is loaded
        # state, not power-cycle state: reset() does not clear it.
        self._persisted_revocations = set()
        self._initialise_state()

    def _initialise_state(self):
        """Every piece of mutable chip state, at its power-on value.
        The constructor calls this; reset() calls it again. The
        post-reset state is therefore identical to the constructed
        state by construction (spec, reset section)."""
        self.tick_count = 0
        self.epoch = 1
        self.points = [Point(i) for i in range(N_CELLS)]
        self.cpus = [CPU() for _ in range(N_CELLS)]
        self.memories = [Memory(i) for i in range(N_CELLS)]
        self.guards = [Guard(i) for i in range(N_CELLS)]
        self.sessions = {}                    # (src,dst) -> Connect
        self.ingress = {i: [] for i in range(N_CELLS)}   # dst -> [Packet]
        self.bytes_delivered = 0
        self.packets_delivered = 0
        self.deliveries_with_F1 = 0           # audit counter (property P1)
        self.lane_loads = [0] * self.lanes
        self._rr = 0                          # round-robin pointer
        self._revocations = []                # guard revocations, next tick
        self._quell_revocations = []          # QUELL revocations, next tick
        self._pending_compute = []            # (cell, instr, session_key)
        # Queue peaks, by scope (U-05)
        self.peak_queue = {"per_cell": 0, "per_session": 0, "aggregate": 0}
        self.quota_invariant_held = True
        # Conservation accounting (property P4): every admitted packet is
        # delivered, still held, or cleared under a named rule.
        self.packets_admitted = 0
        self.packets_cleared = {"revocation": 0, "expiry": 0, "epoch": 0}
        # Delivery log: (tick, key, seq, t_exp) -- properties P2 and P6.
        self.delivery_log = []
        # The word carried by each delivery, parallel to the
        # delivery log. The destination's delivered-data record
        # holds only the latest word per source, so a consumer that
        # folds deliveries in later (the device layer's inboxes)
        # cannot recover an earlier delivery's word from it --
        # reading it from there stamps every delivery of a pair
        # with the latest word (red-team pass 4, RT-11).
        self.delivery_words = []
        # Agreement-authority denial log (spec section 26): every
        # privileged act refused for want of a valid authority proof,
        # as (tick, action, fields). Per power cycle, like the
        # delivery log; the acts it refused never happened.
        self.authority_denials = []
        # Revocation identities closed in this power cycle, as
        # (source, dest, epoch, repr(job)) -- the in-cycle half of
        # the persisted revocation state (spec section 27).
        self._revoked_identities = set()
        # The job bound to each cell's driven instruction stream
        # (spec section 7, job binding): cell -> job or None. A
        # driven LOAD/STORE executes under the bound job; with no
        # binding it is denied by memory admission, as in V1.
        self.cell_jobs = {}
        # Loaded programs for instruction fetch (spec section 39):
        # cell -> (job, [instr, ...]). A program is execution
        # context, like the job binding: reset clears it. The fetch
        # counters are per power cycle: stalls count ticks on which
        # a loaded, unhalted program could not execute (no or wrong
        # job binding, or a denied LOAD/STORE, retried next tick);
        # faults count fail-closed halts (fetch past the end of the
        # program, or a branch target outside it).
        self.cell_programs = {}
        self.fetch_stalls = {i: 0 for i in range(N_CELLS)}
        self.fetch_faults = {i: 0 for i in range(N_CELLS)}
        # Sensor system S_i (spec section 40): the model-level form
        # of each cell's hardware sensor system. S_i samples once
        # per tick, at the end of the tick, and derives each cell's
        # health from engine facts only -- the same rule section 28
        # pins on the software telemetry: S_i asserts no state the
        # engine did not produce, and nothing in admission,
        # forwarding or compute ever reads S_i (telemetry observes;
        # it does not gate). Health is "OK", "DEGRADED" or "FAULT"
        # per cell; the derivation is stated in section 40. The
        # counters are per power cycle: deliveries to the cell,
        # record closes involving the cell (any cause), and the
        # sampled quell-held and attestation-fault counts. The
        # event log records health transitions only, as
        # (tick, cell, old, new). Reset returns every cell to OK
        # with zeroed counters and an empty log (section 17).
        self.sensor_health = ["OK" for _ in range(N_CELLS)]
        self.sensor_deliveries = [0] * N_CELLS
        self.sensor_clears = [0] * N_CELLS
        self.sensor_quell_held = [0] * N_CELLS
        self.sensor_att_faults = [0] * N_CELLS
        self.sensor_events = []
        self.sensor_sample_tick = 0
        # Cells whose records a revocation closed since the last
        # sample; consumed by _sensor_sample.
        self._sensor_revoked_cells = set()
        # Multi-clock integration (spec section 41): the core
        # domain is the tick model of section 13 -- tick_count is
        # its clock. The host domain has its own clock,
        # host_tick_count, advanced only by host_tick(); neither
        # clock advances the other. Crossings travel through one
        # synchroniser FIFO per direction: a pending entry is
        # [sequence, payload, destination ticks remaining], the
        # remaining count starting at CDC_SYNC_STAGES and falling
        # by one per destination-domain tick; at zero the message
        # moves, in FIFO order, to the destination inbox, exactly
        # once. Inboxes hold (sequence, payload, delivery tick of
        # the destination domain). Sequence numbers are per
        # direction, per power cycle, from 0. Overflow counters
        # count refused posts. All of it is per power cycle:
        # reset clears clocks, FIFOs, inboxes and counters alike
        # (section 17).
        self.host_tick_count = 0
        self._cdc_pending_h2c = []   # host -> core, counts core ticks
        self._cdc_pending_c2h = []   # core -> host, counts host ticks
        self.cdc_core_inbox = []     # delivered host -> core
        self.cdc_host_inbox = []     # delivered core -> host
        self._cdc_seq_h2c = 0
        self._cdc_seq_c2h = 0
        self.cdc_overflow_h2c = 0
        self.cdc_overflow_c2h = 0

    # -- agreement authority (spec section 26) -------------------------------
    def _authority_gate(self, proof, action, *fields):
        """Verify an authority act. A supplied proof must verify in
        all modes. Where authority enforcement is on, an absent proof
        denies. Every denial is logged; a denied act changes no
        state."""
        if proof is not None:
            want = authority_mac(self.authority_key, action, *fields)
            if hmac.compare_digest(want, proof):
                return True
            self.authority_denials.append((self.tick_count, action, fields))
            return False
        if self.require_authority:
            self.authority_denials.append((self.tick_count, action, fields))
            return False
        return True

    def reset(self):
        """V1 RESET -- an external event applied at a tick boundary.
        Returns the whole chip to the power-on state defined in the
        spec's reset section: clock and epoch to their initial values;
        every cell's registers, memory, regions, delivered-data record
        and guard to their initial values; the session table emptied
        (records cease to exist -- reset is not a close cause and adds
        nothing to the cleared-by-cause accounting; conservation is
        accounted per power cycle and its counters restart); ingress
        queues emptied; pending revocations, QUELL actions and driven
        instructions discarded; all counters and logs zeroed. Lane
        configuration and provisioned guard keys are configuration and
        provisioning, not state, and are unchanged."""
        self._initialise_state()

    # -- protected-state persistence (spec section 27) -------------------------
    def export_protected_state(self):
        """The state that must survive a restart and never move
        backwards: the current epoch (the floor a restart must not
        fall below) and every revocation identity -- this power
        cycle's and any loaded from a previous one."""
        revoked = sorted(self._persisted_revocations
                         | self._revoked_identities)
        return {"epoch_floor": self.epoch,
                "revoked": [list(e) for e in revoked]}

    def import_protected_state(self, state):
        """Load persisted protected state. The epoch only ever rises
        to the floor; revocation identities are unioned in and bind
        every later establishment on this chip (open_session).
        Returns the epoch now in force. Revocation entries are
        validated strictly -- (int, int, int, str), bools excluded:
        a malformed entry accepted silently would never match the
        identity check and the revocation it carries would stop
        binding without any error (red-team pass 3, RT-10)."""
        floor = int(state.get("epoch_floor", 1))
        if floor > self.epoch:
            self.epoch = floor
        for entry in state.get("revoked", []):
            self._persisted_revocations.add(
                _revocation_identity(entry))
        return self.epoch

    # -- delivered-data record (held in each cell's memory subsystem) ------
    @property
    def received(self):
        return {i: self.memories[i].received for i in range(N_CELLS)}

    # -- cell state S and drive d (U-03, U-04) -------------------------------
    def cell_state(self, i):
        """S_i = (register file, memory contents, guard state)."""
        return (tuple(self.cpus[i].reg), bytes(self.memories[i].data),
                self.guards[i].state)

    # -- sensor system S_i (spec section 40) ---------------------------------
    def sensor_state(self, i):
        """The latest S_i sample for cell i (spec section 40): its
        derived health, the tick at which it was sampled, and the
        per-cell counters the sample rests on. A pure read: calling
        it changes no state, and no engine path consults it --
        telemetry observes the engine, it does not gate it."""
        return {"cell": i,
                "health": self.sensor_health[i],
                "sample_tick": self.sensor_sample_tick,
                "deliveries": self.sensor_deliveries[i],
                "clears": self.sensor_clears[i],
                "quell_held": self.sensor_quell_held[i],
                "attestation_faults": self.sensor_att_faults[i],
                "fetch_stalls": self.fetch_stalls[i],
                "fetch_faults": self.fetch_faults[i],
                "guard_state": self.guards[i].state}

    def _sensor_sample(self):
        """Sample S_i once, at the end of a tick (spec section 40).
        Health derivation, per cell: FAULT if any open, authorised
        record involving the cell holds attestations that do not
        verify against the live record (evidence the engine itself
        produced has failed); otherwise DEGRADED if any open record
        involving the cell is QUELL-held at the sample, or a
        revocation closed a record involving the cell in the tick
        just ended, or the cell has counted a fetch fault in this
        power cycle (the fetch-fault term is cumulative -- latched
        until reset -- the quell and revocation terms are sampled
        conditions of the tick just ended); otherwise OK. Only
        transitions are logged."""
        revoked = self._sensor_revoked_cells
        self._sensor_revoked_cells = set()
        for i in range(N_CELLS):
            quell_held = 0
            att_faults = 0
            for (src, dst), rec in self.sessions.items():
                if not rec.open or (src != i and dst != i):
                    continue
                if rec.Q == 0:
                    quell_held += 1
                if rec.authorised and not self._attestations_verify(rec):
                    att_faults += 1
            self.sensor_quell_held[i] = quell_held
            self.sensor_att_faults[i] = att_faults
            if att_faults:
                health = "FAULT"
            elif quell_held or i in revoked or self.fetch_faults[i] > 0:
                health = "DEGRADED"
            else:
                health = "OK"
            if health != self.sensor_health[i]:
                self.sensor_events.append(
                    (self.tick_count, i, self.sensor_health[i], health))
                self.sensor_health[i] = health
        self.sensor_sample_tick = self.tick_count

    # -- multi-clock integration (spec section 41) ---------------------------
    def clock_state(self):
        """The two clock domains and the crossing state between
        them (spec section 41). A pure read: calling it changes
        no state, and no engine path consults the host domain --
        the fabric, sessions and compute run in the core domain
        only."""
        return {"core_tick": self.tick_count,
                "host_tick": self.host_tick_count,
                "pending_h2c": len(self._cdc_pending_h2c),
                "pending_c2h": len(self._cdc_pending_c2h),
                "core_inbox": len(self.cdc_core_inbox),
                "host_inbox": len(self.cdc_host_inbox),
                "overflow_h2c": self.cdc_overflow_h2c,
                "overflow_c2h": self.cdc_overflow_c2h}

    def host_tick(self, n=1):
        """Advance the host clock domain by n ticks (spec section
        41). A host tick runs no core phase: it does not decrement
        any R_n, process any revocation, move any packet, execute
        any instruction or sample S_i. Its only effect inside the
        chip is on the core -> host synchroniser FIFO, whose
        entries count destination (host) ticks. Returns the new
        host tick count."""
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("host_tick count must be a positive integer")
        for _ in range(n):
            self.host_tick_count += 1
            self._cdc_advance("c2h")
        return self.host_tick_count

    def cdc_post_host(self, payload):
        """Post a host-domain message for the core domain (spec
        section 41). The message crosses only on core ticks: it
        lands in cdc_core_inbox after CDC_SYNC_STAGES core ticks,
        in FIFO order, exactly once. Returns the message's
        per-direction sequence number, or None if the FIFO is
        full -- a refused post is counted, changes no queued
        message, and is the poster's to retry (source-held, the
        section 13 rule at the domain boundary). A crossing
        message is a host-integration signal only: it is not a
        packet, carries no agreement authority (section 26), and
        no fabric path reads it -- there is no side door
        (section 31)."""
        if len(self._cdc_pending_h2c) >= CDC_DEPTH:
            self.cdc_overflow_h2c += 1
            return None
        seq = self._cdc_seq_h2c
        self._cdc_seq_h2c += 1
        self._cdc_pending_h2c.append(
            [seq, _cdc_snapshot(payload), CDC_SYNC_STAGES])
        return seq

    def cdc_post_core(self, payload):
        """Post a core-domain message for the host domain (spec
        section 41): the mirror of cdc_post_host. The message
        lands in cdc_host_inbox after CDC_SYNC_STAGES host ticks,
        counted by host_tick() alone -- core ticks do not move
        it. Returns the sequence number, or None on a full FIFO
        (counted, nothing queued)."""
        if len(self._cdc_pending_c2h) >= CDC_DEPTH:
            self.cdc_overflow_c2h += 1
            return None
        seq = self._cdc_seq_c2h
        self._cdc_seq_c2h += 1
        self._cdc_pending_c2h.append(
            [seq, _cdc_snapshot(payload), CDC_SYNC_STAGES])
        return seq

    def _cdc_advance(self, direction):
        """Run one destination-domain tick of a synchroniser FIFO
        (spec section 41): every pending entry's remaining count
        falls by one; entries reaching zero move to the
        destination inbox in FIFO order, exactly once, stamped
        with the destination tick that delivered them."""
        if direction == "h2c":
            pending, inbox, now = (self._cdc_pending_h2c,
                                   self.cdc_core_inbox, self.tick_count)
        else:
            pending, inbox, now = (self._cdc_pending_c2h,
                                   self.cdc_host_inbox,
                                   self.host_tick_count)
        still = []
        for seq, payload, remaining in pending:
            remaining -= 1
            if remaining <= 0:
                inbox.append((seq, payload, now))
            else:
                still.append([seq, payload, remaining])
        if direction == "h2c":
            self._cdc_pending_h2c = still
        else:
            self._cdc_pending_c2h = still

    def drive(self, cell, instr, session_key=None):
        """Present an admitted instruction to a cell's processing
        environment. It executes in the Compute phase of the next tick,
        clocked by the common clock (U-03) -- never immediately, and
        never if its session was revoked before that phase (v0.6:
        an instruction cannot bypass a processed revocation).
        The cell is validated at presentation (red-team pass 9,
        RT-16): it must be an integer (bools excluded) in
        0..N_CELLS-1, else ValueError and nothing is queued --
        previously a negative cell silently executed on the
        last-indexed cell (drive(-1, ...) ran on cell 7) and an
        out-of-range or mistyped cell raised inside tick."""
        if (not isinstance(cell, int) or isinstance(cell, bool)
                or not 0 <= cell < N_CELLS):
            raise ValueError(
                f"drive cell must be an integer in 0..{N_CELLS - 1}, "
                f"got {cell!r}")
        self._pending_compute.append((cell, instr, session_key))

    # Kept name from the earlier harnesses; drive() is the v0.7 term.
    def queue_compute(self, cell, instr, session_key=None):
        self.drive(cell, instr, session_key)

    def bind_job(self, cell, job):
        """Bind the job context under which a cell's driven
        instruction stream executes (spec section 7, job binding).
        A driven LOAD/STORE is admitted by memory only under the
        bound job; with no binding it is denied, as in V1 as first
        built (the carried D-V1-2 behaviour). The binding is part of
        the cell's execution context -- reset clears it with the
        region table. It is not an agreement and grants no
        communication authority: memory authority and communication
        authority remain independent (spec section 6).
        The cell is validated at presentation, as in drive
        (RT-16) and load_program (RT-15) (red-team pass 12,
        RT-18): it must be an integer (bools excluded) in
        0..N_CELLS-1, else ValueError and nothing is bound --
        previously bind_job(True, job) and bind_job(1.0, job)
        silently bound cell 1, because the binding dict's lookup
        by the real cell matches both keys, so a driven STORE and
        a fetched program executed under a job bound to no valid
        cell."""
        if (not isinstance(cell, int) or isinstance(cell, bool)
                or not 0 <= cell < N_CELLS):
            raise ValueError(
                f"bind_job cell must be an integer in "
                f"0..{N_CELLS - 1}, got {cell!r}")
        self.cell_jobs[cell] = job

    # -- instruction fetch (spec section 39) ----------------------------------
    def load_program(self, cell, program, job):
        """Load a program for fetched execution on a cell, owned by
        a job. The program is a non-empty sequence of instruction
        tuples over the section 5 operations plus the branch
        operations BRA / BZ / BNZ (spec section 39); anything else
        is refused with ValueError and nothing is loaded. Loading
        sets the cell's program counter to 0 and clears its halt
        flag, so a loaded program is ready to run. Fetch itself is
        gated by job binding: the program executes only while the
        cell's bound job is the program's job (Chip._fetch_phase).
        Loading is an operator action on the model, of the same
        standing as bind_job: it is not an agreement and grants no
        communication authority.
        Validation is complete, not opcode-only (red-team pass 8,
        RT-15): the cell must be an integer in range -- cell -1
        previously indexed cpus[-1] and reset cell 7's program
        counter and halt flag while loading a program keyed -1
        that could never fetch -- and every instruction must carry
        exactly its operation's operands, with register operands
        integers in 0..7 and a MOVI value an integer. Before this,
        a malformed instruction (wrong arity, register 99, a
        string register) loaded cleanly and raised IndexError /
        TypeError out of tick()'s fetch phase on every tick --
        no stall, no fault, no halt -- and a negative register
        operand silently aliased register 7. Branch targets are
        deliberately NOT range-checked here: section 39 gives
        them fetch-time semantics (halt fail-closed, fault
        counted), pinned by T-FETCH-02."""
        if isinstance(cell, bool) or not isinstance(cell, int) \
                or not (0 <= cell < N_CELLS):
            raise ValueError(f"bad cell {cell!r}")
        if not program:
            raise ValueError("program must be non-empty")

        def _reg(v):
            return isinstance(v, int) and not isinstance(v, bool) \
                and 0 <= v < 8

        prog = []
        for instr in program:
            if not isinstance(instr, (tuple, list)) or not instr \
                    or instr[0] not in CPU.OPS + CPU.BRANCH_OPS:
                raise ValueError(f"bad instruction {instr!r}")
            op = instr[0]
            if op == "MOVI":
                shape_ok = len(instr) == 3 and _reg(instr[1]) \
                    and isinstance(instr[2], int) \
                    and not isinstance(instr[2], bool)
            elif op in ("ADD", "SUB", "MUL", "AND", "OR", "XOR"):
                shape_ok = len(instr) == 4 \
                    and all(_reg(v) for v in instr[1:])
            elif op in ("LOAD", "STORE"):
                shape_ok = len(instr) == 3 \
                    and all(_reg(v) for v in instr[1:])
            elif op == "HALT":
                shape_ok = len(instr) == 1
            elif op == "BRA":
                shape_ok = len(instr) == 2
            else:   # BZ / BNZ: register operand; target at fetch
                shape_ok = len(instr) == 3 and _reg(instr[1])
            if not shape_ok:
                raise ValueError(f"bad instruction {instr!r}")
            prog.append(tuple(instr))
        self.cell_programs[cell] = (job, prog)
        self.cpus[cell].pc = 0
        self.cpus[cell].halted = False
        return True

    def _fetch_phase(self):
        """Fetch and execute at most one instruction per cell, in
        the Compute phase (spec section 39). A cell fetches only
        while a program is loaded, the CPU is not halted, and the
        cell's bound job is the program's job; otherwise the tick
        is a stall and the program counter does not move. A fetched
        LOAD/STORE denied by memory admission also stalls: the
        counter does not advance and the instruction is retried on
        the next tick. Fetch past the end of the program, or a
        branch whose target lies outside it, halts the CPU
        fail-closed and counts a fetch fault; the faulting
        instruction is not executed and not counted."""
        for cell in range(N_CELLS):
            entry = self.cell_programs.get(cell)
            if entry is None:
                continue
            cpu = self.cpus[cell]
            if cpu.halted:
                continue
            job, prog = entry
            if self.cell_jobs.get(cell) != job:
                self.fetch_stalls[cell] += 1
                continue
            if not (0 <= cpu.pc < len(prog)):
                cpu.halted = True
                self.fetch_faults[cell] += 1
                continue
            instr = prog[cpu.pc]
            if instr[0] in CPU.BRANCH_OPS:
                target = instr[1] if instr[0] == "BRA" else instr[2]
                if not isinstance(target, int) \
                        or isinstance(target, bool) \
                        or not (0 <= target < len(prog)):
                    cpu.halted = True
                    self.fetch_faults[cell] += 1
                    continue
            if not cpu.step(instr, self.memories[cell], None, job):
                self.fetch_stalls[cell] += 1

    # -- G-13 attestation mechanism (V1, model level) -------------------------
    # Specified in OCTIGARD-V1-SPEC.md, G-13 section. Each guard holds a
    # provisioned key. At establishment the source guard issues a key
    # attestation (att_k) over the canonical record encoding, and the
    # destination guard issues an authentication countersignature
    # (att_a) over the record encoding and att_k. Verification
    # recomputes both MACs from the LIVE record and compares in
    # constant time; it also requires the attestation to be unexpired
    # (current tick before the record's t_exp). Any mismatch, missing
    # attestation or expiry is failed evidence: fail-closed.
    def _record_bytes(self, rec):
        """The canonical encoding of the agreement record and the
        evidence snapshot the attestations cover. Deterministic; a
        model artefact (in silicon this maps to a fixed wire format)."""
        a = rec.agreement
        fields = ["OCTIGARD-V1-ATT", str(a.epoch), repr(a.job),
                  str(a.source), str(a.dest), str(a.classification),
                  str(a.quota), str(a.expiry), str(rec.tau_g),
                  str(rec.t_exp), str(rec.issue_tick),
                  str(rec.att_counter),
                  "1" if a.id_attested else "0",
                  "1" if a.ctx_ok else "0",
                  "1" if a.atomic else "0"]
        return "|".join(fields).encode("utf-8")

    def _issue_attestations(self, rec):
        """Establishment issuance (verification point VP-1). An
        attestation is issued only for a claim actually presented: no
        key claim, no att_k; no authentication claim, no att_a."""
        a = rec.agreement
        rec.att_k = None
        rec.att_a = None
        if a.key_valid:
            rec.att_k = hmac.new(self.guard_keys[a.source],
                                 b"K" + self._record_bytes(rec),
                                 hashlib.sha256).digest()
        if a.authenticated and rec.att_k is not None:
            rec.att_a = hmac.new(self.guard_keys[a.dest],
                                 b"A" + self._record_bytes(rec) + rec.att_k,
                                 hashlib.sha256).digest()

    # Constant-work verification (spec section 42): both MACs are
    # always recomputed and both constant-time compares always run,
    # whatever the record's attestation state. A missing attestation
    # is compared against (and, for att_a, computed over) a fixed
    # dummy value, and expiry and presence are folded in as terms
    # after the work is done -- no early return and no short-circuit
    # between the two halves, so the forwarding path performs
    # exactly 2 MACs and 2 compares in every attestation state
    # (valid, forged, unissued, expired). The truth values are
    # exactly those of the previous short-circuit form.
    _DUMMY_ATTESTATION = bytes(32)

    @staticmethod
    def _presented(value):
        """The attestation bytes as presented, or the dummy when the
        presented value is not bytes at all (fail-closed, and the
        compare still runs at full width)."""
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        return Chip._DUMMY_ATTESTATION

    def _att_k_valid(self, rec):
        presented = self._presented(rec.att_k)
        want = hmac.new(self.guard_keys[rec.agreement.source],
                        b"K" + self._record_bytes(rec),
                        hashlib.sha256).digest()
        match = hmac.compare_digest(want, presented)
        present = 1 if isinstance(rec.att_k, (bytes, bytearray)) else 0
        live = 1 if self.tick_count < rec.t_exp else 0
        return bool(int(match) & present & live)

    def _att_a_valid(self, rec):
        presented = self._presented(rec.att_a)
        want = hmac.new(self.guard_keys[rec.agreement.dest],
                        b"A" + self._record_bytes(rec)
                        + self._presented(rec.att_k),
                        hashlib.sha256).digest()
        match = hmac.compare_digest(want, presented)
        present = (1 if isinstance(rec.att_a, (bytes, bytearray)) else 0) \
            & (1 if isinstance(rec.att_k, (bytes, bytearray)) else 0)
        live = 1 if self.tick_count < rec.t_exp else 0
        return bool(int(match) & present & live)

    def _attestations_verify(self, rec):
        k_valid = self._att_k_valid(rec)
        a_valid = self._att_a_valid(rec)
        return bool(k_valid & a_valid)

    def attestation_valid(self, rec):
        """Public check: both G-13 attestations verify against the
        live record and the attestation is unexpired."""
        return self._attestations_verify(rec)

    def reissue_attestations(self, key, proof=None):
        """Re-issuance (spec section 19.7): the endpoint guards
        re-attest the record AS IT NOW STANDS. The attestation counter
        increments first, so the new attestations are issued over the
        new counter value; every previously issued attestation is
        bound by the canonical encoding to the old counter and stops
        verifying from this instant -- supersession is enforced by
        the encoding itself, not by a revocation list. Because
        re-issuance re-endorses the record's current field values, it
        is an authority act (spec section 26) and is gated where
        authority enforcement is on. On success the record's
        authorisation is recomputed on the establishment terms (LV,
        LC, the persisted-revocation set) against the fresh
        attestations, and endpoint guards that establishment left
        LOCKED are run through validation. Returns True iff the
        record now holds verifying attestations and is authorised;
        False if there is no such open record, or if authority
        enforcement denies the act."""
        rec = self.sessions.get(key)
        if rec is None or not rec.open:
            return False
        if not self._authority_gate(
                proof, "reissue", key[0], key[1], rec.att_counter + 1):
            return False
        return self._do_reissue(rec)

    def _do_reissue(self, rec):
        """The re-issuance itself, once the act is authorised (by the
        public entry point's gate, or as the second half of an
        authorised quota change -- section 26)."""
        rec.att_counter += 1
        self._issue_attestations(rec)
        # Authorisation is recomputed on the ESTABLISHMENT terms --
        # LV and LC and the section 27 persisted-revocation set --
        # not on LV alone. Checking LV only resurrected records
        # that establishment had refused: a persisted-revoked
        # identity, a self-pair (LC G), and a destination-fault
        # record (LC S) all came back authorised and delivered
        # (red-team pass 2, RT-06).
        a = rec.agreement
        lv = self._lv_establishment(a)
        lc = self._lc_establishment(a, rec, rec.dst_fault)
        persisted_revoked = (a.source, a.dest, a.epoch, repr(a.job)) \
            in self._persisted_revocations
        rec.authorised = bool(lv & lc) and self._attestations_verify(rec) \
            and rec.R > 0 and not persisted_revoked \
            and rec.agreement.quota >= 0
        if rec.authorised:
            for g in (rec.src_guard, rec.dst_guard):
                if g.state == Guard.LOCKED:
                    g.begin_validation()
                    g.validate(True)
            rec.snap_src = 1
            rec.snap_dst = 1
        return rec.authorised

    # -- C2B gates ------------------------------------------------------------
    def _lv_establishment(self, ag):
        """LV claims at connect establishment (C2B sec.03). The claims
        are necessary but not sufficient in V1: open_session also
        requires the G-13 attestations to verify (VP-1)."""
        return 1 if (ag.id_attested and ag.key_valid and ag.authenticated) else 0

    def _lc_establishment(self, ag, rec, dst_fault):
        """LC at connect establishment (C2B sec.04). G: the destination
        is a real, distinct cell of the array. S: destination endpoint
        can validate (no fault). T: tau_g > 0. C: context consistent."""
        g = 1 if (0 <= ag.dest < N_CELLS and ag.dest != ag.source) else 0
        s = 0 if dst_fault else 1
        t = 1 if rec.tau_g > 0 else 0
        c = 1 if ag.ctx_ok else 0
        return g & s & t & c

    def lv_live(self, rec):
        """LV at the forwarding instant (C2B sec.18: LV(t)). V1: the
        K and A terms hold only while the G-13 attestations verify
        against the live record (verification point VP-2)."""
        a = rec.agreement
        d = 1 if rec.src_state in (Guard.AUTHORISED, Guard.EXECUTING) else 0
        claims = 1 if (a.id_attested and a.key_valid and a.authenticated) else 0
        return claims & (1 if self._attestations_verify(rec) else 0) & d

    def lc_live(self, rec):
        """LC at the forwarding instant. G is structural at this point:
        the record exists only for its agreed (source, destination)
        pair; the request-side G check happens at admission."""
        s = 1 if rec.dst_state in (Guard.AUTHORISED, Guard.EXECUTING) else 0
        t = 1 if rec.R > 0 else 0
        c = 1 if rec.agreement.ctx_ok else 0
        return s & t & c

    def forwarding(self, rec):
        """C2B sec.06 / sec.18: F = LV AND LC AND (tau_r > 0) AND Q_b.
        F is binary. There is no third state (B2 fix)."""
        return (self.lv_live(rec) & self.lc_live(rec)
                & (1 if rec.R > 0 else 0) & rec.Q)

    def _validity_truth(self, rec):
        """The session's actual validity, as re-verification computes it."""
        return 1 if (rec.open and rec.authorised
                     and self.forwarding(rec) == 1) else 0

    def reverify(self, key):
        """Cross-verification refresh (C2B-G07 pattern): both guards
        recompute the session validity; snapshots are set to the truth.
        The truth is computed through forwarding(), which in V1
        includes G-13 attestation verification (VP-3)."""
        rec = self.sessions.get(key)
        if rec is None:
            return False
        truth = self._validity_truth(rec)
        rec.snap_src = truth
        rec.snap_dst = truth
        if truth == 1:
            rec.quenched = False
        return truth == 1

    def j_cost(self, rec):
        """C2B sec.08: J(P) for this transfer's single-edge path.
        L_e = ticks waited; ETX_e = 1 + failed delivery attempts;
        U_e = destination ingress occupancy AT THE INSTANT OF THIS
        EVALUATION (V1 definition, resolving the v0.7 pinning defect:
        the Fabric phase calls this at each lane assignment, after
        earlier moves in the same phase have landed, so U_e prices
        congestion created within the tick as well as before it);
        R_e = fraction of tau_g consumed. Weights are the V1 normative
        defaults: ALPHA = BETA = GAMMA = 1, DELTA = 0."""
        L_e = rec.wait
        ETX_e = 1 + rec.attempts
        U_e = len(self.ingress[rec.agreement.dest])
        R_e = ((rec.tau_g - rec.R) / rec.tau_g) if rec.tau_g > 0 else 1.0
        return ALPHA * L_e + BETA * ETX_e + GAMMA * U_e + DELTA * R_e

    # -- connect management ---------------------------------------------------
    def open_session(self, agreement, dst_fault=False, proof=None):
        """Establish a connect record e at the source cell's point. The
        record exists even when LV or LC fails at establishment: the
        connection is up, forwarding is prohibited (C2B sec.15). Both
        endpoint guards run LOCKED -> VALIDATING -> AUTHORISED, or back
        to LOCKED if establishment is not authorised.
        Authority (spec section 26): where enforcement is on, a valid
        authority proof over the agreement's exact terms is required;
        a denied establishment creates no record and returns None.
        The agreement's source and destination cells are validated
        first (red-team pass 12, RT-18), on the same terms as
        drive / load_program / bind_job: each must be an integer
        (bools excluded) in 0..N_CELLS-1, else ValueError and no
        record is created -- previously a bool source or
        destination silently aliased the cell it equals (an
        agreement from True established authorised as cell 1 and
        delivered), and a float raised TypeError from the point
        lookup instead of failing as a validation.
        The agreement's numeric fields are validated on the same
        terms (red-team pass 13, RT-19): epoch, classification,
        quota, expiry and each TTL component (when present) must
        be an integer, bools excluded, else ValueError before the
        authority gate and no record is created. Previously a bool
        epoch or classification established authorised and
        delivered (True == 1 in every comparison, while the
        attestation and revocation encodings carry 'True' -- and a
        revoked bool-epoch identity exported a revocation entry
        the section-27 validator itself refuses, so the
        protected-state save raised), a float quota / epoch / TTL
        delivered under a non-integer agreement, string fields
        raised TypeError inside establishment, and a string
        classification or expiry carrying the '|' separator made
        two different agreements share one str()-joined section-26
        authority encoding, so a proof issued for one passed the
        gate for the other."""
        for _cell in (agreement.source, agreement.dest):
            if (not isinstance(_cell, int)
                    or isinstance(_cell, bool)
                    or not 0 <= _cell < N_CELLS):
                raise ValueError(
                    f"agreement cell must be an integer in "
                    f"0..{N_CELLS - 1}, got {_cell!r}")
        for _name, _val in (
                ("epoch", agreement.epoch),
                ("classification", agreement.classification),
                ("quota", agreement.quota),
                ("expiry", agreement.expiry),
                ("ttl_req", agreement.ttl_req),
                ("ttl_lv", agreement.ttl_lv),
                ("ttl_lc", agreement.ttl_lc),
                ("ttl_q", agreement.ttl_q),
                ("ttl_r", agreement.ttl_r)):
            if _val is None and _name.startswith("ttl_"):
                continue
            if not isinstance(_val, int) or isinstance(_val, bool):
                raise ValueError(
                    f"agreement {_name} must be an integer, "
                    f"got {_val!r}")
        if not self._authority_gate(
                proof, "open", agreement.epoch, repr(agreement.job),
                agreement.source, agreement.dest,
                agreement.classification, agreement.quota,
                agreement.expiry):
            return None
        key = (agreement.source, agreement.dest)
        existing = self.sessions.get(key)
        if existing is not None and existing.open \
                and (existing.authorised or existing.quota_used > 0
                     or existing.inflight_count() > 0):
            # One live record per directional pair. Replacing a
            # record that is carrying service would silently reset
            # its quota account and sequence state, and would orphan
            # its in-flight packets from the conservation accounting
            # (section 29, P5): the establishment is refused and the
            # live record stands. An open record that never
            # authorised -- a failed establishment, a persisted
            # revocation -- carries no service and may be replaced:
            # section 27's rule that a new identity restores service
            # depends on it (red-team pass 1, findings C4/C5/C6).
            return None
        rec = Connect(agreement, self.tick_count)
        rec.dst_fault = dst_fault
        rec.point = self.points[agreement.source]
        # G-13 VP-1: attestations are issued over the new record and
        # must verify before the record can be authorised.
        self._issue_attestations(rec)
        lv = self._lv_establishment(agreement)
        lc = self._lc_establishment(agreement, rec, dst_fault)
        rec.authorised = bool(lv & lc) and self._attestations_verify(rec)
        # Persisted revocation (spec section 27): an identity revoked
        # in a previous power cycle and loaded from protected state
        # establishes unauthorised in this one. The record exists --
        # the connection is up, forwarding is prohibited -- and only
        # a new identity (a new epoch, or a different job) restores
        # service; the authority cannot un-revoke by re-opening.
        if (agreement.source, agreement.dest, agreement.epoch,
                repr(agreement.job)) in self._persisted_revocations:
            rec.authorised = False
        # A negative authorised quota is not a service level: the
        # record establishes unauthorised (external test, Grok Test
        # Set 2, 2026-12-17 -- pre-patch it established authorised
        # and merely failed every admission arithmetically; the
        # authority path already refuses negative quotas in
        # set_quota).
        if agreement.quota < 0:
            rec.authorised = False
        for g in (rec.src_guard, rec.dst_guard):
            g.begin_validation()
            g.validate(rec.authorised)
        if rec.authorised:
            rec.snap_src = 1
            rec.snap_dst = 1
        self.sessions[key] = rec
        return rec

    def schedule_revocation(self, key):
        self._revocations.append(key)

    def schedule_quell_revocation(self, key):
        self._quell_revocations.append(key)

    def quell_restore(self, key):
        """A QUELL restore is a re-authorisation event applied between
        ticks. On a closed (expired/revoked) session it has no effect:
        expired authority cannot reactivate (C2B sec.14)."""
        rec = self.sessions.get(key)
        if rec is not None and rec.open:
            rec.Q = 1

    def advance_epoch(self, new_epoch, proof=None):
        """U-15: a new epoch closes all sessions of the previous epoch.
        Outstanding and reserved packets are cleared (logical buffer
        clearing on session close); packets already delivered remain
        valid in the destination's delivered-data record -- delivery
        already happened under a then-valid agreement. Applied as an
        external event at a tick boundary.
        Authority (spec section 26): advancing the epoch is an
        authority act; where enforcement is on, a valid proof is
        required. Returns True iff the epoch advanced."""
        if not self._authority_gate(proof, "epoch", new_epoch):
            return False
        if new_epoch <= self.epoch:
            return False
        for rec in self.sessions.values():
            if rec.open and rec.agreement.epoch < new_epoch:
                self._clear_inflight(rec, "epoch")
                self.sensor_clears[rec.agreement.source] += 1
                self.sensor_clears[rec.agreement.dest] += 1
                rec.open = False
                rec.src_guard.clear_direct()
                rec.dst_guard.clear_direct()
        self.epoch = new_epoch
        return True

    def set_quota(self, key, new_quota, proof=None):
        """Authority act (spec section 26): change a live record's
        authorised byte quota. The quota is a covered field of the
        record encoding, so the change re-issues the record's
        attestations in the same act (counter increments, section
        19.7) -- a quota change without re-issuance would simply
        kill the session at the next verification point. A quota
        below the bytes already used is refused: the invariant
        0 <= Q_used <= Q_authorised may not be broken by the
        authority either. Returns True iff the change was applied
        and the record is authorised under the new quota."""
        rec = self.sessions.get(key)
        if rec is None or not rec.open:
            return False
        if not self._authority_gate(proof, "quota", key[0], key[1],
                                    new_quota):
            return False
        if new_quota < 0 or new_quota < rec.quota_used:
            return False
        rec.agreement.quota = new_quota
        return self._do_reissue(rec)

    def _clear_inflight(self, rec, cause):
        n = rec.inflight_count()
        rec.outstanding = None
        rec.batch = []
        if n:
            self.packets_cleared[cause] += n

    def _close_with_guard_path(self, rec, cause):
        """Close a record, running its endpoint guards through the
        revocation or expiry path of the completed machine (U-04)."""
        self._clear_inflight(rec, cause)
        a0 = rec.agreement
        self.sensor_clears[a0.source] += 1
        self.sensor_clears[a0.dest] += 1
        if cause == "revocation":
            self._sensor_revoked_cells.add(a0.source)
            self._sensor_revoked_cells.add(a0.dest)
        rec.open = False
        if cause == "revocation":
            a = rec.agreement
            self._revoked_identities.add(
                (a.source, a.dest, a.epoch, repr(a.job)))
        for g in (rec.src_guard, rec.dst_guard):
            if g.state in (Guard.AUTHORISED, Guard.EXECUTING):
                if cause == "revocation":
                    g.revoke()
                else:
                    g.expire()
                g.clear()
            elif g.state != Guard.LOCKED:
                g.clear_direct()

    # -- admission --------------------------------------------------------------
    def _conditions(self, rec, req, expected_seq=None):
        """LV AND LC AND the chip-native session checks, evaluated
        against the request -- v0.6 sec.04-05's eight conditions minus
        quota, distributed per the integration document's assignment:
        identity -> LV-I; job, class -> LC-C; direction -> LC-G;
        expiry -> LC-T; epoch, sequence -> the session component.
        Quota is checked separately so a batch can be charged as one
        reservation (U-16)."""
        if rec is None or not rec.open or not rec.authorised:
            return False
        a = rec.agreement
        # LV = I AND K AND A AND D (C2B sec.03). Identity validation in
        # the behavioural model means: the claimed identity equals the
        # agreement's source (U-15's statement). In V1, K and A
        # additionally require the G-13 attestations to verify against
        # the live record at this admission instant.
        I = a.id_attested and req.identity == a.source
        K = a.key_valid and self._att_k_valid(rec)
        A = a.authenticated and self._att_a_valid(rec)
        D = rec.src_state in (Guard.AUTHORISED, Guard.EXECUTING)
        LV = I and K and A and D
        # LC = G AND S AND T AND C (C2B sec.04)
        G = (req.source, req.dest) == (a.source, a.dest)
        S = rec.dst_state in (Guard.AUTHORISED, Guard.EXECUTING)
        T = req.tick < rec.t_exp
        C = a.ctx_ok and req.job == a.job and req.classification == a.classification
        LC = G and S and T and C
        # Chip-native session protection (v0.6 sec.01-03). For a
        # batch member, expected_seq is the member's consecutive
        # sequence number (U-16); otherwise it is the next sequence.
        if expected_seq is None:
            expected_seq = rec.next_seq
        sess = req.epoch == a.epoch and req.seq == expected_seq
        return bool(LV and LC and sess)

    def admission_ok(self, rec, req):
        """Packet admission at the source guard: the conditions plus
        the quota invariant 0 <= Q_used <= Q_authorised (sec.06-07)."""
        if not self._conditions(rec, req):
            return False
        return rec.quota_used + req.nbytes <= rec.agreement.quota

    def send(self, req, word):
        """Attempt admission of one packet. Returns True if admitted.
        One outstanding packet per directional session (Phase 05); a
        session holding an atomic reservation is busy until it drains."""
        key = (req.source, req.dest)
        rec = self.sessions.get(key)
        if req.nbytes != WORD_BYTES:
            # The packet carries exactly one 32-bit word (section
            # 10), and the declared size is what admission checks and
            # the quota account charges. A request declaring any
            # other size -- zero, negative, or merely different --
            # would move a packet the quota never accounted for, so
            # it is refused outright (red-team pass 1, findings
            # C2/C3).
            return False
        if not self.admission_ok(rec, req):
            return False
        if rec.outstanding is not None or rec.batch:
            return False
        rec.outstanding = Packet(req.source, req.dest, req.classification,
                                 req.epoch, req.seq, word)
        rec.quota_used += req.nbytes
        rec.next_seq += 1
        rec.wait = 0
        rec.attempts = 0
        self.packets_admitted += 1
        if not (0 <= rec.quota_used <= rec.agreement.quota):
            self.quota_invariant_held = False
        return True

    def send_batch(self, req, words):
        """U-16: multi-packet atomic reservation. The whole batch is
        admitted or none of it is. The batch size is bounded by the
        destination's ingress queue depth, QUEUE_DEPTH = 4 -- not by
        the scheduler section's 16-message batch figure, because a
        reservation larger than the queue it must land in cannot be
        honoured (reconciliation stated in the spec). The batch counts
        as one reservation against the agreement's byte quota. Only a
        connection whose agreement carries the atomic property may use
        it; the one-outstanding rule remains the default."""
        key = (req.source, req.dest)
        rec = self.sessions.get(key)
        if rec is None or not rec.atomic:
            return False
        if req.nbytes != WORD_BYTES:
            return False    # declared size must match the packet (send)
        n = len(words)
        if n < 1 or n > QUEUE_DEPTH:
            return False
        if rec.outstanding is not None or rec.batch:
            return False
        # All-or-none: every packet's conditions are checked against
        # its consecutive sequence number before anything is charged.
        for i in range(n):
            probe = Request(req.identity, req.job, req.source, req.dest,
                            req.classification, req.epoch,
                            rec.next_seq + i, WORD_BYTES, req.tick)
            if not self._conditions(rec, probe, expected_seq=rec.next_seq + i):
                return False
        if rec.quota_used + WORD_BYTES * n > rec.agreement.quota:
            return False
        rec.batch = [Packet(req.source, req.dest, req.classification,
                            req.epoch, rec.next_seq + i, words[i])
                     for i in range(n)]
        rec.quota_used += WORD_BYTES * n     # one reservation
        rec.next_seq += n
        rec.wait = 0
        rec.attempts = 0
        self.packets_admitted += n
        if not (0 <= rec.quota_used <= rec.agreement.quota):
            self.quota_invariant_held = False
        return True

    # -- one tick --------------------------------------------------------------
    def tick(self):
        # Clock phase: the common clock advances; TTL counts down (C2B
        # sec.05 recurrence R_{n+1} = max(0, R_n - dt_n), dt_n = 1 tick).
        self.tick_count += 1
        # Clock-domain crossing (spec section 41): host -> core
        # synchroniser entries count this core tick at the tick
        # boundary, before every phase, so a message delivered by
        # this tick is core-domain state for the whole tick. Core
        # -> host entries do not move here: they count host ticks.
        self._cdc_advance("h2c")
        for rec in self.sessions.values():
            if rec.open:
                rec.R = max(0, rec.R - 1)
        # Revocation phase: QUELL revocations and guard revocations are
        # processed before expiry, fabric and compute (v0.6 sec.06-07;
        # C2B sec.06: QUELL is the enforcement layer). A QUELL
        # revocation sets Gate_n = 0 and prohibits forwarding while the
        # record continues to exist; a guard revocation closes it.
        for key in self._quell_revocations:
            rec = self.sessions.get(key)
            if rec is not None and rec.open:
                rec.Q = 0
        self._quell_revocations = []
        for key in self._revocations:
            rec = self.sessions.get(key)
            if rec is not None and rec.open:
                self._close_with_guard_path(rec, "revocation")
        self._revocations = []
        # Expiry phase: R_n = 0 closes the session; in-flight packets
        # are cleared, not delivered (C2B sec.14: R_n = 0 => Gate_n = 0).
        for rec in self.sessions.values():
            if rec.open and rec.R <= 0:
                self._close_with_guard_path(rec, "expiry")
        # Fabric phase: per packet, evaluate F live (C2B sec.06), then
        # the B2 cross-verification (fixed form only), then select by
        # J(P) over P_valid only (C2B sec.08), ties broken round-robin.
        # V1 SELECTION IS ITERATIVE: at each lane assignment, J is
        # re-evaluated live for every remaining feasible transfer, so
        # U_e is the destination occupancy at the move instant --
        # including packets moved earlier in this same phase (the V1
        # U_e definition). A packet that finds no queue room stays
        # outstanding at its session (source-held, U-07) and is not
        # reconsidered until the next tick.
        ready = [k for k, s in self.sessions.items()
                 if s.open and s.movable() is not None]
        if ready:
            start = self._rr % len(ready)
            ready = ready[start:] + ready[:start]
        feasible = []
        for key in ready:
            rec = self.sessions[key]
            rec.wait += 1
            if self.forwarding(rec) != 1:
                continue                      # F = 0: not in P_valid
            b2 = 0.5 * (rec.snap_src + rec.snap_dst)
            if b2 == 0.5:
                rec.quenched = True           # unresolved evidence: quench
                continue                      # this event only (fail-closed)
            if b2 == 0:
                continue                      # guards agree: invalid
            feasible.append(key)
        moved = 0
        while feasible and moved < self.lanes:
            # Lowest live J wins; the scan keeps the first minimum in
            # rotated order, so exact ties break round-robin (BD-7).
            best = None
            best_cost = None
            for key in feasible:
                cost = self.j_cost(self.sessions[key])
                if best_cost is None or cost < best_cost:
                    best = key
                    best_cost = cost
            rec = self.sessions[best]
            dst = best[1]
            feasible.remove(best)
            if len(self.ingress[dst]) < QUEUE_DEPTH:
                pkt = rec.pop_movable()
                self.ingress[dst].append(pkt)
                lane = (self._rr + moved) % self.lanes
                self.lane_loads[lane] += 1
                moved += 1
                self.deliveries_with_F1 += 1  # F was 1 for this delivery
            else:
                rec.attempts += 1             # ETX grows on a failed attempt
        self._rr += moved
        # Queue peaks, each with its scope (U-05)
        self.peak_queue["aggregate"] = max(
            self.peak_queue["aggregate"],
            sum(len(q) for q in self.ingress.values()))
        self.peak_queue["per_cell"] = max(
            self.peak_queue["per_cell"],
            max(len(q) for q in self.ingress.values()))
        self.peak_queue["per_session"] = max(
            self.peak_queue["per_session"],
            max((s.inflight_count() for s in self.sessions.values()),
                default=0))
        # Compute phase: destinations consume their ingress queues --
        # delivery completes and the word lands in the destination's
        # delivered-data record. Driven instructions execute unless
        # their session was revoked (a processed revocation cannot be
        # bypassed).
        for dst in range(N_CELLS):
            for pkt in self.ingress[dst]:
                self.memories[dst].received[pkt.source] = pkt.word
                self.bytes_delivered += pkt.nbytes
                self.packets_delivered += 1
                self.sensor_deliveries[dst] += 1
                rec = self.sessions.get((pkt.source, dst))
                self.delivery_log.append(
                    (self.tick_count, (pkt.source, dst), pkt.seq,
                     rec.t_exp if rec is not None else None,
                     rec.issue_tick if rec is not None else None))
                self.delivery_words.append(pkt.word)
            self.ingress[dst] = []
        pending, self._pending_compute = self._pending_compute, []
        for (cell, instr, skey) in pending:
            if skey is not None:
                rec = self.sessions.get(skey)
                if rec is None or not rec.open:
                    continue    # a processed revocation cannot be bypassed
            self.cpus[cell].step(instr, self.memories[cell], None,
                                 self.cell_jobs.get(cell))
        # Fetched execution runs in the same Compute phase, after
        # the driven instructions (spec section 39).
        self._fetch_phase()
        # Telemetry phase: S_i samples once per tick, after every
        # other phase has run, so a sample rests on the tick's
        # completed state (spec section 40). Sampling changes no
        # engine state beyond the sensor system's own.
        self._sensor_sample()

    def run_until_idle(self, max_ticks=100000):
        ticks = 0
        while ticks < max_ticks:
            busy = any(s.open and s.movable() is not None
                       for s in self.sessions.values())
            if not busy and not self._revocations and not self._pending_compute:
                break
            self.tick()
            ticks += 1
        return ticks

    def held_packets(self):
        """Packets admitted and still held: outstanding, reserved, or
        sitting in an ingress queue between Fabric and Compute."""
        return (sum(s.inflight_count() for s in self.sessions.values())
                + sum(len(q) for q in self.ingress.values()))


def make_agreement(src, dst, quota=1 << 20, expiry=10 ** 9, job="J", epoch=1, cls=1, **kw):
    return Agreement(epoch, job, src, dst, cls, quota, expiry, **kw)


def make_request(ag, seq=0, tick=0, **overrides):
    req = Request(ag.source, ag.job, ag.source, ag.dest, ag.classification,
                  ag.epoch, seq, WORD_BYTES, tick)
    for k, v in overrides.items():
        setattr(req, k, v)
    return req
