#!/usr/bin/env python3
"""
OCTIGARD APPLICATION -- DEVICE LAYER
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Simulated user devices -- PHONE, LAPTOP, CAMERA, SENSOR, ACTUATOR --
that attach to cells of the OCTIGARD chip and exchange data with each
other and with cells. The device layer builds NO parallel permission
system: every byte a device moves travels through the golden model's
own fabric, guards and agreements (octigard.Chip). A device send is a
chip send on the session between the device's cell and the target
cell, with the model's admission conjunction deciding.

CONNECTION LIFECYCLE (explicit, and visible end to end):

    attach     a device exists, bound to one cell, DISCONNECTED
    CONNECT    the device connects to its cell; the connection state
               (connected / disconnected, cell, since which tick) is
               device-layer state, shown in the dashboard
    ... data still requires a live AGREEMENT on top of the
    connection: connectivity is not authorization. A connected device
    with no agreement is denied, and the denial is logged.
    DISCONNECT the device leaves its cell; its sends are denied while
               disconnected. Disconnect does not close agreements --
               on reconnect, a still-live agreement carries data again.

BEHAVIOUR RULES (each one is the engine's rule, exercised through the
device API and covered by the test suite, T-DEV-*):

  - no agreement in force            -> send denied (default-deny)
  - device disconnected              -> send denied
  - quota exhausted                  -> stream stops mid-stream
  - agreement expiry (R reaches 0)   -> stream stops mid-stream;
                                        in-flight packets are cleared
                                        by expiry, never delivered
  - QUELL off                        -> packets are held at the source,
                                        not delivered and not cleared;
                                        QUELL restore lets them move
  - revocation                       -> session closes at the next
                                        tick; in-flight packets are
                                        cleared, never delivered;
                                        later sends are denied
  - epoch advance                    -> the device's sessions close;
                                        later sends are denied until a
                                        new agreement is opened in the
                                        new epoch

Every device action and every denial is written to the application's
event log (the same log the dashboard streams) through the event sink
given to DeviceNetwork.
"""

from datetime import datetime, timezone

from octigard import WORD_BYTES, authority_mac, make_agreement, make_request

DEVICE_TYPES = ("PHONE", "LAPTOP", "CAMERA", "SENSOR", "ACTUATOR")

# Retained inbox entries per device (red-team pass 7, RT-14): the
# inbox is folded into every dashboard snapshot in full, so an
# unbounded inbox made every snapshot -- and the server's work per
# snapshot -- grow without limit over a long run. The retained
# entries are the most recent INBOX_LIMIT; the total number of
# deliveries observed is counted separately (Device.inbox_total)
# and never truncated.
INBOX_LIMIT = 400


def _wall_now():
    return datetime.now(timezone.utc).isoformat()


class Device:
    def __init__(self, network, device_id, dtype, cell, name=None):
        if dtype not in DEVICE_TYPES:
            raise ValueError(f"unknown device type: {dtype!r}")
        self.network = network
        self.id = device_id
        self.type = dtype
        self.name = name or device_id
        self.cell = cell
        self.connected = False
        self.connected_tick = None     # chip tick at CONNECT
        self.connected_wall = None     # wall-clock ISO at CONNECT
        self.inbox = []                # deliveries observed, from the
                                       # engine's delivery log; the
                                       # most recent INBOX_LIMIT are
                                       # retained (RT-14)
        self.inbox_total = 0           # every delivery observed,
                                       # counted in full (RT-14)

    # -- lifecycle ------------------------------------------------------
    def connect(self):
        if self.connected:
            return False
        self.connected = True
        self.connected_tick = self.network.chip.tick_count
        self.connected_wall = _wall_now()
        self.network._log("DEVICE CONNECT",
                          f"{self.id} ({self.type}) connected to cell {self.cell} "
                          f"at tick {self.connected_tick}")
        return True

    def disconnect(self):
        if not self.connected:
            return False
        self.connected = False
        self.network._log("DEVICE DISCONNECT",
                          f"{self.id} ({self.type}) disconnected from cell {self.cell} "
                          f"at tick {self.network.chip.tick_count}")
        self.connected_tick = None
        self.connected_wall = None
        return True

    # -- state, derived from the engine ----------------------------------
    def status(self):
        chip = self.network.chip
        sessions = []
        for (s, d), rec in sorted(chip.sessions.items()):
            if s == self.cell or d == self.cell:
                sessions.append({
                    "peer_cell": d if s == self.cell else s,
                    "direction": "out" if s == self.cell else "in",
                    "open": rec.open,
                    "authorised": rec.authorised,
                    "att_valid": chip.attestation_valid(rec),
                    "quota_used": rec.quota_used,
                    "quota": rec.agreement.quota,
                    "R": rec.R, "tau_g": rec.tau_g,
                    "Q": rec.Q, "gate": rec.gate(),
                })
        return {
            "id": self.id, "type": self.type, "name": self.name,
            "cell": self.cell,
            "connected": self.connected,
            "connected_tick": self.connected_tick,
            "connected_wall": self.connected_wall,
            "sessions": sessions,
            "inbox": list(self.inbox),
            "delivered_to_device": self.inbox_total,
        }


class DeviceNetwork:
    """The devices attached to one Chip, and their traffic."""

    def __init__(self, chip, event_sink=None, authority_key=None):
        self.chip = chip
        self.devices = {}              # device_id -> Device
        self._sink = event_sink or (lambda kind, detail: None)
        self._log_cursor = 0           # delivery_log entries processed
        # Agreement authority (spec section 26): when the network
        # holds the installation's authority key, its agreement
        # openings are signed with it, as the application requires.
        self._authority_key = authority_key

    def _log(self, kind, detail):
        self._sink(kind, detail)

    # -- device management -------------------------------------------------
    def add_device(self, device_id, dtype, cell, name=None):
        if device_id in self.devices:
            raise ValueError(f"duplicate device id: {device_id!r}")
        if not (0 <= cell < 8):
            raise ValueError(f"cell out of range: {cell!r}")
        dev = Device(self, device_id, dtype, cell, name)
        self.devices[device_id] = dev
        self._log("DEVICE ATTACH",
                  f"{device_id} ({dtype}) attached to cell {cell} (disconnected)")
        return dev

    def get(self, device_id):
        return self.devices[device_id]

    def connect(self, device_id):
        return self.devices[device_id].connect()

    def disconnect(self, device_id):
        return self.devices[device_id].disconnect()

    def resolve_cell(self, target):
        """A target is a device id or a cell number."""
        if isinstance(target, int):
            return target
        return self.devices[target].cell

    def device_on_cell(self, cell):
        for dev in self.devices.values():
            if dev.cell == cell:
                return dev.id
        return None

    # -- agreements -----------------------------------------------------------
    def open_agreement(self, device_id, target, quota=4096, job=None,
                       cls=1, ttl_req=None, atomic=False):
        """Open a model agreement between the device's cell and the
        target (device or cell), in the chip's current epoch. The
        agreement is the ONLY permission: opening one is an operator
        action, and the engine's establishment checks (LV, LC, G-13
        attestation) decide whether it is authorised."""
        dev = self.devices[device_id]
        dst = self.resolve_cell(target)
        ag = make_agreement(
            dev.cell, dst, quota=quota,
            job=job or f"DEV-{device_id}", epoch=self.chip.epoch,
            cls=cls, ttl_req=ttl_req, atomic=atomic)
        proof = None
        if self._authority_key is not None:
            proof = authority_mac(self._authority_key, "open", ag.epoch,
                                  repr(ag.job), ag.source, ag.dest,
                                  ag.classification, ag.quota, ag.expiry)
        rec = self.chip.open_session(ag, proof=proof)
        if rec is None:
            existing = self.chip.sessions.get((ag.source, ag.dest))
            if existing is not None and existing.open:
                # The model refuses to replace a live record
                # (red-team pass 1, C4/C5/C6): the agreement already
                # in force on this pair is the agreement.
                self._log("DEVICE AGREEMENT",
                          f"{device_id} -> cell {dst}: agreement already "
                          f"open on this pair; the live record stands "
                          f"(quota {existing.agreement.quota}, "
                          f"used {existing.quota_used})")
                return existing
            self._log("DEVICE AGREEMENT DENIED",
                      f"{device_id} -> cell {dst}: authority "
                      f"authorisation failed (spec section 26)")
            return None
        self._log("DEVICE AGREEMENT",
                  f"{device_id} -> cell {dst}: agreement opened, "
                  f"authorised={rec.authorised} "
                  f"attestation_valid={self.chip.attestation_valid(rec)} "
                  f"quota {ag.quota} tau_g {rec.tau_g}")
        return rec

    # -- traffic ----------------------------------------------------------------
    def deny_reason(self, dev, dst_cell):
        """Why a send was denied, read from live engine/device state."""
        if not dev.connected:
            return "device not connected"
        rec = self.chip.sessions.get((dev.cell, dst_cell))
        if rec is None:
            return "no agreement in force (connectivity is not authorization)"
        if not rec.open:
            return "agreement closed (revoked, expired, or epoch-ended)"
        if not rec.authorised:
            return "agreement not authorised (LV/LC/attestation failed)"
        if rec.outstanding is not None or rec.batch:
            return "session busy (one outstanding packet / reservation held)"
        if rec.quota_used + WORD_BYTES > rec.agreement.quota:
            return "quota exhausted"
        if rec.R <= 0:
            return "agreement expired"
        return "admission conjunction false (conditions or attestation)"

    def send(self, device_id, target, word):
        """One packet from a device to a target device or cell, through
        the engine. Returns True iff the engine admitted it. Every
        denial is logged with its reason."""
        dev = self.devices[device_id]
        dst = self.resolve_cell(target)
        if dev.connected:
            rec = self.chip.sessions.get((dev.cell, dst))
            if rec is not None and rec.open and rec.authorised:
                req = make_request(rec.agreement, seq=rec.next_seq,
                                   tick=self.chip.tick_count)
                if self.chip.send(req, word):
                    self._log("DEVICE SEND",
                              f"{device_id} -> cell {dst} seq {req.seq} "
                              f"word {word} admitted "
                              f"(quota {rec.quota_used}/{rec.agreement.quota})")
                    return True
        reason = self.deny_reason(dev, dst)
        self._log("DEVICE DENIED", f"{device_id} -> cell {dst}: {reason}")
        return False

    def send_batch(self, device_id, target, words):
        dev = self.devices[device_id]
        dst = self.resolve_cell(target)
        if dev.connected:
            rec = self.chip.sessions.get((dev.cell, dst))
            if rec is not None and rec.open and rec.authorised and rec.atomic:
                req = make_request(rec.agreement, seq=rec.next_seq,
                                   tick=self.chip.tick_count)
                if self.chip.send_batch(req, list(words)):
                    self._log("DEVICE SEND",
                              f"{device_id} -> cell {dst}: batch of "
                              f"{len(words)} admitted as one reservation")
                    return True
        reason = self.deny_reason(dev, dst) if dev.connected \
            else "device not connected"
        self._log("DEVICE DENIED",
                  f"{device_id} batch -> cell {dst}: {reason}")
        return False

    # -- enforcement passthroughs (the engine enforces; these log) -------------
    def revoke(self, device_id, target):
        dev = self.devices[device_id]
        dst = self.resolve_cell(target)
        self.chip.schedule_revocation((dev.cell, dst))
        self._log("DEVICE REVOKE SCHEDULED",
                  f"{device_id} -> cell {dst} (processed next tick)")

    def quell_off(self, device_id, target):
        dev = self.devices[device_id]
        dst = self.resolve_cell(target)
        self.chip.schedule_quell_revocation((dev.cell, dst))
        self._log("DEVICE QUELL OFF SCHEDULED",
                  f"{device_id} -> cell {dst} (processed next tick)")

    def quell_restore(self, device_id, target):
        dev = self.devices[device_id]
        dst = self.resolve_cell(target)
        self.chip.quell_restore((dev.cell, dst))
        rec = self.chip.sessions.get((dev.cell, dst))
        self._log("DEVICE QUELL RESTORE",
                  f"{device_id} -> cell {dst} Q={rec.Q if rec else '?'}")

    # -- delivery observation ------------------------------------------------------
    def sync_inboxes(self):
        """Fold new engine deliveries into device inboxes. Delivery is
        an engine fact (chip.delivery_log); a device whose cell is the
        destination observes the word that delivery carried, from the
        engine's per-delivery word record (chip.delivery_words)."""
        log = self.chip.delivery_log
        while self._log_cursor < len(log):
            tick, (src, dst), seq, _t_exp, _issue = log[self._log_cursor]
            # The word of THIS delivery, from the engine's per-delivery
            # record -- not from the destination's delivered-data
            # record, which holds only the latest word per source and
            # would stamp an earlier delivery with a later word when
            # the sync runs after both (red-team pass 4, RT-11).
            word = self.chip.delivery_words[self._log_cursor]
            self._log_cursor += 1
            dev_id = self.device_on_cell(dst)
            if dev_id is not None:
                dev = self.devices[dev_id]
                dev.inbox_total += 1
                dev.inbox.append(
                    {"tick": tick, "from_cell": src, "seq": seq, "word": word})
                del dev.inbox[:-INBOX_LIMIT]
                self._log("DEVICE DELIVERED",
                          f"cell {src} -> {dev_id} (cell {dst}) seq {seq} "
                          f"word {word} (tick {tick})")

    def reset_cursor(self):
        """After a chip reset the delivery log restarts; so does the
        cursor. Device inboxes are device-layer history and are kept."""
        self._log_cursor = 0
