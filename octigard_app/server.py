#!/usr/bin/env python3
"""
OCTIGARD APPLICATION -- DASHBOARD SERVER
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Serves the OCTIGARD dashboard: a single-page web application (in
octigard_app/static/) driven entirely by the live golden model. Every
value the page shows is read from the Chip object and the device layer
after every action -- telemetry is produced by the engine, never
hard-coded or asserted by the UI.

Exposure and access:
  - binds to 127.0.0.1 only, by default (the CLI offers --host only as
    an explicit operator decision; see INSTALL.md);
  - every control endpoint (all POST /api/*) requires the per-install
    access token (octigard_app.provisioning), sent as the
    X-Octigard-Token header; requests without it are rejected;
  - the state endpoint exposes no key material and no token: the
    dashboard shows attestation VALIDITY, never keys;
  - the server makes no outbound network calls, ever.

Python standard library only.
"""

import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from octigard import N_CELLS, Chip, authority_mac, make_agreement, make_request
from octigard_app.devices import DeviceNetwork

GUARD_NAMES = ["LOCKED", "VALIDATING", "AUTHORISED", "EXECUTING",
               "REVOKING", "EXPIRING", "CLEARING"]

STATIC_DIR = Path(__file__).parent / "static"

DEMO_DEVICES = [
    ("PHONE-1", "PHONE", 0),
    ("LAPTOP-1", "LAPTOP", 1),
    ("CAMERA-1", "CAMERA", 2),
    ("SENSOR-1", "SENSOR", 4),
    ("ACTUATOR-1", "ACTUATOR", 6),
]


def _word(value):
    return int(value, 0) if isinstance(value, str) else int(value)


class OctigardApp:
    """One running OCTIGARD application: chip + devices + event log."""

    def __init__(self, secrets, seed_devices=True, state_store=None):
        # Agreement authority (spec section 26): the application is
        # a deployment, so its chip runs with authority enforcement
        # ON, and the application signs every privileged act with the
        # installation's provisioned authority key. A secrets object
        # built without one (unit tests) gets an ephemeral key for
        # the process -- enforcement is still on.
        self._authority_key = secrets.authority_key \
            if getattr(secrets, "authority_key", None) else os.urandom(32)
        self.chip = Chip(guard_keys=secrets.guard_keys,
                         authority_key=self._authority_key,
                         require_authority=True)
        self._token = secrets.access_token
        self.lock = threading.Lock()
        self.events = []
        self.network = DeviceNetwork(self.chip, event_sink=self.log_event,
                                     authority_key=self._authority_key)
        # Anti-rollback persistence (spec section 27): when a state
        # store is attached, the persisted epoch floor and revocation
        # state are imported into the chip at startup and re-saved
        # after every state-changing run of ticks or epoch action.
        self._store = state_store
        if self._store is not None:
            self.chip.import_protected_state(self._store.load())
        if seed_devices:
            for device_id, dtype, cell in DEMO_DEVICES:
                self.network.add_device(device_id, dtype, cell)
                self.network.connect(device_id)

    def _proof(self, action, *fields):
        return authority_mac(self._authority_key, action, *fields)

    def _proof_for_open(self, ag):
        return self._proof("open", ag.epoch, repr(ag.job), ag.source,
                           ag.dest, ag.classification, ag.quota, ag.expiry)

    def persist(self):
        """Save the chip's protected state (epoch floor, revocations)
        to the attached store, if any. A store refusal (a save that
        would move the floor backwards) is logged, never silent."""
        if self._store is None:
            return
        try:
            self._store.save(self.chip.export_protected_state())
        except Exception as exc:
            self.log_event("PERSISTENCE REFUSED", str(exc))

    # -- event log ---------------------------------------------------------
    def log_event(self, kind, detail):
        self.events.append({"tick": self.chip.tick_count,
                            "kind": kind, "detail": detail})
        del self.events[:-400]

    def check_token(self, presented):
        if presented is None:
            return False
        # Compare as bytes: compare_digest on str raises TypeError
        # for a non-ASCII presented token, and that exception
        # escaped the handler's error path -- the connection was
        # dropped with no response instead of a 403 (red-team
        # pass 2, RT-07).
        return hmac.compare_digest(str(presented).encode("utf-8"),
                                   str(self._token).encode("utf-8"))

    # -- state snapshot (engine-produced telemetry only) ---------------------
    def snapshot(self):
        chip = self.chip
        cells = []
        for i in range(N_CELLS):
            cells.append({
                "id": i,
                "registers": chip.cpus[i].reg,
                "halted": chip.cpus[i].halted,
                "instructions": chip.cpus[i].instructions_executed,
                "guard": GUARD_NAMES[chip.guards[i].state],
                "received": {str(k): v for k, v in chip.memories[i].received.items()},
                "ingress": len(chip.ingress[i]),
                "ingress_packets": [
                    {"src": p.source, "seq": p.seq, "word": p.word}
                    for p in chip.ingress[i]],
                "device": self.network.device_on_cell(i),
            })
        sessions = []
        for (s, d), rec in sorted(chip.sessions.items()):
            sessions.append({
                "key": f"{s}->{d}", "src": s, "dst": d,
                "job": rec.agreement.job, "epoch": rec.agreement.epoch,
                "cls": rec.agreement.classification,
                "atomic": rec.agreement.atomic,
                "open": rec.open, "authorised": rec.authorised,
                "R": rec.R, "tau_g": rec.tau_g, "t_exp": rec.t_exp,
                "Q": rec.Q, "gate": rec.gate(),
                "quota_used": rec.quota_used, "quota": rec.agreement.quota,
                "next_seq": rec.next_seq,
                "outstanding": (rec.outstanding.word
                                if rec.outstanding is not None else None),
                "outstanding_seq": (rec.outstanding.seq
                                    if rec.outstanding is not None else None),
                "batch": len(rec.batch),
                "att_valid": chip.attestation_valid(rec),
                "quenched": rec.quenched,
                "src_guard": GUARD_NAMES[rec.src_guard.state],
                "dst_guard": GUARD_NAMES[rec.dst_guard.state],
                "snap_src": rec.snap_src, "snap_dst": rec.snap_dst,
                "src_device": self.network.device_on_cell(s),
                "dst_device": self.network.device_on_cell(d),
            })
        return {
            "tick": chip.tick_count, "epoch": chip.epoch, "lanes": chip.lanes,
            "cells": cells, "sessions": sessions,
            "devices": [dev.status() for dev in self.network.devices.values()],
            "counters": {
                "admitted": chip.packets_admitted,
                "delivered": chip.packets_delivered,
                "bytes": chip.bytes_delivered,
                "cleared": chip.packets_cleared,
                "held": chip.held_packets(),
                "lane_loads": chip.lane_loads,
                "peak_queue": chip.peak_queue,
            },
            "deliveries": [list(e) for e in chip.delivery_log[-16:]],
            "events": self.events[-120:],
        }

    # -- tick driver ----------------------------------------------------------
    def run_ticks(self, n):
        chip = self.chip
        for _ in range(n):
            before_deliv = len(chip.delivery_log)
            before_cleared = dict(chip.packets_cleared)
            before_open = {k: r.open for k, r in chip.sessions.items()}
            before_q = {k: r.Q for k, r in chip.sessions.items()}
            before_quench = {k: r.quenched for k, r in chip.sessions.items()}
            chip.tick()
            t = chip.tick_count
            for (tk, key, seq, _e, _i) in chip.delivery_log[before_deliv:]:
                self.log_event("DELIVERED",
                               f"{key[0]}->{key[1]} seq {seq} (tick {tk})")
            for cause, count in chip.packets_cleared.items():
                delta = count - before_cleared[cause]
                if delta:
                    self.log_event("CLEARED",
                                   f"{delta} packet(s) cleared by {cause} (tick {t})")
            for k, was_open in before_open.items():
                rec = chip.sessions[k]
                if was_open and not rec.open:
                    self.log_event("SESSION CLOSED", f"{k[0]}->{k[1]} (tick {t})")
                if before_q.get(k) == 1 and rec.Q == 0 and rec.open:
                    self.log_event("QUELL OFF",
                                   f"{k[0]}->{k[1]} forwarding prohibited (tick {t})")
                if rec.quenched and not before_quench.get(k):
                    self.log_event("QUELL QUENCH",
                                   f"{k[0]}->{k[1]} B2 disagreement quenched a forwarding event (tick {t})")
            self.network.sync_inboxes()
        self.persist()

    # -- cell-level actions ------------------------------------------------------
    def _deny_reason(self, rec):
        if rec is None:
            return "no session on that pair"
        if not rec.open:
            return "session closed"
        if not rec.authorised:
            return "session not authorised (LV/LC/attestation failed at establishment)"
        if rec.outstanding is not None or rec.batch:
            return "session busy (one outstanding packet / reservation held)"
        return "admission conjunction false (conditions, attestation, or quota)"

    def do_open(self, p):
        chip = self.chip
        src, dst = int(p["src"]), int(p["dst"])
        if src == dst:
            return {"ok": False, "error": "source and destination must differ"}
        key = (src, dst)
        if key in chip.sessions and chip.sessions[key].open:
            return {"ok": False, "error": f"session {src}->{dst} already open"}
        ttl = p.get("ttl_req")
        ag = make_agreement(
            src, dst, quota=int(p.get("quota", 4096)),
            job=str(p.get("job", "J")), epoch=chip.epoch,
            cls=int(p.get("cls", 1)),
            ttl_req=(int(ttl) if ttl not in (None, "") else None),
            atomic=bool(p.get("atomic", False)))
        rec = chip.open_session(ag, proof=self._proof_for_open(ag))
        if rec is None:
            self.log_event("OPEN DENIED",
                           f"{src}->{dst}: authority authorisation failed")
            return {"ok": False,
                    "error": "authority authorisation failed (see spec section 26)"}
        self.log_event("OPEN", f"{src}->{dst} job {ag.job} quota {ag.quota} "
                               f"tau_g {rec.tau_g} authorised={rec.authorised} "
                               f"attestation_valid={chip.attestation_valid(rec)}")
        return {"ok": True, "authorised": rec.authorised,
                "attestation_valid": chip.attestation_valid(rec)}

    def do_send(self, p):
        chip = self.chip
        src, dst = int(p["src"]), int(p["dst"])
        rec = chip.sessions.get((src, dst))
        if rec is None:
            self.log_event("DENIED", f"send {src}->{dst}: no session")
            return {"ok": False, "error": "no session on that pair"}
        word = _word(p.get("word", "0"))
        req = make_request(rec.agreement, seq=rec.next_seq, tick=chip.tick_count)
        ok = chip.send(req, word)
        if ok:
            self.log_event("ADMITTED", f"{src}->{dst} seq {req.seq} word {word} "
                                       f"(quota used {rec.quota_used}/{rec.agreement.quota})")
        else:
            self.log_event("DENIED", f"send {src}->{dst}: {self._deny_reason(rec)}")
        return {"ok": ok, "error": None if ok else self._deny_reason(rec)}

    def do_batch(self, p):
        chip = self.chip
        src, dst = int(p["src"]), int(p["dst"])
        rec = chip.sessions.get((src, dst))
        if rec is None:
            return {"ok": False, "error": "no session on that pair"}
        words = [_word(w) for w in p.get("words", [])]
        req = make_request(rec.agreement, seq=rec.next_seq, tick=chip.tick_count)
        ok = chip.send_batch(req, words)
        self.log_event("BATCH " + ("ADMITTED" if ok else "DENIED"),
                       f"{src}->{dst} {len(words)} packet(s) as one reservation"
                       if ok else f"batch {src}->{dst}: all-or-none denied")
        return {"ok": ok, "error": None if ok else "batch denied (all-or-none)"}

    def _session_or_error(self, p):
        key = (int(p["src"]), int(p["dst"]))
        if key not in self.chip.sessions:
            return None, {"ok": False, "error": "no session on that pair"}
        return key, None

    def do_revoke(self, p):
        key, err = self._session_or_error(p)
        if err:
            return err
        self.chip.schedule_revocation(key)
        self.log_event("REVOCATION SCHEDULED", f"{key[0]}->{key[1]} (processed next tick)")
        return {"ok": True}

    def do_quell(self, p):
        key, err = self._session_or_error(p)
        if err:
            return err
        self.chip.schedule_quell_revocation(key)
        self.log_event("QUELL OFF SCHEDULED", f"{key[0]}->{key[1]} (processed next tick)")
        return {"ok": True}

    def do_restore(self, p):
        key, err = self._session_or_error(p)
        if err:
            return err
        rec = self.chip.sessions[key]
        self.chip.quell_restore(key)
        self.log_event("QUELL RESTORE", f"{key[0]}->{key[1]} Q={rec.Q}"
                       + ("" if rec.open else " (session closed: restore has no effect)"))
        return {"ok": True}

    def do_reverify(self, p):
        key, err = self._session_or_error(p)
        if err:
            return err
        truth = self.chip.reverify(key)
        self.log_event("REVERIFY", f"{key[0]}->{key[1]} validity recomputed: {truth}")
        return {"ok": True, "valid": truth}

    def do_epoch(self, p):
        new_epoch = int(p["epoch"])
        before = sum(self.chip.packets_cleared.values())
        advanced = self.chip.advance_epoch(
            new_epoch, proof=self._proof("epoch", new_epoch))
        if not advanced:
            self.log_event("EPOCH DENIED",
                           f"advance to {new_epoch} refused (not above "
                           f"current epoch, or authority authorisation failed)")
            return {"ok": False, "epoch": self.chip.epoch,
                    "error": "epoch advance refused"}
        cleared = sum(self.chip.packets_cleared.values()) - before
        self.log_event("EPOCH", f"advanced to {self.chip.epoch}; {cleared} in-flight packet(s) cleared")
        self.persist()
        return {"ok": True, "epoch": self.chip.epoch}

    def do_quota(self, p):
        key, err = self._session_or_error(p)
        if err:
            return err
        new_quota = int(p["quota"])
        ok = self.chip.set_quota(
            key, new_quota,
            proof=self._proof("quota", key[0], key[1], new_quota))
        rec = self.chip.sessions[key]
        self.log_event("QUOTA " + ("SET" if ok else "DENIED"),
                       f"{key[0]}->{key[1]} quota -> {new_quota}"
                       if ok else
                       f"{key[0]}->{key[1]} quota change to {new_quota} refused "
                       f"(authority, or below bytes already used)")
        return {"ok": ok, "quota": rec.agreement.quota,
                "att_counter": rec.att_counter,
                "attestation_valid": self.chip.attestation_valid(rec)}

    def do_reissue(self, p):
        key, err = self._session_or_error(p)
        if err:
            return err
        rec = self.chip.sessions[key]
        ok = self.chip.reissue_attestations(
            key, proof=self._proof("reissue", key[0], key[1],
                                   rec.att_counter + 1))
        self.log_event("REISSUE " + ("DONE" if ok else "DENIED"),
                       f"{key[0]}->{key[1]} attestation counter -> "
                       f"{rec.att_counter}")
        return {"ok": ok, "att_counter": rec.att_counter,
                "attestation_valid": self.chip.attestation_valid(rec)}

    def do_reset(self, p):
        self.chip.reset()
        self.network.reset_cursor()
        self.events.clear()
        self.log_event("RESET", "chip returned to the V1 power-on state; "
                                "devices remain connected, agreements are gone")
        return {"ok": True}

    def do_tick(self, p):
        self.run_ticks(max(1, min(1000, int(p.get("n", 1)))))
        return {"ok": True, "tick": self.chip.tick_count}

    # -- device actions -----------------------------------------------------------
    def _target(self, p):
        t = p.get("target")
        return int(t) if isinstance(t, (int, float)) or (isinstance(t, str) and t.isdigit()) else t

    def do_device_connect(self, p):
        dev = self.network.get(str(p["device"]))
        changed = dev.connect()
        return {"ok": True, "connected": dev.connected, "changed": changed}

    def do_device_disconnect(self, p):
        dev = self.network.get(str(p["device"]))
        changed = dev.disconnect()
        return {"ok": True, "connected": dev.connected, "changed": changed}

    def do_device_open(self, p):
        ttl = p.get("ttl_req")
        rec = self.network.open_agreement(
            str(p["device"]), self._target(p),
            quota=int(p.get("quota", 4096)),
            job=(str(p["job"]) if p.get("job") else None),
            cls=int(p.get("cls", 1)),
            ttl_req=(int(ttl) if ttl not in (None, "") else None),
            atomic=bool(p.get("atomic", False)))
        if rec is None:
            return {"ok": False,
                    "error": "authority authorisation failed (see spec section 26)"}
        return {"ok": True, "authorised": rec.authorised,
                "attestation_valid": self.chip.attestation_valid(rec)}

    def do_device_send(self, p):
        ok = self.network.send(str(p["device"]), self._target(p),
                               _word(p.get("word", "0")))
        return {"ok": ok, "error": None if ok else "denied (see event log)"}

    def do_device_batch(self, p):
        ok = self.network.send_batch(str(p["device"]), self._target(p),
                                     [_word(w) for w in p.get("words", [])])
        return {"ok": ok, "error": None if ok else "denied (see event log)"}

    def do_device_revoke(self, p):
        self.network.revoke(str(p["device"]), self._target(p))
        return {"ok": True}

    def do_device_quell(self, p):
        self.network.quell_off(str(p["device"]), self._target(p))
        return {"ok": True}

    def do_device_restore(self, p):
        self.network.quell_restore(str(p["device"]), self._target(p))
        return {"ok": True}


ACTIONS = {
    "/api/open": OctigardApp.do_open,
    "/api/send": OctigardApp.do_send,
    "/api/batch": OctigardApp.do_batch,
    "/api/revoke": OctigardApp.do_revoke,
    "/api/quell": OctigardApp.do_quell,
    "/api/restore": OctigardApp.do_restore,
    "/api/reverify": OctigardApp.do_reverify,
    "/api/epoch": OctigardApp.do_epoch,
    "/api/quota": OctigardApp.do_quota,
    "/api/reissue": OctigardApp.do_reissue,
    "/api/reset": OctigardApp.do_reset,
    "/api/tick": OctigardApp.do_tick,
    "/api/device/connect": OctigardApp.do_device_connect,
    "/api/device/disconnect": OctigardApp.do_device_disconnect,
    "/api/device/open": OctigardApp.do_device_open,
    "/api/device/send": OctigardApp.do_device_send,
    "/api/device/batch": OctigardApp.do_device_batch,
    "/api/device/revoke": OctigardApp.do_device_revoke,
    "/api/device/quell": OctigardApp.do_device_quell,
    "/api/device/restore": OctigardApp.do_device_restore,
}


def _load_static():
    files = {}
    for name in ("index.html", "app.css", "app.js"):
        files[name] = (STATIC_DIR / name).read_bytes()
    return files


class _Handler(BaseHTTPRequestHandler):
    app = None          # set by make_server
    static_files = {}

    def log_message(self, *args):
        pass

    def _send_bytes(self, body, content_type, code=200):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send_bytes(json.dumps(obj).encode("utf-8"),
                         "application/json", code)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/state":
            with self.app.lock:
                self._json(self.app.snapshot())
        elif path in ("/", "/index.html"):
            self._send_bytes(self.static_files["index.html"],
                             "text/html; charset=utf-8")
        elif path == "/static/app.css":
            self._send_bytes(self.static_files["app.css"], "text/css")
        elif path == "/static/app.js":
            self._send_bytes(self.static_files["app.js"],
                             "text/javascript; charset=utf-8")
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path not in ACTIONS:
            self._json({"ok": False, "error": "unknown endpoint"}, 404)
            return
        # Control endpoints require the per-install access token.
        if not self.app.check_token(self.headers.get("X-Octigard-Token")):
            self._json({"ok": False,
                        "error": "access token required for control endpoints"},
                       403)
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception as exc:
            self._json({"ok": False, "error": f"bad request: {exc}"}, 400)
            return
        with self.app.lock:
            try:
                self._json(ACTIONS[path](self.app, payload))
            except Exception as exc:
                self._json({"ok": False, "error": str(exc)}, 400)


def make_server(app, host="127.0.0.1", port=8770):
    handler = type("BoundHandler", (_Handler,),
                   {"app": app, "static_files": _load_static()})
    return ThreadingHTTPServer((host, port), handler)


def serve(app, host="127.0.0.1", port=8770):
    server = make_server(app, host, port)
    print(f"OCTIGARD dashboard on http://{host}:{port}/ (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
