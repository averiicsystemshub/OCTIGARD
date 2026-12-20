#!/usr/bin/env python3
"""
OCTIGARD APPLICATION -- ANTI-ROLLBACK PERSISTENCE
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

Spec section 27. Two pieces of chip state must survive a restart and
never move backwards:

  - the EPOCH FLOOR: the highest epoch the installation has ever
    reached. A restarted chip starts at or above the floor, so an
    agreement from a dead epoch can never become current again by
    rebooting; and
  - the REVOCATION STATE: the identities (source, destination,
    epoch, job) of every session ever closed by revocation. A
    restarted chip establishes a matching identity unauthorised --
    revocation cannot be undone by power-cycling.

The state lives in state.json beside the install file, written
atomically at 0600. The floor is kept in TWO places -- the state
file and the install file (provisioning.set_epoch_floor) -- and the
two must agree: a state file whose floor is below the install
file's floor is a rolled-back file and is REJECTED on load
(RollbackError), and a save whose epoch is below the stored floor
is refused the same way. The revocation identities are likewise
committed in two places (red-team pass 1, finding F2): every save
unions them into the install file (provisioning.union_revoked) and
every load unions the committed set back in, so a state file
restored from before a revocation -- same floor, revocations
dropped -- no longer drops them; defeating the revocation state
takes rewriting both files, the boundary section 27 states. Within
one power cycle nothing here constrains the model: reset still
returns the chip to its power-on state (spec section 17);
persistence is the cross-cycle guard, and the store refuses to
record a post-reset epoch over a higher floor.
"""

import json
import os
import stat
from pathlib import Path

from octigard_app import provisioning

STATE_VERSION = 1


class RollbackError(Exception):
    """Persisted state would move the epoch floor backwards, or a
    state file older than the provisioned floor was presented."""


class StateStore:
    def __init__(self, install_path):
        self.install_path = Path(install_path)
        self.state_path = self.install_path.parent / "state.json"

    # -- load ------------------------------------------------------------
    def load(self):
        """The protected state to import into a fresh chip. Raises
        RollbackError if the state file's floor is below the floor
        recorded in the install file (a rolled-back file). The
        revocation identities are the union of the state file's set
        and the install file's committed set: neither file alone can
        drop a revocation."""
        secrets = provisioning.load_or_create(self.install_path)
        install_floor = secrets.epoch_floor
        committed = {tuple(e) for e in secrets.revoked}
        if not self.state_path.exists():
            return {"epoch_floor": install_floor,
                    "revoked": sorted(committed)}
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("state file is malformed: not an object")
        if data.get("version") != STATE_VERSION:
            raise ValueError(
                f"unsupported state file version: {data.get('version')!r}")
        floor = int(data.get("epoch_floor", 1))
        if floor < install_floor:
            raise RollbackError(
                f"state file epoch floor {floor} is below the "
                f"provisioned floor {install_floor}: rolled-back "
                f"state rejected")
        revoked = sorted(
            {provisioning.validate_revocation_entry(e)
             for e in data.get("revoked", [])}
            | committed)
        return {"epoch_floor": max(floor, install_floor),
                "revoked": [list(e) for e in revoked]}

    # -- save --------------------------------------------------------------
    def save(self, state):
        """Persist protected state exported from a chip. The floor
        only ever rises: a state whose epoch is below the stored
        floor is refused (RollbackError) and nothing is written.
        Revocation identities are unioned, never dropped. Returns
        the floor now stored."""
        candidate = int(state.get("epoch_floor", 1))
        current = self.load()
        if candidate < current["epoch_floor"]:
            raise RollbackError(
                f"refusing to persist epoch {candidate} over the "
                f"stored floor {current['epoch_floor']}: the epoch "
                f"floor never moves backwards")
        floor = max(candidate, current["epoch_floor"])
        revoked = sorted(
            {provisioning.validate_revocation_entry(e)
             for e in current["revoked"]}
            | {provisioning.validate_revocation_entry(e)
               for e in state.get("revoked", [])})
        payload = {"version": STATE_VERSION, "epoch_floor": floor,
                   "revoked": [list(e) for e in revoked]}
        # Atomic write at 0600: write a sibling temp file, then
        # rename over the state file, so a crash mid-save leaves the
        # previous state intact.
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_name(self.state_path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.state_path)
        # The second copies, in the install file: the floor, and the
        # committed revocation set.
        provisioning.set_epoch_floor(self.install_path, floor)
        provisioning.union_revoked(self.install_path, revoked)
        return floor

    def state_file_mode(self):
        """The state file's permission bits, or None if absent."""
        if not self.state_path.exists():
            return None
        return stat.S_IMODE(os.stat(self.state_path).st_mode)
