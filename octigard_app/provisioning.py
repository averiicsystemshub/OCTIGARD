#!/usr/bin/env python3
"""
OCTIGARD APPLICATION -- PER-INSTALL PROVISIONING
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

On first run, the application generates the installation's secrets
from OS randomness:

  - one 32-byte G-13 guard key per cell (the keys the golden model's
    attestation mechanism verifies against),
  - one agreement-authority key (spec section 26: the key whose
    authorisations the model requires for agreement creation, quota
    changes, epoch advances and attestation re-issuance), and
  - one dashboard access token, required by every control endpoint.

The secrets are stored in a single local install file with owner-only
permissions (0600). They are never printed to the application log,
never sent over the network, and never shown by the dashboard (the
dashboard displays attestation VALIDITY, never key material). The
token is shown to the operator exactly once, by the provisioning step
at install / first launch (and again only on an explicit
`octigard --show-token`).

There are no deterministic, shared, or predictable default keys
anywhere in the shipped software: two installations generate different
keys, and the model itself (octigard.Chip) draws fresh keys from OS
randomness when none are provisioned.

The software makes no outbound network calls. Nothing in this module
or anywhere in the application opens a network connection except the
dashboard server listening on 127.0.0.1.
"""

import json
import os
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path

from octigard import N_CELLS

FILE_VERSION = 2
KEY_BYTES = 32


def default_install_path():
    """The install file location: $OCTIGARD_HOME/install.json, else
    ~/.octigard/install.json."""
    home = os.environ.get("OCTIGARD_HOME")
    base = Path(home) if home else Path.home() / ".octigard"
    return base / "install.json"


class InstallSecrets:
    def __init__(self, guard_keys, access_token, created, path, created_now,
                 authority_key=None, epoch_floor=1, revoked=()):
        self.guard_keys = guard_keys        # {cell_id: bytes}
        self.access_token = access_token    # str
        self.created = created              # ISO timestamp str
        self.path = path                    # Path of the install file
        self.created_now = created_now      # True if this call created it
        self.authority_key = authority_key  # bytes, spec section 26
        self.epoch_floor = epoch_floor      # persisted epoch floor,
                                            # spec section 27
        self.revoked = tuple(revoked)       # committed revocation
                                            # identities, section 27:
                                            # the install file is the
                                            # second home of the
                                            # revocation state, so a
                                            # restored state file
                                            # cannot drop them


def _generate():
    guard_keys = {i: secrets.token_bytes(KEY_BYTES) for i in range(N_CELLS)}
    token = secrets.token_urlsafe(32)
    authority_key = secrets.token_bytes(KEY_BYTES)
    created = datetime.now(timezone.utc).isoformat()
    return guard_keys, token, authority_key, created


def _payload(guard_keys, token, authority_key, created, epoch_floor,
             revoked=()):
    return {
        "version": FILE_VERSION,
        "created": created,
        "guard_keys": {str(i): guard_keys[i].hex() for i in range(N_CELLS)},
        "access_token": token,
        "authority_key": authority_key.hex(),
        "epoch_floor": epoch_floor,
        "revoked": [list(e) for e in revoked],
    }


def _write(path, payload, overwrite=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if overwrite:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    else:
        # O_EXCL: never overwrite an existing install file through
        # the create path. Mode 0600 from creation, so the file is
        # never world- or group-readable at any instant.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def validate_revocation_entry(entry):
    """Validate one committed revocation identity (spec section
    27): a 4-sequence (source, dest, epoch, job) with integer
    cell/epoch fields (bools excluded) and a string job. Raises
    ValueError on anything else -- the same fail-closed-at-load
    rule RT-05 applied to the access token, extended to the
    revocation set by red-team pass 3 (RT-10): an entry accepted
    with a mistyped field loads cleanly and then never matches
    the model's identity check, so the revocation it carries
    silently stops binding."""
    if isinstance(entry, (str, bytes)) \
            or not isinstance(entry, (list, tuple)):
        raise ValueError(f"revocation entry is malformed: {entry!r}")
    entry = tuple(entry)
    if len(entry) != 4:
        raise ValueError(f"revocation entry is malformed: {entry!r}")
    src, dst, epoch, job = entry
    if any(isinstance(v, bool) or not isinstance(v, int)
           for v in (src, dst, epoch)) \
            or not isinstance(job, str):
        raise ValueError(f"revocation entry is malformed: {entry!r}")
    return entry


def _read(path):
    # Tighten permissions on an existing file if they have loosened:
    # the install file must be owner-only.
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode != 0o600:
        os.chmod(path, 0o600)
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("install file is malformed: not an object")
    version = data.get("version")
    if version not in (1, FILE_VERSION):
        raise ValueError(f"unsupported install file version: {version!r}")
    guard_keys = {int(k): bytes.fromhex(v)
                  for k, v in data["guard_keys"].items()}
    if sorted(guard_keys) != list(range(N_CELLS)) \
            or any(len(v) != KEY_BYTES for v in guard_keys.values()):
        raise ValueError("install file guard keys are malformed")
    token = data["access_token"]
    if not isinstance(token, str) or not token:
        raise ValueError("install file access token is malformed")
    created = data["created"]
    if not isinstance(created, str):
        raise ValueError("install file creation time is malformed")
    revoked = [validate_revocation_entry(entry)
               for entry in data.get("revoked", [])]
    if version == 1:
        # Migration: a v1 install file predates the agreement
        # authority and the persisted epoch floor. Generate the
        # authority key, start the floor at 1, and rewrite the file
        # at the current version -- the guard keys, token and
        # creation time are preserved exactly.
        authority_key = secrets.token_bytes(KEY_BYTES)
        _write(path, _payload(guard_keys, token, authority_key,
                              created, 1, revoked), overwrite=True)
        return guard_keys, token, authority_key, created, 1, revoked
    authority_key = bytes.fromhex(data["authority_key"])
    if len(authority_key) != KEY_BYTES:
        raise ValueError("install file authority key is malformed")
    return guard_keys, token, authority_key, created, \
        int(data.get("epoch_floor", 1)), revoked


def set_epoch_floor(path, floor):
    """Raise the persisted epoch floor in the install file (spec
    section 27). The floor only ever moves up: a lower or equal
    value leaves the file untouched. Returns the floor now stored."""
    guard_keys, token, authority_key, created, current, revoked = \
        _read(Path(path))
    if floor > current:
        _write(Path(path),
               _payload(guard_keys, token, authority_key, created, floor,
                        revoked),
               overwrite=True)
        return floor
    return current


def union_revoked(path, entries):
    """Union revocation identities into the install file's committed
    revocation set (spec section 27). The committed set only ever
    grows; the state store unions it into every load, so a state
    file restored from before a revocation cannot drop the
    revocation -- defeating that takes rewriting both files, the
    boundary section 27 states. Returns the committed set."""
    guard_keys, token, authority_key, created, floor, revoked = \
        _read(Path(path))
    merged = sorted(set(revoked)
                    | {validate_revocation_entry(e) for e in entries})
    if merged != sorted(set(revoked)):
        _write(Path(path),
               _payload(guard_keys, token, authority_key, created, floor,
                        merged),
               overwrite=True)
    return merged


def load_or_create(path=None):
    """Load the installation's secrets, creating them on first run.
    Returns an InstallSecrets. The created_now flag tells the caller
    whether this call generated fresh secrets (the one moment the
    access token may be shown to the operator)."""
    path = Path(path) if path is not None else default_install_path()
    if path.exists():
        guard_keys, token, authority_key, created, floor, revoked = \
            _read(path)
        return InstallSecrets(guard_keys, token, created, path, False,
                              authority_key=authority_key,
                              epoch_floor=floor, revoked=revoked)
    guard_keys, token, authority_key, created = _generate()
    _write(path, _payload(guard_keys, token, authority_key, created, 1))
    return InstallSecrets(guard_keys, token, created, path, True,
                          authority_key=authority_key, epoch_floor=1)
