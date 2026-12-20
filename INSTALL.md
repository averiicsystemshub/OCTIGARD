# OCTIGARD V1 — INSTALLER GUIDE

By Jonathan M.M. Kayomba — AVERIIC SYSTEMS, Brisbane, Australia.

This guide installs and runs the OCTIGARD V1 software: the golden model, the device layer, the dashboard application, and the verification suite. Read the SCOPE section before anything else — it states exactly what V1 is, and what installing it does not do.

## REQUIREMENTS

| Requirement | Detail |
|---|---|
| Python | 3.10 or newer (developed and verified on 3.12) |
| Dependencies | None at runtime. Python standard library only |
| Network | Needed once, by pip, if you install from the package index route (build backend download). The installed software itself makes **no outbound network calls, ever** |
| Operating system | Any system that runs Python 3.10+ (developed on Linux) |

Check your Python:

```bash
python3 --version        # 3.10 or newer
```

## INSTALL

### Option A — the installer script (recommended)

From the V1 directory:

```bash
./install.sh                 # Mac and Linux
```

```bat
install.bat                  :: Windows, Command Prompt
```

```powershell
.\install.ps1                # Windows, PowerShell
```

The script creates a virtual environment in `./.venv`, installs the OCTIGARD package into it, provisions the installation (see PROVISIONING below), and prints the launch command. Two environment variables change where things live: `OCTIGARD_VENV` (the virtualenv path) and `OCTIGARD_HOME` (the directory holding the install file). On Windows the launch command is `.venv\Scripts\octigard.exe` and the dashboard address is the same, `http://127.0.0.1:8770/`.

### Option B — pip

```bash
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/octigard --provision
```

Installing the package provides: the `octigard` command, the `octigard` model module, the `octigard_app` application package (device layer, dashboard, provisioning), and `LICENCE.md` installed under `<venv>/share/octigard/`.

## PROVISIONING — YOUR INSTALLATION'S KEYS AND TOKEN

On first run — the installer's provisioning step, or the first `octigard` launch — the software generates this installation's secrets **from OS randomness**:

- one 32-byte G-13 guard key per cell (8 keys),
- one 32-byte agreement-authority key (spec §26: agreement creation, quota changes, epoch advances and attestation re-issuance in the application require its authorisation), and
- one dashboard access token.

They are stored in a single **install file**: `~/.octigard/install.json` by default (`$OCTIGARD_HOME/install.json` when `OCTIGARD_HOME` is set), created with owner-only permissions, **0600**. If an existing install file is ever found with looser permissions, the software tightens them to 0600 on load.

Rules that hold for every installation:

- **No default keys exist.** Two installations generate different keys and different tokens (test T-SEC-01). Nothing deterministic, shared, or predictable ships in the software.
- **Keys are never printed, logged, or displayed.** The dashboard shows attestation *validity* only. The state the dashboard serves contains no key material and no token (test T-SEC-04).
- **The access token is shown once**, by the provisioning step: it prints the token and the full dashboard URL containing it. Store it. `octigard --show-token` prints it again from the install file — that command is the second, deliberate disclosure path, and it only reads your own file.
- Keys survive chip reset (provisioning is configuration, not state) and persist across launches: a later launch reloads the same installation's keys (test T-SEC-03).
- To re-provision from scratch, stop the application, delete the install file, and run `octigard --provision`. Every attestation issued under the old keys becomes invalid — that is the point of deleting it.

## LAUNCH

```bash
.venv/bin/octigard           # dashboard on http://127.0.0.1:8770/
.venv/bin/octigard 8791      # a different port
```

First launch provisions the installation if that has not happened yet, and prints the dashboard URL with the token. Later launches print the URL and a reminder. Open the URL in a browser on the same machine. The token from the URL is picked up by the page automatically; you can also paste it into the ACCESS TOKEN box at the top of the dashboard.

Stop the application with Ctrl-C.

Legacy command, kept working: `python3 octigard_console.py [port]` from the V1 directory launches the same application.

## THE DASHBOARD

Everything on the page is the model's real state, read from the live chip after every action. Nothing is replayed or canned, and nothing shown is asserted by the UI — if the engine did not produce it, the dashboard does not show it.

- **Status bar** — tick, epoch, lanes, packets admitted / delivered / held, packets cleared by cause, peak queue depths, per-lane loads.
- **FABRIC MAP** — the 8 cells and the fabric between them. Agreement links are drawn gold when open and authorised, red-dashed when QUELL is off or the agreement is not authorised, grey when closed. Packets appear as dots whose position is engine state: held at the source while outstanding, at the destination edge while in its ingress queue, flashing at the destination on the tick they are delivered. Connected devices are labelled under their cells.
- **DEVICES** — one card per device: type, cell, connection state (CONNECTED / DISCONNECTED, the tick and time it connected), its agreements with attestation validity, quota used, remaining lifetime and gate state, and how many packets have been delivered to it. Each card has a CONNECT / DISCONNECT button.
- **AGREEMENTS / SESSIONS** — every session: route, the devices on its cells, job, epoch, authorised state, attestation validity, R against τ_g, the gate, quota used against quota authorised, next sequence, in-flight packets, QUELL state, both endpoint guards' states and B₂ snapshots.
- **EVENT LOG** — the running record: device connects and disconnects, agreements opened, packets admitted and delivered, **every denial with its reason**, packets cleared by revocation / expiry / epoch, QUELL off / quench / restore, session closes, resets.
- **CELLS** — registers, halted state, instructions executed, each cell guard's state, delivered data, ingress depth.

The controls:

| Control | What it does |
|---|---|
| DEVICE TRAFFIC | Send a word from a device to a target device or cell; open a device agreement (with quota / TTL) between a device and a target |
| CELL AGREEMENT | Open an attested session between two cells (source, destination, job, classification, quota, TTL, optional atomic) |
| CELL TRAFFIC | Send one packet, or a comma-separated batch under an atomic agreement (all-or-none, batch ≤ 4) |
| SESSION ENFORCEMENT | REVOKE a session; QUELL OFF / QUELL RESTORE forwarding on a live session; REVERIFY the guards' cross-check |
| CHIP | RUN TICKS (or AUTO-TICK), ADVANCE EPOCH, RESET CHIP |
| Device cards | CONNECT / DISCONNECT each device |

**Access control:** the state view is readable locally, but **every control action requires the access token** — requests without it, or with a wrong one, are rejected with 403 (test T-SEC-04). If your clicks are rejected, paste the token into the ACCESS TOKEN box.

## HOW OCTIGARD BEHAVES WITH DEVICES

Five demo devices are attached at startup — PHONE-1 (cell 0), LAPTOP-1 (cell 1), CAMERA-1 (cell 2), SENSOR-1 (cell 4), ACTUATOR-1 (cell 6) — all connected, none holding any agreement. A device's life in the software:

1. **ATTACH** — the device exists, bound to one cell, disconnected.
2. **CONNECT** — the device connects to its cell. The dashboard shows the state, the cell, and since when (tick and wall time). **Connection is not permission.**
3. **AGREEMENT** — an operator opens an agreement between the device's cell and a target cell. Only then can data move, and only under that agreement's quota, lifetime and attestation.
4. **DISCONNECT** — sends are denied while disconnected. Disconnect closes nothing: reconnect, and a still-live agreement carries data again.

The behaviour rules, each enforced by the engine and covered by tests T-DEV-01…T-DEV-08:

| Situation | Behaviour |
|---|---|
| Connected, no agreement | Send denied, denial logged — connectivity is not authorization |
| Disconnected | Send denied, denial logged |
| Quota exhausted | The stream stops mid-stream, by exactly the shortfall |
| Agreement expires (R reaches 0) | The stream stops mid-stream; in-flight packets are cleared by expiry, never delivered |
| QUELL off | Packets are held at the source — not delivered, not cleared; QUELL restore lets them move |
| Revocation | The session closes at the next tick; in-flight packets are cleared, never delivered; later sends denied |
| Epoch advance | The device's sessions close; later sends denied until a new agreement is opened in the new epoch |

The devices are simulated devices inside the software. V1 has no driver, firmware, or interface to physical phones, computers, or other equipment — see SCOPE.

## VERIFYING THE BUILD

Run the verification suite from the V1 directory. It is the check that the files you received are the files that were tested:

```bash
.venv/bin/python test_octigard.py        # or: python3 test_octigard.py
```

Expected result — exit code 0, and the final line:

```
SUMMARY: 120/120 tests passed, 0 failed
```

What the 120 tests cover: the 59 CELL-8 v0.7 behaviours carried over (admission, guards, revocation, expiry, quota, fabric, the C2B layer, whole-system properties under adversarial workloads); 13 V1 tests (calibrated defaults and sizing rules, reset, the U_e definition, γ calibration, the G-13 attestation mechanism — valid attestation accepted; forged, tampered, wrong-key, expired, and cross-epoch replayed attestations all denied fail-closed); 8 device-layer tests (the behaviour table above, exercised through the device API); 5 provisioning/security tests; the 19 evolution tests of 2026-12-15, and the red-team, external-test and RTL tests added 16–20 December 2026. The evolution tests: attestation re-issuance (3), agreement authority (5), anti-rollback persistence (3), telemetry enforcement against an independent recomputation (1), formal-property groundwork — exhaustive state-space exploration plus per-tick assertions (2), job binding and the standalone-guard decision (2), the RTL guard pilot's 10,000-case agreement check (1), and the decision-path timing analysis (1).

The suite's randomised sections use fixed seeds and assert exact counts, so their results are reproducible claims. `TEST-RESULTS-V1.txt` records the shipped run.

## CONFIGURATION

### THE AGREEMENT

An agreement is created with `make_agreement(src, dst, ...)` in code, or from the dashboard's controls, and is the unit of all permission:

| Parameter | Default | Meaning |
|---|---|---|
| `src`, `dst` | — (required) | Source and destination cell ids, 0–7. Routes are directional and single-hop |
| `job` | `"J"` | The job the session serves. One job per session; requests must match it |
| `cls` | `1` | Classification. Requests must match it |
| `epoch` | `1` | The epoch the agreement belongs to. Must equal the chip's current epoch |
| `quota` | `1 << 20` | Byte budget for the session. Every packet is 4 bytes; quota is charged at admission and is **not** refunded when a packet is cancelled |
| `expiry` | `10 ** 9` | Absolute tick bound. Together with the TTL components it sets τ_g (below) |
| `ttl_req`, `ttl_lv`, `ttl_lc`, `ttl_q`, `ttl_r` | `None` (unset) | Optional separate TTL bounds. τ_g = min(expiry − issue tick, every TTL component that is set) |
| `atomic` | `False` | Agrees the multi-packet atomic reservation property (batches, all-or-none, ≤ 4 packets) |

Admission is default-deny on eight conditions — identity, job, direction, class, epoch, sequence, quota, expiry — and the forwarding condition is re-evaluated on every packet for the whole life of the session.

**Sizing rules (measured, spec §16 — apply these when you set an agreement):**

- **τ_g ≥ drain horizon + 1.** TTL is a hard horizon: a session that needs N ticks to drain its stream needs τ_g of at least N + 1, because at the tick where the remaining lifetime reaches 0 the expiry phase runs before the fabric phase and the last packet is cleared, not delivered.
- **quota ≥ 4 × intended packets.** Quota is an exact cap in bytes and a packet is 4 bytes. A quota below 4 × the intended packet count truncates the stream by exactly the shortfall.

### THE CHIP

```python
chip = Chip()                 # 4 lanes, fresh OS-random guard keys
chip = Chip(lanes=2)          # a different lane count
chip = Chip(guard_keys={0: b"...", ...})   # explicit provisioning
```

- **Lanes** — `Chip(lanes=...)`, default 4. Four is the calibrated default: on the measured contended workload it is the smallest count with zero expiry losses (deliveries 40 → 58 → 80 and losses 40 → 22 → 0 at 1 → 2 → 4 lanes). More lanes buy time, not deliveries, past that point.
- **Guard keys (G-13)** — the application provisions per-install keys (see PROVISIONING). In code, pass `guard_keys` to provision explicitly; with no argument the model generates fresh keys from OS randomness for that instance. Deterministic keys can still be passed explicitly for reproducible model experiments — that is a laboratory choice, never a shipped default.
- **J(P) weights** — module-level constants in `octigard.py`, read at call time: `ALPHA = 1`, `BETA = 1`, `GAMMA = 1`, `DELTA = 0`. These are the V1 calibrated defaults (spec §16): δ = 0 because δ was measured harmful at every positive value; γ = 1 adopted on a measured null under the §18 U_e definition. To experiment, set `octigard.ALPHA` etc. before running — and treat any result under changed weights as your configuration, not the calibrated default.

### SESSIONS

One outstanding packet per session by default: a second send on the same session is not admitted until the first has drained — tick the chip. Sequence numbers are enforced per session; a request whose sequence is not the session's next sequence is denied. A session closes only by revocation, expiry, or epoch change; packets already delivered stand, packets in flight are cleared under the closing cause.

## RESET AND EPOCHS

**Reset** (`chip.reset()`, or RESET CHIP in the dashboard) returns the whole chip to its defined power-on state (spec §17): clock at tick 0, epoch 1, all registers and memory zeroed, memory region tables empty, every guard LOCKED, the session table empty, all queues, counters and logs cleared. In-flight packets vanish with their records — they are not delivered and are not charged to any close cause; conservation accounting restarts per power cycle. Three things survive reset by design: the lane count, the provisioned guard keys — a reset that destroyed provisioning would brick the device, and a reset that replaced keys would silently change the trust root — and the devices' connection state, which is device-layer state, not chip state. Attestations issued before a reset are worthless after it because the records they cover no longer exist. After a reset, re-create your memory regions and agreements before sending.

**Epochs** (`chip.advance_epoch(n)`, or ADVANCE EPOCH in the dashboard) are the chip's coarse time boundary. Advancing the epoch closes every session from earlier epochs and clears their in-flight packets under the epoch cause; delivered packets stand. Attestations are bound to their epoch: an attestation replayed from a prior epoch does not validate (test T-ATT-06). Agreements carry an epoch and must match the chip's current epoch to open.

**What neither provides:** persistence of session state. Sessions themselves do not survive a restart — but two things now do (spec §27, added by the 2026-12-15 evolution): the **epoch floor** (the highest epoch the installation has reached; a restarted application starts at or above it) and the **revocation state** (a session revoked before a restart establishes unauthorised after it). They are kept in `state.json` beside the install file, written at 0600, with the floor also recorded in the install file: a state file older than the recorded floor is rejected as rolled back, and the application will not start on it. Besides the install file, `state.json` is the only other file the software writes.

## NETWORK EXPOSURE — THE OPERATOR'S DECISION

The dashboard binds to **127.0.0.1 only** by default and is reachable only from the machine it runs on. The access token gates its control endpoints, but the token is a local safeguard, not a network security design: the server has no TLS, no user accounts, and no rate limiting.

Binding the dashboard to any other address (`octigard --host <address>`) **exposes it to a network. That is the operator's explicit decision, and exposing the dashboard to a network is out of scope for V1.** If you do it, you own the consequences and the additional protections (firewalling, a TLS-terminating proxy, network segmentation) that V1 does not provide.

The software makes **no outbound network calls** and sends **no telemetry** anywhere. Apart from the dashboard port you open, OCTIGARD V1 opens no network connections.

## TROUBLESHOOTING

**`ModuleNotFoundError: No module named 'octigard'`**
You ran a script from outside the `v1/` directory without installing the package. Either install it (`pip install .`), or `cd` into `v1/` and run from there so Python finds `octigard.py` on the module path. The `octigard` command works from anywhere once installed.

**The dashboard fails with `OSError: [Errno 98] Address already in use`**
Something is already serving on that port — usually an earlier OCTIGARD instance. Stop it, or start on another port: `octigard 8791`.

**The browser cannot connect to the dashboard**
Check the application is still running in its terminal, and use the exact address it printed, `http://127.0.0.1:8770/` — remote addresses will not reach it; the dashboard binds to 127.0.0.1 only.

**Control actions are rejected (403 / "access token required")**
The dashboard's control endpoints require the per-install access token. Open the URL the provisioning step printed (it contains the token), or paste the token into the ACCESS TOKEN box. `octigard --show-token` prints it from your install file.

**`send` returns `False` / the dashboard logs a denial**
No attested session covers that packet, or a rule stopped it — the event log names the reason. The common cases: the device is disconnected; no agreement is in force (connectivity is not authorization); the agreement's epoch is not the chip's current epoch; a packet is already outstanding on that session (tick to drain it); the quota is exhausted.

**Packets stop part-way through a stream**
Almost always a sizing rule, not a fault. τ_g too small: the session expired and its remaining packets were cleared by expiry — set τ_g ≥ drain horizon + 1. Quota too small: the stream truncated by exactly the shortfall — set quota ≥ 4 × intended packets. Both behaviours are the design enforcing the agreement as written, and both are reproduced by tests T-DEF-02 and T-DEF-03.

**A session's attestation shows invalid after ADVANCE EPOCH**
By design. Attestations are epoch-bound; open a fresh agreement in the new epoch. The same applies after a reset, where the session itself no longer exists.

**Everything vanished after RESET CHIP**
Also by design — reset is the full power-on state (see RESET AND EPOCHS). Re-create regions and agreements. Devices stay connected.

**The test suite fails**
First re-copy the directory and re-run: the shipped result is 120/120 with exit code 0. Then check your Python is 3.10+. A failure that survives both is a genuine finding — that is what the evaluation licence invites you to report, with the failing test line and your Python version.

## SCOPE — WHAT V1 IS AND IS NOT

**V1 is a complete software product built around a digital prototype of the OCTIGARD design.** Installing it means installing a Python package that runs the golden model, a simulated device layer, a dashboard application, and a verification suite, with per-install key provisioning. That is the whole installation. (Spec §1.)

**V1 does not connect to physical user devices.** The devices in V1 (PHONE, LAPTOP, CAMERA, SENSOR, ACTUATOR) are simulated devices inside the software, attached to the model's cells. There is no driver, no device agent, no firmware, no flashing step, and no hardware interface of any kind in V1, and OCTIGARD V1 cannot see, configure, or affect real phones, computers, vehicles, or any other equipment it might one day be built into. The dashboard is the management interface for the software model — not for any physical device.

**V1 is not silicon.** RTL groundwork exists for four blocks (guard admission, fabric forwarding, memory admission, guard state machine), each checked bit-accurately against the golden model; no synthesis, physical design, or fabrication has been run; no hardware performance, power, area, or timing figure is claimed. The G-13 attestation mechanism is implemented **at model level**: it demonstrates the attestation logic in software and is not a silicon provisioning scheme, has not been independently security-reviewed, and supports no claim about real key storage or physical attack. The per-install provisioning in this guide is software hygiene for the evaluation software itself — it is not the silicon provisioning scheme. Formal verification, side-channel evaluation, anti-rollback persistence, and telemetry enforcement remain open and are listed as such in the specification (§25).

What V1 does establish is behavioural: a complete, precise definition of the design that an RTL team can implement from, and that any evaluator can install, run, drive, and attempt to break in software — with a test suite whose counts are reproducible claims.

## LICENCE

OCTIGARD V1 is released under the **AVERIIC SYSTEMS Evaluation Licence** — see `LICENCE.md`. Public testing and evaluation are free, including publishing evaluation results with attribution. Commercial use, production use, or redistribution for commercial purposes requires a written licence from AVERIIC SYSTEMS.

Copyright © 2026 Jonathan M.M. Kayomba / AVERIIC SYSTEMS.
