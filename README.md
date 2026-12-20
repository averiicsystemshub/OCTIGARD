# OCTIGARD

**A security chip that goes inside other chips — now a complete, installable software product.**

By Jonathan M.M. Kayomba — AVERIIC SYSTEMS, Brisbane, Australia.

📑 **INFORMATION INDEX: [`INDEX.md`](INDEX.md)** — every document in this release (specification, installer guide, terms of use, licence, CEO document, papers, evolution record, build notes), the company block, and the licence line, in one place. The same index is carried inside the software, in the dashboard's INFORMATION section.

OCTIGARD is the commercial product built on the CELL-8 architecture. Modern processors are assembled from blocks made by different companies, all talking to each other inside one piece of silicon — and inside the chip, those blocks mostly trust each other. Anyone who compromises one block can usually reach everything. OCTIGARD removes that trust. It divides the chip into 8 guarded cells. Every message between cells is checked against a live agreement — who may send, to whom, how much, until when — and anything without a valid agreement is denied by default. The check happens on every single packet, in hardware, not in software that can be patched around.

## WHAT IT IS USED FOR

- Chip makers building processors for cars, aircraft, medical devices and infrastructure, where one compromised block cannot be allowed to reach the brakes, the flight controls or the patient data.
- Defence and government systems that run several classifications of work on one chip and must prove the compartments cannot leak into each other.
- Data-centre and AI accelerators shared between customers, where each tenant's work and data stay sealed off from the others in hardware.
- Any device that must keep working safely after part of it has been attacked — the damaged cell is cut off by revocation while the rest keep running.

## WHY OCTIGARD

The alternatives check once and trust forever. Firewalls and access lists on a chip are usually enforced at setup: a block is authorised, then it can send freely until someone remembers to revoke it. OCTIGARD re-checks the agreement on every packet, so access dies the moment it expires or is revoked — mid-stream, not at the next audit. It fails closed: when its two guards disagree about a message, the message stops, every time. And it is provable — the design ships with a working reference model and a verification suite, so a buyer can test that the design does exactly what the datasheet says before building it into anything.

The plain version: software security can be updated, bypassed or switched off. OCTIGARD puts the permission in the silicon, checks it on every message, and denies everything it cannot prove is allowed.

## THE V1 SOFTWARE

V1 is a complete working software product you install and run:

| Part | What it is |
|---|---|
| **Golden model** (`octigard.py`) | The working digital implementation of the design — 8 cells, guards, fabric, agreements, G-13 attestation. Python stdlib only |
| **Device layer** (`octigard_app/devices.py`) | Simulated user devices (PHONE, LAPTOP, CAMERA, SENSOR, ACTUATOR) attached to cells, with an explicit connect/disconnect lifecycle, exchanging data only under live agreements, through the model's own fabric and guards |
| **Dashboard** (`octigard_app/server.py` + `static/`) | The application UI: a live fabric map of the 8 cells with packet movement driven by real engine state, a devices panel, the agreements table with attestation validity, a streaming event log, and full controls |
| **Provisioning** (`octigard_app/provisioning.py`) | Per-install secrets: fresh guard keys and a dashboard access token, generated from OS randomness on first run, stored in an owner-only (0600) install file |
| **Verification suite** (`test_octigard.py`) | 120 tests, all passing, deterministic — the 59 CELL-8 v0.7 behaviours, 13 V1 tests, 8 device-layer tests, 5 provisioning/security tests, 19 evolution tests (re-issuance, agreement authority, anti-rollback persistence, telemetry, formal groundwork, job binding, RTL pilot, timing analysis), and the tests added since 15 December 2026 by the red-team passes, the external-test disposition and the RTL blocks |
| **Specification** (`OCTIGARD-V1-SPEC.md`) | The commercial specification v1.0 — the complete definition of the design |

Supporting files: `INSTALL.md` (installer guide), `INDEX.md` (the information index — every document in the release), `TERMS-OF-USE.md` (terms of use), `BUILD-NOTES-V1.md` (build decisions and what remains open), `gamma_sweep.py` + `GAMMA-RESULTS.md` (the γ calibration study), `TEST-RESULTS-V1.txt` (recorded test output), `LICENCE.md` (the evaluation licence). The founder's CEO document and the papers are under `docs/`.

## INSTALL AND RUN

```bash
./install.sh                 # Mac and Linux: virtualenv + package + per-install provisioning
.venv/bin/octigard           # launch the dashboard
```

Windows: `install.bat` (Command Prompt) or `.\install.ps1` (PowerShell), then `.venv\Scripts\octigard.exe`.

or with pip alone: `pip install .` then `octigard`. First launch provisions the installation and prints the dashboard address with its access token, once. Full guide: `INSTALL.md`.

In the dashboard you connect devices to cells, open agreements, watch packets move across the fabric map tick by tick, QUELL a session, revoke it, advance the epoch, and reset the chip — all against the real model, nothing canned. Five demo devices (PHONE-1, LAPTOP-1, CAMERA-1, SENSOR-1, ACTUATOR-1) are attached and connected at startup; they hold no agreements until you open one — connect a device and try to send before opening an agreement, and the denial appears in the event log. Connectivity is not authorization.

```python
# Use the model directly
from octigard import Chip, make_agreement, make_request

chip = Chip()                                   # 8 cells, 4 lanes
ag = make_agreement(0, 1, quota=4096, job="DEMO")
rec = chip.open_session(ag)                     # attested, authorised
assert chip.send(make_request(ag), 0x1234)      # admitted under the agreement
chip.run_until_idle()
assert chip.received[1][0] == 0x1234            # delivered to cell 1
```

## HOW OCTIGARD BEHAVES WITH DEVICES

Devices have an explicit lifecycle: **attach → CONNECT → (agreement) → data → DISCONNECT**. Connection and permission are separate things, on purpose:

- A **connected** device with **no agreement** is denied. The denial is logged and visible in the dashboard.
- **Quota exhaustion** stops a device mid-stream, by exactly the shortfall.
- **Agreement expiry** stops it mid-stream; in-flight packets are cleared, never delivered.
- **QUELL** holds a device's packets at the source — not delivered, not cleared — until QUELL is restored.
- **Revocation** stops the device at the next tick; in-flight packets are cleared, never delivered.
- **Epoch advance** closes the device's sessions; a new agreement in the new epoch resumes traffic.
- **Disconnect** denies sends while it lasts and closes nothing: reconnect, and a still-live agreement carries data again.

Every rule is the engine's own rule — the device layer adds no second permission system — and every rule is covered by a test (T-DEV-01…T-DEV-08).

## SAFETY OF THE SOFTWARE ITSELF

- **Per-install keys.** Guard attestation keys are generated fresh for each installation from OS randomness. There are no deterministic, shared, or predictable default keys anywhere in the shipped software. Keys live in one local install file with 0600 permissions, are never logged, and are never shown by the dashboard — it displays attestation *validity*, never key material.
- **Local dashboard, token-gated controls.** The dashboard binds to 127.0.0.1 only by default, and every control endpoint requires the per-install access token, shown to the operator once at install/first launch.
- **No outbound network.** The software makes no outbound network calls and sends no telemetry anywhere. Everything runs and stays on the operator's machine.
- **No secrets in the package.** The only credential material in an installation is the install file the software generates on the operator's own machine.

## DATASHEET SUMMARY

| Parameter | Value |
|---|---|
| Architecture | CELL-8 — 8 cells, each: processing environment, local memory, independent guard, communication interface |
| Routes | 56 directional pairs; single-hop only; no relay |
| Cells | 8 × 32-bit registers per cell; ALU ops ADD, SUB, MUL, AND, OR, XOR, MOVI, LOAD, STORE, HALT; arithmetic mod 2³² |
| Memory | 256 bytes experimental per cell in the model; region-based admission (owning cell, job match, interval containment, 4-byte alignment) |
| Packet | 5-field header (source, destination, classification, epoch, sequence) + one 32-bit word (4 bytes) |
| Admission | 8 conditions, default-deny: identity, job, direction, class, epoch, sequence, quota, expiry |
| Enforcement | Forwarding condition F re-evaluated live on every packet; QUELL continuous enforcement; revocation and expiry clear in-flight packets — never deliver them |
| Sessions | One job per session; one outstanding packet per session (default); optional multi-packet atomic reservation, batch ≤ 4, all-or-none |
| Fabric | 4 lanes (default; calibrated — the measured zero-loss count); per-cell ingress queue depth 4 (hard bound); overflow is source-held, never dropped |
| Arbitration | J(P) over authorised transfers only; V1 calibrated defaults α=1, β=1, γ=1, δ=0; round-robin breaks exact ties |
| Sizing rules | τ_g ≥ drain horizon + 1 tick; quota ≥ 4 × intended packets per session |
| Identity (G-13) | Per-guard provisioned keys; HMAC-SHA256 key attestation by the source guard + authentication countersignature by the destination guard; verified at establishment, at every forwarding event, and at re-verification; attestation expires with the session and is bound to its epoch — **model level** (see release scope) |
| Reset | Fully defined power-on state for every component (spec §17); keys and lane configuration survive by design |
| Reference workload | All-to-all: 56 packets / 224 bytes in 56 / 28 / 14 / 7 ticks at 1 / 2 / 4 / 8 lanes, contents verified |
| Verification | 120 tests: the 59 CELL-8 v0.7 behaviours carried over + 13 V1 tests (defaults, sizing rules, reset, U_e, γ calibration, G-13) + 8 device-layer tests + 5 provisioning/security tests + 19 evolution tests of 2026-12-15 (attestation re-issuance, agreement authority, anti-rollback persistence, telemetry enforcement, formal-verification groundwork, job binding, RTL guard pilot, timing analysis) + the red-team, external-test and RTL tests added 16–20 December 2026; randomised suites assert exact counts under published distributions |

## RELEASE SCOPE — WHAT V1 IS AND IS NOT

**V1 is** the complete digital prototype as installable software: specification + golden model + device layer + dashboard application + verification suite. It is the reference definition an RTL team implements from and an evaluator can install, run, drive and attempt to break in software.

**V1 is not** silicon. RTL groundwork exists for six blocks (guard admission, fabric forwarding, memory admission, guard state machine, session / epoch, region-table walk), each checked bit-accurately against the golden model; no synthesis, physical design or fabrication has been run; no hardware performance, power, area or timing figure is claimed. The devices in V1 are simulated devices inside the software — V1 contains no driver, firmware, or interface to physical phones, computers or other equipment. The G-13 attestation mechanism is specified and implemented **at model level** — it demonstrates the attestation logic in the golden model; it is not a silicon provisioning scheme, has not been independently security-reviewed, and supports no claim about real key storage or physical attack. Formal verification, side-channel evaluation, anti-rollback persistence and telemetry enforcement remain open and are listed as such in the specification (§25).

## COMPANY

| | |
|---|---|
| **Company** | AVERIIC SYSTEMS |
| **Founder** | Jonathan M.M. Kayomba |
| **Location** | Brisbane, Australia |
| **Contact** | averiicsystems@gmail.com |
| **Product** | OCTIGARD — the commercial product built on the CELL-8 architecture |

## LICENCE

OCTIGARD V1 is released under the **AVERIIC SYSTEMS Evaluation Licence** — see `LICENCE.md`. Public testing and evaluation are free. Commercial use, production use, or redistribution for commercial purposes requires a written licence from AVERIIC SYSTEMS. Use of the software is also governed by the **Terms of Use** — see `TERMS-OF-USE.md`.

Copyright © 2026 Jonathan M.M. Kayomba / AVERIIC SYSTEMS.
