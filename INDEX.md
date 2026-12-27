# OCTIGARD — INFORMATION INDEX

Every document in the OCTIGARD V1 release, what it is, and where it sits. This index is also carried inside the software: the dashboard's INFORMATION section shows the same list, company block and terms.

## COMPANY

| | |
|---|---|
| **Company** | AVERIIC SYSTEMS |
| **Founder** | Jonathan M.M. Kayomba |
| **Location** | Brisbane, Australia |
| **Contact** | averiicsystems@gmail.com |
| **Product** | OCTIGARD — the commercial product built on the CELL-8 architecture |

**Licence:** OCTIGARD V1 is released under the **AVERIIC SYSTEMS Evaluation Licence** — public testing and evaluation are free; commercial use, production use, or redistribution for commercial purposes requires a written licence from AVERIIC SYSTEMS. See `LICENCE.md` and `TERMS-OF-USE.md`.

**Status:** OCTIGARD V1 is a working digital prototype — specification, golden model, device layer, dashboard application and verification suite. No silicon exists; nothing in this release is a validation or operational claim.

## THE DOCUMENTS

| Document | What it is |
|---|---|
| `README.md` | The product overview: what OCTIGARD is, what it is used for, the V1 software, datasheet summary, release scope, company and licence. |
| `INDEX.md` | This information index — every document in the release, the company block, and the licence line. |
| `OCTIGARD-V1-SPEC.md` | The commercial specification v1.0 — the complete definition of the design (§§1–44, including agreement authority §26, anti-rollback persistence §27, telemetry §28, formal groundwork §29, RTL groundwork §§30/33–37, the device interface specification §31, the silicon-level closing conditions §32, instruction fetch §39, the hardware S_i telemetry system §40, multi-clock integration §41, constant-work forwarding verification §42, the v0.6 figures audit and retirement §43, and the solver extension §44). |
| `INSTALL.md` | The installer guide: requirements, install via `install.sh` (Mac and Linux), `install.bat` or `install.ps1` (Windows) or pip, first launch and provisioning, configuration, reset and epochs, troubleshooting, and the scope statement. |
| `TERMS-OF-USE.md` | The terms of use for the software, under and consistent with the Evaluation Licence: acceptance, permitted use, use that requires a licence, conditions of use, no warranty, liability, ownership, contact. |
| `LICENCE.md` | The AVERIIC SYSTEMS Evaluation Licence — the governing instrument: what you may do free, what requires a licence, no warranty, limitation of liability, ownership. |
| `docs/OCTIGARD-CEO-DOCUMENT.md` | The CEO document, in the founder's voice: what OCTIGARD is, why it was designed, what it solves, why it matters, the full process from v0.6 to V1, and the honest state of the work. By Jonathan M.M. Kayomba, Founder and CEO, AVERIIC SYSTEMS. |
| `docs/papers/PAPER-01-THE-OCTIGARD-ARCHITECTURE.md` | Paper 1 — THE OCTIGARD ARCHITECTURE: the architecture as it stands in the V1 specification — the chain, the cells, the guarded fabric, admission and forwarding rules, calibrated defaults — with every claim labelled established, proposed or open. |
| `docs/papers/PAPER-02-THE-AUDIT-METHOD.md` | Paper 2 — THE AUDIT METHOD: the audit of the v0.6 architecture document against itself — 18 items confirmed, no contradiction, 15 gaps found — and how each gap was closed, carried or left open in V0.7 and V1, with every claim labelled established, proposed or open. |
| `docs/EVOLUTION-2026-12-15.md` | The evolution record of 15 December 2026: the pass over everything that was missing in V1 — per item, closed with evidence, advanced with its state, or bounded with its precise closing condition. Final suite 103/103. |
| `docs/DEV-LOG.md` | The development log: the running record of OCTIGARD development, entry by entry, including the γ calibration, the full software build and the evolution pass. |
| `BUILD-NOTES-V1.md` | The V1 build notes: build decisions, the disagreements found between document and build and how each was disposed, and what remains open. |
| `GAMMA-RESULTS.md` | The γ calibration study: the corrected U_e definition measured across four workloads; γ=1 recorded as the calibrated default on a measured null. Raw output in `GAMMA-SWEEP-LOG.txt`; harness in `gamma_sweep.py`. |
| `TEST-RESULTS-V1.txt` | The recorded output of the verification suite for the release as shipped — 136/136 tests passed. The suite itself is `test_octigard.py`. |

## THE SOFTWARE

| Part | What it is |
|---|---|
| `octigard.py` | The golden model — the working digital implementation of the design. |
| `octigard_app/` | The application package: device layer (`devices.py`), dashboard server (`server.py`) and UI (`static/`), per-install provisioning (`provisioning.py`), anti-rollback persistence (`persistence.py`), command-line entry point (`cli.py`). |
| `octigard_console.py` | The legacy console entry point, retained as a launcher for the application. |
| `formal_checks.py` | The formal-verification groundwork: the five system properties as checkable assertions, discharged by exhaustive state exploration and randomised runs (spec §29). |
| `solver_checks.py` | The solver discharge over a stated abstraction: the five properties proved by z3 induction over abstract transition systems taken from the model's own rules, grounded against the golden model on 1,200 compared states (spec §38); extended 2026-12-27 with multi-record P1/P5 and batch P3 lemmas — 27 queries in total — grounded on 1,100 further compared states (spec §44). Requires z3 for the discharge half; without it, it reports the solver unavailable and claims none. |
| `timing_analysis.py` | The model-level timing analysis behind spec §32: admission and forwarding verification are both constant-work (§42) — the measurement record behind spec §32. |
| `figures_audit.py` | The v0.6 unreproduced-figures audit behind spec §43: the published tick model measured, a stated family of 133 alternative tick rules searched with no exact match, and the pipeline totals shown underdetermined. |
| `FIGURES-RESULTS.md` | The audit's record: v0.6's all-to-all tick and peak-queue figures and its pipeline totals are retired, not reproduced, on the evidence stated there (§43). |
| `rtl/` | The RTL groundwork: `guard_admission.sv`, `fabric_forwarding.sv`, `memory_admission.sv`, `guard_state_machine.sv`, `session_epoch.sv` and `region_table_walk.sv` — synthesizable-form SystemVerilog blocks, each with its checker (`check_guard_rtl.py`, `check_fabric_rtl.py`, `check_memory_rtl.py`, `check_guard_fsm_rtl.py`, `check_session_epoch_rtl.py`, `check_region_table_rtl.py`) run against the golden model. Groundwork only; no synthesis has been run. |
| `install.sh`, `install.bat`, `install.ps1`, `pyproject.toml`, `MANIFEST.in` | The installable package definition: `./install.sh` (Mac and Linux), `install.bat` or `install.ps1` (Windows), or `pip install .`, then the `octigard` command launches the dashboard. |

---

**COMPANY**
AVERIIC SYSTEMS — Founder: Jonathan M.M. Kayomba — Brisbane, Australia — averiicsystems@gmail.com
Product: OCTIGARD. OCTIGARD V1 is released under the AVERIIC SYSTEMS Evaluation Licence — public testing and evaluation are free; commercial use requires a written licence from AVERIIC SYSTEMS.

Copyright © 2026 Jonathan M.M. Kayomba / AVERIIC SYSTEMS.
