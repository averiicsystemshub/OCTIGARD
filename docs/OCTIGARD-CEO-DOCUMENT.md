# OCTIGARD

**By Jonathan M.M. Kayomba, Founder and CEO, AVERIIC SYSTEMS**

## WHAT IT IS

OCTIGARD is a security architecture for computer chips, and the software that proves it works.

A modern chip is not one machine. It is a city of machines — processors, memory controllers, accelerators, radios — built by different companies, placed on one piece of silicon, and connected by an internal fabric that moves data between them. OCTIGARD is a guarded version of that fabric. It divides the chip into eight cells. Each cell computes, holds its own local memory, and answers to its own independent guard. Nothing moves between cells on trust. Every packet travels under an agreement — a single record that states who may send, to whom, for what job, how much, and until when — and the guards check that agreement again on every packet, at the moment of delivery. If the agreement has expired, been revoked, run out of quota, or the two guards checking it disagree, the packet does not move. Denial is the default. Permission is the exception, and it has to be proven every time.

The software is the architecture made executable: a complete digital model of the chip that runs, a specification written tightly enough that a hardware team can build from it without guessing, a verification suite that tests the model's behaviour against the specification, and a console where you can create agreements, watch packets move under them, revoke a session and see the fabric close.

## WHY I DESIGNED IT

Because inside a chip, everything trusts everything else — and that is the weakest point in modern computing.

Security today is concentrated at the borders: the network firewall, the login, the encrypted connection. Once a component is inside the chip, it is generally believed. A block that was authorised at start-up can usually send where it wants, as much as it wants, for as long as the machine runs. So an attacker does not need to defeat the whole system. They need one block — one compromised accelerator, one malicious piece of third-party IP, one firmware flaw — and from that one seat they can reach memory, keys and data that were never meant for them. The industry keeps answering this with more software: more patches, more monitoring, more policy. Software can be updated. It can also be bypassed, misconfigured and switched off.

I designed OCTIGARD to move the question into the silicon itself. Not "was this component authorised once?" but "is this exact packet, right now, covered by a live agreement?" I have worked for years on a principle that runs through everything AVERIIC SYSTEMS builds: connectivity is not authorization. Being connected to something has never, by itself, meant being allowed to use it. OCTIGARD is that principle built as hardware.

## WHAT IT SOLVES

It solves the standing-permission problem. In OCTIGARD there is no standing permission. Access is an agreement with an expiry, a quota and a scope, re-evaluated on every packet. When the agreement ends — by time, by quota, by revocation — access ends mid-stream, not at the next review.

It solves the disagreement problem. Two guards, one at each end of a transfer, must both be satisfied before a packet is delivered. When they disagree, the transfer is quenched — the system fails closed, not open. A security mechanism that fails open is a door that unlocks when the power cuts. This one locks.

It solves the containment problem. A compromised cell keeps its own memory and its own compute, and nothing else. It cannot reach a neighbour without an agreement it does not hold, and the moment its behaviour is seen, its sessions are revoked and it is isolated while the rest of the chip continues working.

And it solves the proof problem. Security products are usually sold on description. OCTIGARD ships with its own evidence: a reference model anyone can run, and a test suite that checks the properties the design claims — no delivery without a valid agreement at the delivery instant, no delivery after expiry, no queue ever overflowing its bound, no packet created or lost. A buyer does not have to take my word for the behaviour. They can run it.

## WHY THIS MATTERS

Chips are going into everything that can hurt people: vehicles, aircraft, medical devices, power systems, weapons systems. They are also going into the data centres where many customers share one accelerator and must never see each other's work. In all of those places, the cost of one compromised block reaching everything is not a data breach headline — it is physical harm, or a fleet grounded, or a nation's infrastructure exposed.

At the same time, chips are assembled from more third-party blocks every year. No chip maker fully knows, or fully controls, everything inside its own product. A fabric that assumes every block is honest is a design from a simpler time. The question for the next generation of silicon is not whether the blocks are trustworthy. It is whether the system stays safe when one of them is not. OCTIGARD is my answer to that question: assume any cell can fall, and build the fabric so that its fall is contained by construction, not by response.

This matters to AVERIIC SYSTEMS because it is the company's method in one product: find the gap between what a system appears to guarantee and what it actually guarantees, and close it with something that can be tested.

## THE PROCESS

I will show the work, because the work is the claim.

OCTIGARD began as the CELL-8 architecture, specified in the AVERIIC SYSTEMS CHIP document, version 0.6: eight cells, each with compute, local memory and an independent guard, on a guarded fabric. A behavioural prototype of that document passed 85 of 85 routines, 40,000 randomised cases and 8,937 numerical configurations.

Then I had the document audited against itself — a mastery pass that checked every claim in it and listed every gap without softening them. It found 18 confirmed elements, no contradictions, and 15 gaps, and I published the gaps to myself in full: the packet format was never defined, the guard had no expiry path, the tick model behind the performance figures was unspecified. Most architecture documents never face that list. Mine had to, because a design that cannot survive its own audit will not survive an attacker.

Onto that audited base I set the formalism the architecture runs on: a point connects to a cell inside the chip, the connection drives a state transition — p → e → c ∈ H → d → ΔS. In version 0.6 only the cell was fully defined. The upgrade programme defined the rest: the point, the connection as one record carrying route, agreement and session, the drive, and the state transition itself. Into the same pass I built my authorization framework — the rule that a transfer is valid only while its verification, its context and its remaining time all hold, enforced continuously and failing closed — tested first, applied second, with the one test failure it produced fixed by making disagreement itself a fail-closed event.

Version 0.7 was then built as a complete digital model: specification, working code, and 59 of 59 tests passing — the 24 regression tests inherited from version 0.6, the integration tests, the upgrade tests, and whole-system property checks run against adversarial workloads. After the build I ran a simulation study to tune it with measurements instead of opinion. That study changed the design: one weighting parameter in the arbitration cost proved harmful at every positive value and was set to zero on the evidence; the fabric's lane count was measured, not assumed — four lanes is where delivery losses reach zero; and exact sizing rules for agreement lifetimes and quotas came out of the data.

Then I had the design researched against the real world — where it fits, what already exists near it, what a hardware team would need — and I had a threat model written against it that names what it does not defend as plainly as what it does. The largest open item that work identified is attestation: how a guard proves its own identity and evidence. In OCTIGARD V1 that mechanism is specified and implemented in the model, and it is labelled for exactly what it is — a model-level mechanism, not yet proven in silicon.

That is the state of the work, stated without decoration: the architecture is defined, the model runs, the tests pass, the tuning is measured, the threat model is written. There is no RTL yet, no synthesis, no fabricated chip, and I will not claim otherwise. What exists is a complete, working digital prototype that anyone can run and test — and that is what V1 is.

## THE RELEASE

OCTIGARD V1 is released for public testing under an evaluation licence: anyone may download it, run it, test it and report where it breaks, free of charge. Commercial use requires a licence from AVERIIC SYSTEMS. I am releasing it this way because the design improves by being attacked by people who did not write it, and because a security architecture that fears examination has already failed its own standard.

Test it. Break it if you can. The reports that matter most to me are the ones that show where the guarantee does not hold — because closing those gaps is the entire point of the work.

**Jonathan M.M. Kayomba**
Founder and CEO, AVERIIC SYSTEMS
Brisbane, Australia
