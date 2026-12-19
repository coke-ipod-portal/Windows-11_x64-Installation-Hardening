# Consolidated human-validation checklist (propagation skeleton)

> **STAGE 0 SKELETON — all markers open.** This document is the fixed-area completion
> contract for repository-wide propagation (spec section 23). Each
> `<!-- propagate:CHK-NN:slot -->` marker is filled by exactly one `change_id` from
> `state/DELTA.jsonl` during stage 9, or resolved `not-applicable` with predicate evidence.
> Until a marker is filled no readiness is claimed. The detailed R7 execution record
> remains `docs/human-validation-checklist.md`; this skeleton is the normative area list
> and is registered in `catalog/surfaces.psd1` (surface `S10`).

**Purpose.** Executable by someone who cannot ask questions. Every step states one command or action,
one expected observation, explicit pass and fail criteria, a timeout, an abort condition,
the evidence to retain, and a recovery procedure.

**Prerequisites.** A disposable UEFI Gen2 VM, an authorized lab tenant, a verified working copy, the
delivered artifacts, and the evidence directory.

**How to use.** Run areas in order. Stop at the first failed step, apply that step's recovery, and
record the failure. Retain all evidence before any recovery that overwrites state.

### Area 1 — Servicer verification on Windows PowerShell 5.1
<!-- propagate:CHK-01:command -->
<!-- propagate:CHK-01:observation -->
<!-- propagate:CHK-01:passfail -->
<!-- propagate:CHK-01:timeout -->
<!-- propagate:CHK-01:abort -->
<!-- propagate:CHK-01:evidence -->
<!-- propagate:CHK-01:recovery -->

### Area 2 — Servicing a working copy on a disposable VM
<!-- propagate:CHK-02:command -->
<!-- propagate:CHK-02:observation -->
<!-- propagate:CHK-02:passfail -->
<!-- propagate:CHK-02:timeout -->
<!-- propagate:CHK-02:abort -->
<!-- propagate:CHK-02:evidence -->
<!-- propagate:CHK-02:recovery -->

### Area 3 — Payload audit before deployment
<!-- propagate:CHK-03:command -->
<!-- propagate:CHK-03:observation -->
<!-- propagate:CHK-03:passfail -->
<!-- propagate:CHK-03:timeout -->
<!-- propagate:CHK-03:abort -->
<!-- propagate:CHK-03:evidence -->
<!-- propagate:CHK-03:recovery -->

### Area 4 — Boot the serviced image and confirm runtime state
<!-- propagate:CHK-04:command -->
<!-- propagate:CHK-04:observation -->
<!-- propagate:CHK-04:passfail -->
<!-- propagate:CHK-04:timeout -->
<!-- propagate:CHK-04:abort -->
<!-- propagate:CHK-04:evidence -->
<!-- propagate:CHK-04:recovery -->

### Area 5 — NVRAM dump, deletion, survival, restore
<!-- propagate:CHK-05:command -->
<!-- propagate:CHK-05:observation -->
<!-- propagate:CHK-05:passfail -->
<!-- propagate:CHK-05:timeout -->
<!-- propagate:CHK-05:abort -->
<!-- propagate:CHK-05:evidence -->
<!-- propagate:CHK-05:recovery -->

### Area 6 — Enrollment-path testing against a lab tenant
<!-- propagate:CHK-06:command -->
<!-- propagate:CHK-06:observation -->
<!-- propagate:CHK-06:passfail -->
<!-- propagate:CHK-06:timeout -->
<!-- propagate:CHK-06:abort -->
<!-- propagate:CHK-06:evidence -->
<!-- propagate:CHK-06:recovery -->

### Area 7 — WPBT limits and authorized-hardware test
<!-- propagate:CHK-07:command -->
<!-- propagate:CHK-07:observation -->
<!-- propagate:CHK-07:passfail -->
<!-- propagate:CHK-07:timeout -->
<!-- propagate:CHK-07:abort -->
<!-- propagate:CHK-07:evidence -->
<!-- propagate:CHK-07:recovery -->

### Area 8 — Package and hook regression
<!-- propagate:CHK-08:command -->
<!-- propagate:CHK-08:observation -->
<!-- propagate:CHK-08:passfail -->
<!-- propagate:CHK-08:timeout -->
<!-- propagate:CHK-08:abort -->
<!-- propagate:CHK-08:evidence -->
<!-- propagate:CHK-08:recovery -->

### Area 9 — Functionality regression
<!-- propagate:CHK-09:command -->
<!-- propagate:CHK-09:observation -->
<!-- propagate:CHK-09:passfail -->
<!-- propagate:CHK-09:timeout -->
<!-- propagate:CHK-09:abort -->
<!-- propagate:CHK-09:evidence -->
<!-- propagate:CHK-09:recovery -->

### Area 10 — Captured-image full-cycle run
<!-- propagate:CHK-10:command -->
<!-- propagate:CHK-10:observation -->
<!-- propagate:CHK-10:passfail -->
<!-- propagate:CHK-10:timeout -->
<!-- propagate:CHK-10:abort -->
<!-- propagate:CHK-10:evidence -->
<!-- propagate:CHK-10:recovery -->

### Area 11 — Recovery validation
<!-- propagate:CHK-11:command -->
<!-- propagate:CHK-11:observation -->
<!-- propagate:CHK-11:passfail -->
<!-- propagate:CHK-11:timeout -->
<!-- propagate:CHK-11:abort -->
<!-- propagate:CHK-11:evidence -->
<!-- propagate:CHK-11:recovery -->

### Area 12 — Delivered-tree consistency
<!-- propagate:CHK-12:command -->
<!-- propagate:CHK-12:observation -->
<!-- propagate:CHK-12:passfail -->
<!-- propagate:CHK-12:timeout -->
<!-- propagate:CHK-12:abort -->
<!-- propagate:CHK-12:evidence -->
<!-- propagate:CHK-12:recovery -->

**Abort of last resort.** Stop the area, snapshot the VM, retain evidence, and do not continue until
the failing step's recovery completes.

**Sign-off.** Areas completed, areas resolved `not-applicable` with predicates, failures and their
recoveries, evidence location, operator, UTC date.
