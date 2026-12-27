# Round 10 — calibration of the lexical crosswalk screen

Purpose: measure how far a NO-LEXICAL-MATCH result can be trusted before anyone treats it as an omission.
This is a manual spot-check of a small sample. It is **not** a statistical estimate, and it is **not** an
exhaustive reconciliation.

Method: nine prohibitions marked `NO-LEXICAL-MATCH` in `state/CROSSWALK.csv` were chosen by hand from
different sources. Each was checked by grepping `merged-windows-engineering-prompt.md` for the rule's concept.

| Row | Source rule (paraphrased) | Merged spec location (line) | Manual outcome |
|---|---|---|---|
| V6:L232.1 | Do not describe a hash as establishing publisher authenticity | 1977, 2115, 6147 | Covered (paraphrase) |
| V6:L482.1 | No circumvention or concealment of protected security controls | 433 | Covered (paraphrase) |
| V6:L2756.1 | Internal data store is not a supported admin API | 3986 | Covered (paraphrase) |
| V8:L6203.1 | Mandatory items must not disappear silently | 2978, 5129 (I26), 6173 | Covered (I26) |
| W2D:L458.1 | No force switch that bypasses safety gates | 1885 | Covered (paraphrase) |
| W2D:L464.1 | Phases and tiers cannot cross | R5 phase/tier separation (§19.1) | Covered (paraphrase) |
| W2D:L543.2 | Persistence findings are never auto-cleaned | 6255 | Covered (paraphrase) |
| W2D:L248.1 | Never disable Secure Boot, Defender, Windows Update, firewall or unrelated security | 433 (general), 6221/6243 (Secure Boot read-only) | Partly covered: the merged spec has the general rule, not the list of components |
| V7:L1516.1 | Never backdate a prediction | R10 "Backfilled records … never prospective predictions" (§34.10) | Partly covered: no literal "backdate" wording |

Result on this sample: 9 of 9 have the rule in the merged spec. 7 are covered by paraphrase or invariant,
and 2 are partly covered. No sampled row is a clear omission.

What this means for the screen:
- A NO-LEXICAL-MATCH result is a weak signal. It does not show that a rule is missing.
- A LEXICAL-MATCH result is a weak signal too. It does not show that a rule is preserved.
- Human reconciliation is still required for every row, starting with the NO-LEXICAL-MATCH prohibitions.
- The W2D:L248 gap is worth a closer look: the merged spec does not list the protected components by name.
