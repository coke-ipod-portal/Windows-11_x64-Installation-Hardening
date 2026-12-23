# Surface registry (spec section 24.2) - schema-validated by tests/test_propagation_stage0.py.
# One row per document surface. Normative for propagation; documentation is derived.
@{
    schema = 'surfaces/1'
    surfaces = @(
        @{
            Id = 'S01'
            Glob = 'README.md'
            Kind = 'index'
            Consumes = @('version-bump', 'parameter-change', 'exit-code', 'class-change', 'tier-change', 'guard', 'test', 'schema', 'evidence-label', 'doc-new', 'doc-superseded')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_readme_structure.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S02'
            Glob = 'AGENTS.md'
            Kind = 'instruction'
            Consumes = @('version-bump', 'parameter-change', 'exit-code', 'schema', 'guard', 'test')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S03'
            Glob = 'CONTRIBUTING.md'
            Kind = 'instruction'
            Consumes = @('schema', 'test', 'guard')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S04'
            Glob = 'SPEC_STANDARDS.md'
            Kind = 'spec'
            Consumes = @('version-bump', 'schema', 'guard', 'evidence-label')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S05'
            Glob = 'SPEC_WS1.md'
            Kind = 'spec'
            Consumes = @('version-bump', 'parameter-change', 'exit-code', 'class-change', 'tier-change')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S06'
            Glob = 'SPEC_WS2.md'
            Kind = 'spec'
            Consumes = @('version-bump', 'parameter-change', 'exit-code', 'class-change', 'tier-change')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S07'
            Glob = 'DONE.md'
            Kind = 'status'
            Consumes = @('version-bump', 'class-change', 'tier-change', 'test')
            Applicability = 'always'
            Authority = 'historical'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S08'
            Glob = 'PROGRESS.md'
            Kind = 'status'
            Consumes = @('version-bump', 'class-change', 'tier-change', 'test')
            Applicability = 'always'
            Authority = 'historical'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S09'
            Glob = 'docs/human-validation-checklist.md'
            Kind = 'checklist'
            Consumes = @('parameter-change', 'exit-code', 'class-change', 'tier-change', 'guard', 'test', 'doc-new')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_quicknote_coverage.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S10'
            Glob = 'docs/CHECKLIST.md'
            Kind = 'checklist'
            Consumes = @('version-bump', 'parameter-change', 'exit-code', 'class-change', 'tier-change', 'guard', 'test', 'schema', 'evidence-label', 'doc-new', 'doc-superseded')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S11'
            Glob = 'docs/research-and-coverage-matrix.md'
            Kind = 'matrix'
            Consumes = @('evidence-label', 'class-change', 'tier-change', 'schema')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S12'
            Glob = 'docs/ws2-artifact-matrix.md'
            Kind = 'matrix'
            Consumes = @('class-change', 'tier-change', 'exit-code', 'evidence-label')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S13'
            Glob = 'docs/residual-risk.md'
            Kind = 'matrix'
            Consumes = @('evidence-label', 'class-change', 'tier-change', 'schema')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S14'
            Glob = 'docs/operator-runbook.md'
            Kind = 'runbook'
            Consumes = @('parameter-change', 'exit-code', 'tier-change', 'guard', 'class-change')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S15'
            Glob = 'docs/offline-inventory-coverage.md'
            Kind = 'matrix'
            Consumes = @('class-change', 'tier-change', 'evidence-label')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S16'
            Glob = 'docs/antimdm-scope.md'
            Kind = 'matrix'
            Consumes = @('class-change', 'tier-change', 'evidence-label')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S17'
            Glob = 'docs/live-lab-validation-plan.md'
            Kind = 'runbook'
            Consumes = @('parameter-change', 'tier-change', 'exit-code')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S18'
            Glob = 'docs/repository-review-and-roadmap.md'
            Kind = 'historical'
            Consumes = @('version-bump')
            Applicability = 'historical-record-preserved'
            Authority = 'historical'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S19'
            Glob = 'docs/antimdm-artifact-dossier.md'
            Kind = 'dossier'
            Consumes = @('class-change', 'evidence-label', 'tier-change')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'regenerate'
            Verifier = 'tests/test_token_cache_removal.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S20'
            Glob = 'docs/vendor-admx-inventory.md'
            Kind = 'evidence'
            Consumes = @('evidence-label')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S21'
            Glob = 'docs/crsi-sim-optimizer.md'
            Kind = 'derived'
            Consumes = @('schema', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S22'
            Glob = 'docs/thread-agnostic-resume.md'
            Kind = 'historical'
            Consumes = @('schema')
            Applicability = 'always'
            Authority = 'historical'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S23'
            Glob = 'catalog/surfaces.psd1'
            Kind = 'registry'
            Consumes = @('version-bump', 'parameter-change', 'exit-code', 'class-change', 'tier-change', 'guard', 'test', 'schema', 'evidence-label', 'doc-new', 'doc-superseded')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S24'
            Glob = 'state/HANDOFF.md'
            Kind = 'state'
            Consumes = @('version-bump', 'guard', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S25'
            Glob = 'state/STATE.md'
            Kind = 'state'
            Consumes = @('version-bump', 'class-change', 'tier-change', 'guard', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S26'
            Glob = 'state/INTENT.json'
            Kind = 'state'
            Consumes = @('version-bump', 'class-change', 'tier-change', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S27'
            Glob = 'state/QUEUE.json'
            Kind = 'state'
            Consumes = @('class-change', 'tier-change', 'guard')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S28'
            Glob = 'state/CLAIMS.csv'
            Kind = 'evidence'
            Consumes = @('evidence-label', 'class-change', 'tier-change')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S29'
            Glob = 'state/LEDGER.jsonl'
            Kind = 'evidence'
            Consumes = @('guard', 'evidence-label')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S30'
            Glob = 'state/GUARDS.md'
            Kind = 'state'
            Consumes = @('guard')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S31'
            Glob = 'state/SURFACES.json'
            Kind = 'state'
            Consumes = @('schema', 'class-change', 'doc-new')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S32'
            Glob = 'state/MARKERS.json'
            Kind = 'state'
            Consumes = @('doc-new', 'class-change', 'tier-change')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S33'
            Glob = 'state/DELTA.jsonl'
            Kind = 'state'
            Consumes = @('doc-new', 'class-change', 'tier-change', 'guard', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S34'
            Glob = 'state/PLATFORM.md'
            Kind = 'evidence'
            Consumes = @('version-bump', 'test')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S35'
            Glob = 'WIM-Servicer-2.0.0.ps1'
            Kind = 'code'
            Consumes = @('version-bump', 'parameter-change', 'exit-code', 'class-change', 'tier-change', 'guard', 'test', 'schema', 'evidence-label', 'doc-new', 'doc-superseded')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_ws2_source_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S36'
            Glob = 'WIM-Servicer-Catalogue.json'
            Kind = 'data'
            Consumes = @('class-change', 'schema', 'evidence-label')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_ws1_catalogue_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S37'
            Glob = 'PSScriptAnalyzerSettings.psd1'
            Kind = 'config'
            Consumes = @('schema', 'test')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_r2_source_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S38'
            Glob = '.github/workflows/windows-powershell51-parse.yml'
            Kind = 'config'
            Consumes = @('test', 'schema', 'guard')
            Applicability = 'windows-ci-runner-exists'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_r2_source_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S39'
            Glob = 'tests/*.py'
            Kind = 'test'
            Consumes = @('test', 'schema', 'guard', 'class-change', 'tier-change', 'parameter-change', 'exit-code')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_propagation_stage0.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S40'
            Glob = 'optimizer/**/*.py'
            Kind = 'code'
            Consumes = @('schema', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_crsi_optimizer.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S41'
            Glob = 'catalog/classes.json'
            Kind = 'registry'
            Consumes = @('class-change', 'tier-change', 'schema', 'evidence-label', 'doc-new')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_class_registry.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S42'
            Glob = 'state/COVERAGE.json'
            Kind = 'state'
            Consumes = @('class-change', 'tier-change', 'schema', 'evidence-label')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_class_registry.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S43'
            Glob = 'state/PROBLEMS.jsonl'
            Kind = 'state'
            Consumes = @('doc-new', 'schema', 'guard', 'test', 'evidence-label')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_class_registry.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S44'
            Glob = 'schemas/*.schema.json'
            Kind = 'schema'
            Consumes = @('schema', 'doc-new')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_v8_firmware_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S45'
            Glob = 'catalog/firmware.json'
            Kind = 'registry'
            Consumes = @('class-change', 'schema', 'evidence-label', 'doc-new')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_v8_firmware_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S46'
            Glob = 'catalog/actions.json'
            Kind = 'registry'
            Consumes = @('tier-change', 'class-change', 'schema', 'doc-new')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_v8_firmware_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S47'
            Glob = 'docs/firmware-v5-migration-and-lifecycle.md'
            Kind = 'doc'
            Consumes = @('class-change', 'evidence-label', 'doc-new', 'doc-superseded')
            Applicability = 'always'
            Authority = 'historical'
            UpdateMode = 'edit'
            Verifier = 'tests/test_v8_firmware_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S48'
            Glob = 'tests/test_v8_firmware_contract.py'
            Kind = 'test'
            Consumes = @('schema', 'test', 'guard')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S49'
            Glob = 'tools/validate_v8_invariants.py'
            Kind = 'tool'
            Consumes = @('schema', 'guard', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_v8_firmware_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S50'
            Glob = 'state/ENVIRONMENT.json'
            Kind = 'state'
            Consumes = @('version-bump', 'schema')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S51'
            Glob = 'state/TRANSITIONS.jsonl'
            Kind = 'state'
            Consumes = @('version-bump', 'schema')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S52'
            Glob = 'state/BASELINES.jsonl'
            Kind = 'state'
            Consumes = @('version-bump', 'test')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S53'
            Glob = 'state/PROBLEMS.active.json'
            Kind = 'state'
            Consumes = @('guard', 'test', 'schema')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S54'
            Glob = 'state/PROBLEMS.archive.jsonl'
            Kind = 'state'
            Consumes = @('guard', 'schema')
            Applicability = 'always'
            Authority = 'historical'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S55'
            Glob = 'state/CANDIDATES.jsonl'
            Kind = 'state'
            Consumes = @('test', 'guard')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S56'
            Glob = 'state/DECISIONS.jsonl'
            Kind = 'state'
            Consumes = @('test', 'guard')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S57'
            Glob = 'state/VERIFICATION.json'
            Kind = 'state'
            Consumes = @('test', 'version-bump')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S58'
            Glob = 'state/RETENTION.json'
            Kind = 'state'
            Consumes = @('test', 'version-bump')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S59'
            Glob = 'state/RELEASE.json'
            Kind = 'state'
            Consumes = @('version-bump', 'schema', 'test', 'evidence-label')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S60'
            Glob = 'state/REQUIREMENTS.json'
            Kind = 'state'
            Consumes = @('schema', 'class-change', 'evidence-label')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S61'
            Glob = 'state/CAPABILITIES.json'
            Kind = 'state'
            Consumes = @('class-change', 'tier-change', 'evidence-label')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S62'
            Glob = 'state/MEMORY_INDEX.json'
            Kind = 'state'
            Consumes = @('schema', 'guard')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S63'
            Glob = 'state/EVALUATORS.json'
            Kind = 'state'
            Consumes = @('test', 'schema')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S64'
            Glob = 'state/FIRMWARE_COVERAGE.json'
            Kind = 'state'
            Consumes = @('class-change', 'schema', 'evidence-label')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S65'
            Glob = 'state/FIRMWARE_VALIDATION.json'
            Kind = 'state'
            Consumes = @('test', 'schema')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S66'
            Glob = 'state/RECOVERY.json'
            Kind = 'state'
            Consumes = @('evidence-label', 'schema', 'doc-new')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tools/validate_v8_invariants.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S67'
            Glob = 'tools/import_v9_requirements.py'
            Kind = 'tool'
            Consumes = @('schema', 'test', 'guard')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_v9_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S68'
            Glob = 'tests/test_merged901_contract.py'
            Kind = 'test'
            Consumes = @('schema', 'test', 'guard')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_merged901_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S69'
            Glob = 'catalog/probes.json'
            Kind = 'registry'
            Consumes = @('class-change', 'schema')
            Applicability = 'always'
            Authority = 'normative'
            UpdateMode = 'edit'
            Verifier = 'tests/test_class_sweep_contract.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S70'
            Glob = 'state/DELIVERABLES.json'
            Kind = 'state'
            Consumes = @('version-bump', 'test', 'doc-new', 'evidence-label')
            Applicability = 'always'
            Authority = 'evidence'
            UpdateMode = 'edit'
            Verifier = 'tests/test_deliverables.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S71'
            Glob = 'state/DISTRIBUTION.json'
            Kind = 'state'
            Consumes = @('version-bump', 'doc-new', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'regenerate'
            Verifier = 'tests/test_deliverables.py'
            CoverageStatus = 'enumerated'
        }
        @{
            Id = 'S72'
            Glob = 'tools/deliverables.py'
            Kind = 'tool'
            Consumes = @('schema', 'test')
            Applicability = 'always'
            Authority = 'derived'
            UpdateMode = 'edit'
            Verifier = 'tests/test_deliverables.py'
            CoverageStatus = 'enumerated'
        }
    )
}
