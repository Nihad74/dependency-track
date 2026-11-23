# Review: assessment synchronization (`feat/assessment-synchronization`)

Goal: copy authored vulnerability assessments from an embedded source project onto matching findings of the
target project ([gist](https://gist.github.com/Nihad74/ee24578e9461b7663ae0e59523eec7eb),
[ADR 044](docs/adr/044-synchronize-assessments-from-embedded-sources.md),
[operations note](docs/assessment-sync-operations.md)).

Base: `e1e3c8f0189bd445a0f09cc90d211afd2a681d8f` (merge base with `origin/main`).

Latest update: Step 11 reviewed and pushed in `e6489d007`. The latest scoped cohort contains 616 passing cases; historical counts below belong to their respective review steps.

## Application flow

```mermaid
flowchart TD
    api["1. Analysis change (v1 API)"] --> rec["2. Record change in the same transaction"]
    other["3. Other writers: VEX, policies, BOM import, project/team/ACL changes"] --> rec
    rec --> outbox[("ASSESSMENT_SYNC_OUTBOX")]
    outbox --> relay1["4. Relay: outbox row to ExpandAssessmentChangesWorkflow"]
    relay1 --> expand["5. Expand: find affected targets, queue target work"]
    expand --> work[("ASSESSMENT_SYNC_WORK / ASSESSMENT_SYNC_FINDING")]
    work --> relay2["6. Relay: work row to SynchronizeProjectAssessmentsWorkflow"]
    relay2 --> reconcile["7. Reconcile one target: embedding index, page findings"]
    reconcile --> decide["8. Decide and write: resolve sources, match, consensus, diff, write, notify"]
    decide --> refresh["9. Refresh policies and metrics"]
    decide --> read["10. Read: trail response, exports"]
    maint["11. Background: backfill, verification, withdrawal, metrics"] --> work
```

1. **Analysis change.** `AnalysisRequest` → `AnalysisResource.updateAnalysis` → `MakeAnalysisCommand` →
   `AnalysisQueryManager.makeAnalysis` (legacy adapter) → `AnalysisWriter` (locks and transactional writes) →
   `AnalysisMutationPlanner` (version checks, field application, ownership and effect planning using `AnalysisValues`).
2. **Record the change.** `AssessmentChange` → `AssessmentChangeRecorder` → `AssessmentSyncOutboxDao.recordAll`,
   plus `AssessmentOriginDao.upsertOrigins`. Both are written in the caller's transaction.
3. **Other writers.** The VEX importer (bounded authored-write batches), vulnerability policies (`AnalysisDao`, `AnalysisReconciler`,
   `ReconcileVulnAnalysisResultsActivity`, `VulnerabilityPolicyDao`), and structural changes (`ImportBomActivity`,
   `AssessmentStructureCapture`, BOM-upload activation, project, component, team, ACL and config changes).
4. **Relay to Dex (outbox).** `AssessmentSyncInitializer` starts `AssessmentSyncRelay`. `dispatchOutbox` creates one
   `ExpandAssessmentChangesWorkflow` per outbox row. The row stays until expansion finishes.
5. **Expand.** `ExpandAssessmentChangesActivity` → `AssessmentSyncFanoutDao` (which targets embed the changed
   source) → `AssessmentSyncWorkDao.requestFindings` / `requestFull`. The outbox row is deleted when the last page is done.
6. **Relay to Dex (work).** `AssessmentSyncRelay.dispatchWork` creates one `SynchronizeProjectAssessmentsWorkflow`
   per target with unfinished work.
7. **Reconcile one target.** `ReconcileProjectAssessmentsActivity` locks the project, begins or resumes a pass,
   rebuilds the embedding index for full passes (`AssessmentEmbeddingIndexer`, `AssessmentGraph`,
   `AssessmentEmbeddingDao`), and pages finding keys.
8. **Decide and write.** `AssessmentSynchronizer.reconcileBatch` → `AssessmentSourceResolver` (source lookup and ACL
   check) → `AssessmentMatcher` → `AssessmentConsensus` → `AssessmentProjectionDiff` →
   `AssessmentProjectionDao.applyWorkerWrite`, then the audit-change notification.
9. **Refresh.** `RefreshSynchronizedAssessmentsWorkflow` → `CompleteAssessmentRefreshActivity`, then
   `ReadAssessmentSyncPendingActivity` decides whether to continue as new.
10. **Read.** `AnalysisResource` GET → `AssessmentTrailAssembler` (source text only when the caller can access the
    source) → `AnalysisTrailResponse`. VEX/VDR exports go through `ModelConverter`.
11. **Background.** `MaintainAssessmentProjectionsWorkflow` / `MaintainAssessmentProjectionsActivity` (backfill,
    verification, withdrawal), `AssessmentSyncMetrics`, scheduling in `TaskSchedulerInitializer`.

### Key concepts

A **target** project (here `product 1.0`) contains a component that is itself another project in the portfolio,
for example an operating system. That component is the **marker**. The project it names (`alpine-base 3.20.1`)
is the **source**. Components below the marker in the target's dependency graph are **members**. When a member
has the same finding as the source, the target inherits the source's analysis decision.

```mermaid
flowchart LR
    subgraph target["Target project: product 1.0"]
        direction TB
        app["app (library)"]
        marker["alpine-base 3.20.1<br/>classifier OPERATING_SYSTEM<br/>= marker"]
        libfoo_t["libfoo 1.2.3<br/>= member"]
        marker --> libfoo_t
    end
    subgraph source["Source project: alpine-base 3.20.1"]
        libfoo_s["libfoo 1.2.3<br/>INT-FT-1: NOT_AFFECTED, suppressed"]
    end
    marker -. "same name and version" .-> source
    libfoo_s == "decision copied" ==> libfoo_t
```

Every target analysis has an **owner**, stored in `ASSESSMENT_ORIGIN`. Only the synchronization worker writes
`INHERITED`. It never overwrites `LOCAL` or `POLICY` rows.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> NEUTRAL: row created, no decision
    NEUTRAL --> INHERITED: worker, sources agree
    INHERITED --> NEUTRAL: worker, sources conflict or vanish
    NEUTRAL --> LOCAL: user changes the decision
    INHERITED --> LOCAL: user changes it or TAKE_LOCAL
    LOCAL --> NEUTRAL: RELEASE_LOCAL
    NEUTRAL --> POLICY: vulnerability policy applies
    LOCAL --> POLICY: vulnerability policy applies
    INHERITED --> POLICY: vulnerability policy applies
    POLICY --> NEUTRAL: policy no longer matches
    POLICY --> LOCAL: user changes the decision
```

A row that predates the feature has no origin row. It counts as `POLICY` if a policy wrote it, and as `LOCAL`
otherwise (`AssessmentOwnership.ofUnlabeled`). Both count as authored, so they are protected.

### Modes

The deployment **mode** (`dt.assessment-sync.mode`, read on every use) decides which parts run:

| Mode | Changes recorded | Relay dispatches | Worker applies | Daily maintenance |
|---|---|---|---|---|
| `OFF` | no | nothing | no | nothing |
| `CAPTURE` | yes | nothing | no | backfill |
| `ACTIVE` | yes | outbox and work | yes | verify |
| `WITHDRAW` | no | refresh-only work | no | withdraw |

## Review progress

Mark a file `[x]` once it has been reviewed in its step. "Skimmed" means it was read during the first pass,
but not yet reviewed in flow order.

### Test audit across Steps 1–3

Audited after the Step 3 review in `e3979bd33`. Scope is every file changed in review commits
`8de0355b4`, `d918ba9bc`, `c0e195d38` and this follow-up, compared with the pre-review revision
`daf7cb7b6`: **13 production Java files and 12 test files**. The review Markdown is updated
separately as the audit record; no SQL migration or environment configuration changed in these commits.

**Checkbox meaning:** `[x]` records completed code review in the specified scope. It does not mean
100% whole-file test coverage. The unchecked Step 1 entries had been deliberately reopened after the
refactor, even though their regression tests passed. This pass completes that review and closes the
stale entries below. Earlier test counts remain historical results, not the latest totals.

**Result:** 400 distinct selected tests pass across 26 suites, with no failures, errors or skips in
the final per-suite results. These come from the combined run and reruns of affected suites after
fixes/additional cases, not a single 400-test invocation. All **716/716 changed executable lines**
and **219/219 Java branches on changed lines** are covered. This is sufficient evidence
for the changed behavior in each file below, with the limits stated afterwards. Coverage counts are
paired with outcome assertions; executing a line alone is not the acceptance criterion.

**Bug found during verification (F42):** scoped invalidation used `getManagedObjects`, which
DataNucleus restricts to objects enlisted in an active transaction. A native update committed correctly
but an analysis loaded before the transaction retained stale values. The decimal/override regression
failed before the fix. `AnalysisCache` now snapshots DataNucleus's first-level cache and evicts the
matching analyses/comments. Regression cases cover standalone and joined transactions, empty input,
target comments, unrelated loaded objects and exact decimal round trips. Earlier tests covered loaded objects inside an existing transaction and missed this
preloaded case; the new cases close that gap.

Production paths below are relative to `apiserver/src/main/java/org/dependencytrack/`.
Changed-line/branch counters compare the pre-review revision with the final source; a dash means
there are no Java branches on the changed lines, not that SQL has no conditions.

| Production file | Changed lines | Changed branches | Behavioral evidence |
|---|---:|---:|---|
| `analysis/AnalysisMutationPlanner.java` | 209/209 | 125/125 | Planner and API suites: owner/action/version matrix, unchanged inputs, OWASP numeric equality and precision, complete release/reset audit, blank/unchanged explanation, options and immutable command copies. |
| `analysis/AnalysisValues.java` | 49/49 | — | Planner and database round-trip assertions preserve or clear every scalar field, including severity, CVSS v2/v3/v4, OWASP and policy association; stored inputs remain unchanged. |
| `analysis/AnalysisWriter.java` | 233/233 | 44/44 | API/authorship/VEX suites: mixed new/existing rows with different values and ordered result IDs; per-finding audit/origin/version alignment; stale-plan rejection before any mutation; caller rollback and notifications. |
| `assessmentsync/AssessmentOriginDao.java` | 4/4 | — | Dedicated origin suite: concurrent first registrations, all owners and version transitions, mixed batches, duplicate/input/transaction rejection, copied-trail isolation and rollback. |
| `assessmentsync/AssessmentStructureCapture.java` | 4/4 | — | Dedicated structural suite: immutable complete distinct keys, disabled-mode query suppression, attribution filtering, descendant deduplication, ACL targets, embedding/capture rollback. |
| `assessmentsync/AssessmentSyncOutboxDao.java` | 16/16 | — | Outbox/recorder suites: coalescing within and across calls, mixed scopes and key order, separate transactions, rollback and deletion survival; relay regression suite also passes. |
| `parser/cyclonedx/CycloneDXVexImporter.java` | 62/62 | 30/30 | Importer/batch suites: scoped attribution, overlap deduplication, partial ratings and last response, all five decision/suppression states, 251-finding boundary, ordered repeats, interruption and rollback. |
| `persistence/AnalysisCache.java` | 17/17 | 12/12 | Authorship suite: empty no-op, target analysis/comment refresh, unrelated-cache preservation, preloaded values both with and without a caller transaction. Decimal round-trip regression failed before the fix. |
| `persistence/AnalysisQueryManager.java` | 16/16 | — | Authorship/API suites exercise the legacy adapter, identity/command/commenter handoff and transaction joining/rollback; native score update agrees with refreshed JDO reads. |
| `persistence/command/MakeAnalysisCommand.java` | 55/55 | — | Planner/API suites exercise the builder and existing with-methods, preserve fields during copying and snapshot mutable options. Existing constructors remain exercised. |
| `persistence/jdbi/ProjectDao.java` | 20/20 | 4/4 | Project DAO suite: activation/deactivation, unchanged/missing project, idempotence and flag/capture rollback; all four BOM upload paths exercise the new method. |
| `resources/v1/AnalysisResource.java` | 19/19 | — | 60 API cases, including the three new ownership/omission regressions, stale versions, missing-analysis version zero, validation, ACL, audit and notification behavior. Changed scope is PUT command construction. |
| `resources/v1/BomResource.java` | 12/12 | 4/4 | 131 resource cases, including 16 activation cases spanning JSON/multipart, UUID/name-version lookup, activation/deactivation/no-op and capture modes; asynchronous import is not run for the activation assertions. |

Each changed test file was executed as its complete suite and its new assertions were reviewed.
Paths below are relative to `apiserver/src/test/java/org/dependencytrack/`.

| Changed test file | Passing cases | Result |
|---|---:|---|
| `analysis/AnalysisMutationPlannerTest.java` | 15 | Pass, no skips |
| `assessmentsync/AssessmentChangeRecorderTest.java` | 7 | Pass, no skips |
| `assessmentsync/AssessmentChangeTest.java` | 5 | Pass, no skips |
| `assessmentsync/AssessmentOriginDaoTest.java` | 12 | Pass, no skips |
| `assessmentsync/AssessmentStructureCaptureTest.java` | 7 | Pass, no skips |
| `assessmentsync/AssessmentSyncModeTest.java` | 11 | Pass, no skips |
| `assessmentsync/AssessmentSyncOutboxDaoTest.java` | 8 | Pass, no skips |
| `parser/cyclonedx/CycloneDXVexBatchTest.java` | 19 | Pass, no skips |
| `persistence/AnalysisAuthorshipTest.java` | 11 | Pass, no skips |
| `persistence/jdbi/ProjectDaoTest.java` | 15 | Pass, no skips |
| `resources/v1/AnalysisResourceTest.java` | 60 | Pass, no skips |
| `resources/v1/BomResourceTest.java` | 131 | Pass, no skips |

`make format-java AGENT=1`, `git diff --check` and `make build AGENT=1` pass, including compilation
with Error Prone. JaCoCo execution data was reset before the combined run, then augmented by the
affected-suite reruns. Five obsolete `AnalysisQueryManager` nested class files left over from the
pre-refactor build were removed before regenerating the report; no current production class was
excluded. The final build used Maven build caching disabled.

**Limits:** this verifies the changed behavior, not every method in these large files. The full
repository test suite was not run. Whole-file gaps remain in the VEX parser/skip paths, outbox JSON
exception handling, the adapter's invalid-project and teamless API-key branches, legacy null-action
normalization, and unchanged project/BOM operations. API-level simultaneous-request testing and all
possible database failures/lifecycle interleavings are not exhaustive; dedicated project-lock and
origin-concurrency tests provide separate evidence. Java counters do not measure SQL predicate
coverage or prove absence of defects. These limits are not marked as "perfect coverage."

Reproducible command: `/workspace/artifacts/review-test-audit-command.sh` (combined selection).
Final per-file whole-source and changed-source counters, method details, per-suite counts and source
revision are in `/workspace/artifacts/review-test-audit/audit.json`; matching JaCoCo XML and Surefire
reports are saved alongside it. The final reruns were `AnalysisAuthorshipTest,CycloneDXVexBatchTest`,
then the expanded batch suite and the strengthened `AnalysisResourceTest` suite. The updated Markdown
is the documentation artifact; test sources themselves are not instrumented for production coverage.

### 1. Analysis change

#### How it works

**What it does.** This step handles a user writing an analysis through the v1 API. It decides who owns the row
afterwards and rejects stale or invalid writes. It also signals step 2 when synchronization needs to look again.

The request has two optional fields. `decisionAction` says what the client intends. `expectedDecisionVersion` is
an optimistic lock on the origin's version. Old clients send neither, so they get `AUTO` and no version check.

`AnalysisResource.commandFor` uses `MakeAnalysisCommand.Builder`. Existing constructors and `with…` methods remain
available; each copy method delegates to the builder, and options are copied into an immutable set.

The write is split into three responsibilities:

- `AnalysisQueryManager` is the legacy adapter. It validates persistent inputs, constructs the scalar mutation
  request, reads finding identity and commenter information before lending JDO's connection to JDBI, and invalidates
  only the affected finding's managed `Analysis` and `AnalysisComment` objects afterwards.
- `AnalysisMutationPlanner` has no database access. It checks the expected version and release eligibility, applies
  legacy defaults and supplied fields to a copy of `AnalysisValues`, and returns a plan for ownership, versioning,
  copied provenance, comments, synchronization recording, and notification. `AnalysisValues` is a plain scalar
  container with no persistent entity references or lazy loading.
- `AnalysisWriter` takes scalar finding identity and request values. It acquires the existing project and row locks,
  reads the origin, invokes the planner, and executes the returned effects through the caller's JDBI handle.
  Analysis, comments, origin, outbox recording, and notification still share the caller's transaction.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant R as AnalysisResource
    participant Q as AnalysisQueryManager
    participant W as AnalysisWriter
    participant P as AnalysisMutationPlanner
    participant DB as Postgres (one transaction)
    C->>R: PUT /api/v1/analysis
    R->>R: rejectDecisionShape (400 on bad shape)
    R->>R: commandFor builds MakeAnalysisCommand via builder
    R->>Q: makeAnalysis(command)
    Q->>Q: construct scalar Request (requires comment for COMMENT_ONLY)
    Q->>Q: read finding identity and commenter via JDO
    Q->>W: write using JDBI handle on the same connection
    W->>DB: lockProject (advisory lock)
    W->>DB: lock ANALYSIS row, read ASSESSMENT_ORIGIN
    W->>P: plan(request, stored AnalysisValues, origin)
    alt version mismatch
        P-->>R: StaleAssessmentDecisionException propagates → 409
    else RELEASE_LOCAL on a non-local row
        P-->>R: AssessmentNotReleasableException propagates → 409
    else valid request
        P->>P: copy values, applyV1Defaults, apply fields, planOriginWrite
        P-->>W: Plan (values, ownership/version effects, comments, notification flags)
        W->>DB: insert or update ANALYSIS, insert ANALYSISCOMMENT
        W->>DB: drop copied trail? upsert origin? record change?
        W->>DB: emit audit notification when planned
        W-->>Q: analysis id
        Q->>Q: evict only this finding's cached analysis and comments
        R-->>C: 200 with the trail (step 10)
    end
```

**How the owner is decided** (`AnalysisMutationPlanner.planOriginWrite`; behaviour unchanged by the refactoring):

| Action | Owner after | Copied trail | Change recorded |
|---|---|---|---|
| `AUTO`, a field changed | `LOCAL` | dropped if the decision changed | yes |
| `AUTO`, new row, nothing changed | `NEUTRAL` | none | only with a comment |
| `AUTO`, only a comment | unchanged | kept | yes |
| `AUTO`, nothing at all | unchanged | kept | no |
| `TAKE_LOCAL` | `LOCAL` | dropped if the decision changed | yes |
| `COMMENT_ONLY` | unchanged, or `NEUTRAL` if new | kept | yes |
| `RELEASE_LOCAL` (local rows only) | `NEUTRAL`, all fields reset | dropped | yes |

Two details matter for old clients:

- The v1 API resets omitted state, justification and response to `NOT_SET`. On an inherited row it does not,
  because an old client echoing the row back would otherwise wipe the inherited decision.
- Blank and null details are treated as equal, so a form that sends `""` doesn't take ownership.

The decision version goes up when the decision values change, or when ownership changes. A comment alone doesn't
move it.


Status: refactored files reviewed and test evidence audited in `e3979bd33`. The checkboxes below now
reflect completed review of the current Step 1 scope (the AnalysisResource GET flow remains Step 10).
The latest combined audit is documented above: 400 passing selected tests and complete coverage of
changed executable lines/branches. F13/F14 have explicit API regressions; F42 fixes the stale-cache
case found during this audit. Whole-file coverage and concurrency limits are documented separately.

#### Refactoring validation (`8de0355b4`)

- `make format-java AGENT=1` and `make build AGENT=1` passed.
- 92 targeted tests passed at the original refactoring commit, with no failures, errors, or skips: `AnalysisResourceTest` (57),
  `AnalysisAuthorshipTest` (7), `AssessmentMutationGuardTest` (3), `AnalysisMutationPlannerTest` (12),
  and the VEX compatibility suite `CycloneDXVexImporterTest` (13). The full test suite was not run.
- New planner coverage checks unchanged input values, preservation of overrides, structured-decision changes versus
  explanation edits, comment-only writes across every owner, takeover of an unlabeled policy row, release/reset,
-   stale versions, v1 defaults, notification/audit options, and command copy/options immutability.
- `AnalysisAuthorshipTest.updatingOneFindingRefreshesItsCacheWithoutEvictingOtherFindings` checks that the changed
  finding reloads its decision and comments while unrelated analyses and comments remain loaded in JDO.

#### Behaviour matrix

"Old client" means a request without `decisionAction`, as the current frontend sends. "Mutation-checked" means the
test was shown to fail when the line it guards was temporarily broken. Test names are in `AnalysisResourceTest`
unless marked `Authorship` (`AnalysisAuthorshipTest`) or `Guard` (`AssessmentMutationGuardTest`).

| # | Situation | Expected behaviour | Tests | Status |
|---|---|---|---|---|
| 1 | Old client, row not inherited, fields omitted | Omitted state, justification, and response reset to `NOT_SET` (unchanged v1 behaviour) | `updateAnalysisCreateNewWithEmptyRequestTest`, `updateAnalysisUpdateExistingWithEmptyRequestTest` | Tested |
| 2 | Old client, row not inherited, fields changed | Fields applied, one audit comment per change, audit-change notification | `updateAnalysisCreateNewTest`, `updateAnalysisUpdateExistingTest` | Tested |
| 3 | Old client, nothing changed | No audit comments | `updateAnalysisWithNoChangesTest` | Tested |
| 4 | Old client changes a `NEUTRAL` row | Becomes `LOCAL`, version + 1; inheritance stops | `legacyDecisionChangeOnNeutralRowTakesLocalOwnership` | Tested, mutation-checked |
| 5 | Old client changes a `LOCAL` row | Stays `LOCAL`, version + 1 | `changingALocalDecisionKeepsItLocalAndAdvancesTheVersion` | Tested, mutation-checked |
| 6 | Old client changes a `POLICY` row | Becomes `LOCAL`; policy precedence remains unchanged | `legacyDecisionEditTakesOwnershipOfAPolicyRow`; Step 3 policy regression cases | Tested; F14 documented |
| 7 | Old client echoes an inherited row with a comment | Stays `INHERITED`, version unchanged, comment stored | `legacyCommentWithEchoedDecisionOnInheritedRowKeepsInheritance` | Tested |
| 8 | Old client echoes an inherited row without a comment | Nothing changes, no change recorded | `legacyEchoWithoutCommentOnInheritedRowChangesNothing` | Tested, mutation-checked |
| 9 | Old client changes a field on an inherited row | Becomes `LOCAL`, version + 1, comment stored too | `legacyCommentWithChangedDecisionOnInheritedRowTakesLocalAndStoresBoth` | Tested |
| 10 | Old client omits fields on an inherited row | Unsent state, justification, response, explanation and suppression keep their stored values | `legacyCommentWithOmittedFieldsKeepsEveryInheritedDecisionField` (non-default stored response and explanation), plus `legacyCommentWithChangedDecisionOnInheritedRowTakesLocalAndStoresBoth` | Tested |
| 11 | Old client sends blank details on an inherited row | Blank equals the stored null; stays `INHERITED` | `legacyCommentWithBlankDetailsOnInheritedRowKeepsInheritance` | Tested |
| 12 | Client edits details text on an inherited row | Takes `LOCAL` ownership and advances version; unchanged structured-decision provenance remains | `legacyExplanationEditTakesOwnershipAndKeepsStructuredDecisionProvenance`, planner explanation edit/clear tests | Tested; F13 documented |
| 13 | `COMMENT_ONLY` on an inherited row | Stays `INHERITED`, version and decision unchanged | `commentOnlyOnInheritedRowKeepsOwnerAndMachineFields` | Tested |
| 14 | `COMMENT_ONLY` with no analysis yet | Creates a `NEUTRAL` row at version 0 with the comment | `commentOnlyWithoutAnAnalysisCreatesANeutralOne` | Tested, mutation-checked |
| 15 | `COMMENT_ONLY` on a `LOCAL` row | Stays `LOCAL`, version unchanged | `commentOnlyOnALocalDecisionKeepsItLocal` | Tested, mutation-checked |
| 16 | `COMMENT_ONLY` without a comment, or with decision fields | 400, nothing changes | `rejectsDecisionActionThatDoesNotMatchTheFields` | Tested |
| 17 | `TAKE_LOCAL` with the same values | Becomes `LOCAL`, version + 1, change recorded | `takeLocalWithSameValuesSetsLocalAndWritesOutbox` | Tested |
| 18 | `TAKE_LOCAL` with only some fields | Unsent fields keep their stored value | `takeLocalKeepsFieldsTheClientDidNotSend` | Tested |
| 19 | `TAKE_LOCAL` on an inherited row | Trail kept if the decision is unchanged, dropped if it changes (F3) | `takingOverAnInheritedDecisionWithoutChangingItKeepsTheSourceTrail`, `takingOverAnInheritedDecisionWithADifferentDecisionDropsTheSourceTrail` | Tested through GET |
| 20 | `RELEASE_LOCAL` on a `LOCAL` row | Becomes `NEUTRAL`, every decision field and override reset, comment kept | `releaseLocalClearsMachineFieldsAndKeepsComment` | Tested |
| 21 | `RELEASE_LOCAL` on `INHERITED`, `POLICY`, or `NEUTRAL` | 409, nothing changes, nothing recorded | `releaseIsRejectedUnlessTheDecisionIsLocal` | Tested |
| 22 | `RELEASE_LOCAL` on a row without origin | Allowed; treated as local | `releaseOfLegacyRowWithoutOriginIsAllowed` | Tested |
| 23 | `RELEASE_LOCAL` on a row without origin that a policy wrote | 409 | `releaseOfPolicyRowWithoutOriginIsRejected` | Tested |
| 24 | `RELEASE_LOCAL` with no analysis | 409, no analysis created | `releaseWithoutExistingAnalysisIsRejected` | Tested |
| 25 | `RELEASE_LOCAL` with decision fields | 400 | `rejectsDecisionActionThatDoesNotMatchTheFields` | Tested |
| 26 | Stale `expectedDecisionVersion` | 409, nothing changes, nothing recorded | `staleDecisionVersionReturnsConflict` | Tested |
| 27 | Version 0 on a row without origin | Accepted | `expectedVersionZeroWithoutOriginIsAccepted` | Tested |
| 28 | Non-zero version on a row without origin | 409 | `expectedNonZeroVersionWithoutOriginReturnsConflict` | Tested |
| 29 | Version 0 when no analysis exists yet | Accepted; a missing analysis is version 0, and the next stale writer is rejected | `firstDecisionOnANewFindingRejectsALaterWriterWhoSawVersionZero` | Tested (existing regression, previously omitted from matrix) |
| 30 | Takeover changes the state | Audit-change notification "Analysis Decision: EXPLOITABLE" | `takingOverAnInheritedDecisionNotifiesTheAuditChange` | Tested, mutation-checked |
| 31 | Release changes the state | Audit-change notification "Analysis Decision: NOT_SET" | `releasingALocalDecisionNotifiesTheAuditChange` | Tested, mutation-checked |
| 32 | Authored change recorded | Finding scope, exact project, component, and vulnerability, reason `AUTHORED`, project name and version as lookup key | `authoredChangeIsRecordedForTheFindingWithTheProjectAsLookupKey` | Tested, mutation-checked |
| 33 | VEX-style write over an inherited row | Becomes `LOCAL`, one change recorded | `vexDecisionOverAnInheritedRowTakesLocalOwnership` | Tested, mutation-checked |
| 34 | VEX import with unchanged values | Still records a change each time | Authorship `equalValueVexStillRecordsOneOutboxRow` | Tested |
| 35 | Mode `OFF` or `WITHDRAW` | Analysis written, no change recorded | `modeOffWritesAnalysisWithoutOutbox`, Authorship `modeOffWritesAnalysisWithoutOutbox`, `withdrawWritesAnalysisWithoutOutbox` | Tested |
| 36 | Unknown mode | Rejected | Authorship `unknownModeIsRejected` | Tested |
| 37 | Surrounding transaction rolls back | No analysis, origin, comment, or recorded change remains | Authorship `rollbackLeavesNoAnalysisOriginCommentOrOutbox` | Tested |
| 38 | No access to the project | 403 | `updateAnalysisUnauthorizedTest`, `updateAnalysisWithAclTest` | Tested |
| 39 | Concurrent writers to one project | Serialised by the project lock; other projects not blocked | Guard `shouldSerializeSameProjectAndLeaveDifferentProjectsUnlocked`, `shouldLockSeveralProjectsInCanonicalOrder` | Partly tested (guard only, not through the API) |

- [x] `apiserver/src/main/java/org/dependencytrack/resources/v1/vo/AnalysisRequest.java`
- [x] `apiserver/src/main/java/org/dependencytrack/resources/v1/AnalysisResource.java` (PUT path; GET is step 10)
- [x] `apiserver/src/main/java/org/dependencytrack/persistence/command/MakeAnalysisCommand.java`
- [x] `apiserver/src/main/java/org/dependencytrack/persistence/AnalysisQueryManager.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentMutationGuard.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/StaleAssessmentDecisionException.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentNotReleasableException.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentOwnership.java`
- [x] `apiserver/src/main/java/org/dependencytrack/analysis/AnalysisMutationPlanner.java` (new; decision and effect planning)
- [x] `apiserver/src/main/java/org/dependencytrack/analysis/AnalysisValues.java` (new; scalar values independent of JDO)
- [x] `apiserver/src/main/java/org/dependencytrack/analysis/AnalysisWriter.java` (new; locked reads and transactional writes)
- [x] `apiserver/src/test/java/org/dependencytrack/analysis/AnalysisMutationPlannerTest.java` (new planner and command regression coverage)
- [x] `apiserver/src/test/java/org/dependencytrack/persistence/AnalysisAuthorshipTest.java` (new cache-isolation regression)

### 2. Record the change

#### How it works

**What it does.** This step stores a durable "something changed here" note in the same transaction as the
business write. If the write rolls back, so does the note. Nothing is sent anywhere yet.

```mermaid
flowchart LR
    caller["Any writer<br/>(steps 1 and 3)"] --> change["AssessmentChange<br/>FINDING or PROJECT scope"]
    change --> recorder["AssessmentChangeRecorder.recordAll"]
    recorder --> mode{"mode records<br/>outbox?<br/>CAPTURE or ACTIVE"}
    mode -- no --> skip["nothing written"]
    mode -- yes --> dao["AssessmentSyncOutboxDao.recordAll"]
    dao --> coalesce["coalesce duplicates<br/>in this batch"]
    coalesce --> insert[("INSERT … ON CONFLICT<br/>(TRANSACTION_ID, SCOPE_KEY)<br/>merge LOOKUP_KEYS")]
```

An `AssessmentChange` has one of two shapes:

| Scope | Identifies | Scope key | Example reasons |
|---|---|---|---|
| `FINDING` | project, component, vulnerability | `finding:<project>:<component>:<vuln>` | `AUTHORED`, `POLICY`, `ATTRIBUTION` |
| `PROJECT` | project | `project:<project>` | `BOM_IMPORT`, `PROJECT_UPDATED`, `ACCESS_CHANGED` |

Each change also carries **lookup keys**: the project's name and version, and for a rename both the old and the
new ones. Step 5 uses them to find targets whose marker names this project, even when the source has just been
created, renamed or deleted.

`TRANSACTION_ID` defaults to `pg_current_xact_id()`. If one transaction records the same scope twice, the result
is one row with the lookup keys merged. The reason is stored for diagnostics only.

The owner itself lives in `ASSESSMENT_ORIGIN`, one row per analysis. `AssessmentOriginDao.upsertOrigins` writes
it in a single statement. The version goes up by one when ownership or the decision changes, and a new row starts
at 1 if the decision changed and at 0 otherwise. The statement now uses native `INSERT ... ON CONFLICT DO UPDATE`
so concurrent first registrations do not fail with a duplicate primary key. An owner change and a value change in
the same write still advance the version only once. Batches use analysis-id order to acquire origin row locks
consistently. This metadata upsert does not replace the project guards around business writes.


Status: Step 2 re-reviewed and improved in `d918ba9bc`, committed and pushed to
`feat/assessment-synchronization`. F19 and F24 were already fixed in the implementation and findings table; the
old summary incorrectly left them open. Origin operations are in `AssessmentOriginDao`, and the outbox has no
single-row `record` method or schema-version field. The migration was inspected and left unchanged.

#### Findings and fixes

| Finding | Impact | Resolution and evidence |
|---|---|---|
| Concurrent first origin registrations could fail | The update-then-insert CTE could miss another transaction's uncommitted origin, then fail its insert with `ASSESSMENT_ORIGIN_PK` after that transaction committed. The DAO documented a transaction requirement, without requiring callers to serialize origin creation themselves. | Replaced with an atomic native upsert. `AssessmentOriginDaoTest.concurrentFirstWritersBothCommitAndAdvanceTheVersion` observes PostgreSQL's lock wait and verifies that both transactions commit and the version becomes 2. It failed with a duplicate key before the fix and passed afterwards. Business project guards remain in place. |
| Repeated copying during batch coalescing | A batch with many changes to one scope repeatedly copied and deduplicated a growing lookup-key list. | Accumulate keys in one ordered set per scope, then construct each immutable change once. Existing same-transaction merge tests and the mixed-scope batch test verify the first reason, distinct scopes, key order, and deduplication. No timing benchmark is claimed. |
| Coverage was spread across other suites | There was no dedicated origin DAO, recorder, or mode test suite, and several input/transaction cases were untested directly. | Added the dedicated suites and expanded change/outbox cases. Origin constructors now reject null handles and owners explicitly, consistently with the other DAOs. |

#### Validation and coverage

151 distinct selected tests passed, with no failures, errors, or skips: 55 across the seven Step 2 suites, plus
96 API, authorship, planner, guard, policy, and relay regression tests. The full repository test suite was not run.
`make format-java AGENT=1` and `make build AGENT=1` passed.

The coverage report used fresh JaCoCo execution data from these runs, rather than the restored environment's
older test data. The report-only command was run from the repository root with Maven build caching disabled:
`mvn -B -q -Dmaven.build.cache.enabled=false -pl apiserver jacoco:report`.

| Source file (including nested types) | Java lines covered | Java branches covered |
|---|---|---|
| `AssessmentChange.java` | 49/49 (100.0%) | 26/27 (96.3%) |
| `AssessmentChangeRecorder.java` | 10/10 (100.0%) | 4/4 (100.0%) |
| `AssessmentSyncMode.java` | 14/14 (100.0%) | 8/8 (100.0%) |
| `AssessmentOriginDao.java` | 69/69 (100.0%) | 12/12 (100.0%) |
| `AssessmentSyncOutboxDao.java` | 112/116 (96.6%) | 13/14 (92.9%) |

Coverage is **not perfect**. `AssessmentChange` has a compiler-generated enum-switch default that no current
legal `Scope` value exercises. The outbox's four uncovered lines are JSON encode/decode exception handling;
its uncovered branch is the empty dispatch-attempt batch in the later-step code. Java coverage does not measure
SQL conditions or prove the absence of concurrency defects; the database integration cases below provide
separate behavioral evidence.

| Area | Verified cases | Tests |
|---|---|---|
| Change envelope | Project/finding shapes and scope keys, invalid/null inputs, optional/blank lookup keys, stable deduplication, snapshot immutability | `AssessmentChangeTest` (5) |
| Capture gating | All four modes, dynamic mode changes on the same recorder, default OFF, empty batches, required transaction when enabled, rollback | `AssessmentChangeRecorderTest` (7) |
| Mode/config parsing | All mode capabilities, missing/blank values, invalid case/spelling/whitespace, startup rejection | `AssessmentSyncModeTest` (11), `AssessmentSyncSettingsTest` (2) |
| Outbox recording | Same-scope merge within a batch and across calls in one transaction, distinct transactions/scopes, first reason, rollback, retained rows after project deletion, invalid batches | `AssessmentSyncOutboxDaoTest` (8; also contains existing polling/dispatch checks) |
| Origin metadata | Concurrent first writers, initial/changed/unchanged versions for all owners, exactly one increment for owner plus decision changes, clearing the last reason, mixed insert/update/deleted batches, duplicate rejection, rollback, missing legacy origins, transaction/input guards | `AssessmentOriginDaoTest` (12) |
| Copied provenance and backfill | Batch/single deletion, cascading copied-comment removal, local-comment and unrelated-finding preservation, policy/local backfill, preservation of existing origins | `AssessmentOriginDaoTest`, existing `AssessmentProjectionDaoTest` (10) |

- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentChange.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentChangeRecorder.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncOutboxDao.java` (`recordAll` and coalescing; polling belongs to step 4)
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncMode.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentOriginDao.java`: `upsertOrigins`, `upsertOrigin`, `findOrigin`, `findOriginOfFinding`, `deleteCopiedContributions`, `backfillProjectOrigins`
- [x] `migration/src/main/resources/org/dependencytrack/migration/V202610221000__add_assessment_synchronization.sql`: `ASSESSMENT_SYNC_OUTBOX`, `ASSESSMENT_ORIGIN`
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentChangeTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentChangeRecorderTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncModeTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncSettingsTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncOutboxDaoTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentOriginDaoTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentProjectionDaoTest.java` (origin/backfill/provenance cases)

### 3. Other writers

#### How it works

**What it does.** Every other code path that can change what a target should inherit records a change too,
always inside its own transaction.

```mermaid
flowchart LR
    subgraph decisions["Decision writers"]
        vex["CycloneDXVexImporter"]
        pol["Vulnerability policy<br/>AnalysisDao, VulnerabilityPolicyDao"]
    end
    subgraph structure["Structure writers"]
        bom["ImportBomActivity"]
        upload["BOM upload active flag"]
        comp["Component create, update, delete"]
        proj["Project create, update, clone, delete"]
        attr["Finding attribution<br/>vuln analysis, manual assign"]
    end
    subgraph access["Access writers"]
        team["Team mapping, team delete"]
        acl["ACL toggle"]
        parent["Project parent change"]
    end
    vex --> mk["AnalysisWriter.writeAll<br/>250-finding batches, same planner<br/>LOCAL, AUTHORED"]
    upload --> active["ProjectDao.updateActive<br/>PROJECT_UPDATED in the flag transaction"]
    pol --> po["origin POLICY or NEUTRAL<br/>trail dropped<br/>POLICY / POLICY_UNASSIGNED"]
    bom --> rr["rebuildAndRecord<br/>embedding index + PROJECT change"]
    comp --> rr
    proj --> rp["recordProject<br/>PROJECT change with lookup keys"]
    attr --> ra["recordAttributionChanges<br/>FINDING change, ATTRIBUTION"]
    team --> rac["recordAccessChange<br/>ACCESS_CHANGED for project + descendants"]
    parent --> rac
    acl --> rat["recordAccessControlToggled<br/>every target with a marker"]
```

Most structural paths go through the static helpers in `AssessmentStructureCapture`:

| Helper | Used by | Records |
|---|---|---|
| `rebuildAndRecord` | BOM import, component changes, project clone | rebuilds this project's embedding index, then one `PROJECT` change |
| `recordProject` | project create, update and BOM-upload activation | one `PROJECT` change |
| `recordAttributionChanges` | vulnerability analysis, manual assign and unassign | one `FINDING` change per added or removed finding |
| `recordAccessChange` | team mapping, project parent change | `ACCESS_CHANGED` for each project and all its descendants |
| `recordTeamAccessRemoved` | team delete | `ACCESS_CHANGED` for every project the team could see |
| `recordAccessControlToggled` | portfolio ACL on or off | `ACCESS_CHANGED` for every project that has a marker |

Policies keep their existing precedence: a policy overrides a `LOCAL` row, as it did before the feature. The
policy writer takes the same project locks as step 1 (`lockProjects`, in UUID order to avoid deadlocks).


Status: Step 3 code and architecture reviewed again; fixes committed and pushed in `c0e195d38`
(`Harden assessment capture and batch VEX writes`, signed off as Nihad Uddin
`<nihad.uddin@rohde-schwarz.com>`). F15 and F28 are now fixed, along with an unattributed-finding
VEX bug. Prior fixes F26, F29 and F30 remain in place. The selected regression tests pass; coverage
is measured below and is not perfect across the whole Step 3 scope.

#### Behaviour matrix

Capture belongs in the same transaction as the business write, and records nothing in modes `OFF`
and `WITHDRAW` (ADR: *"Capture is a Java hook inside the business transaction."*). Tests inspect
captured changes through `AssessmentSyncTestSupport` (`pollDue`, `findOrigin`) and public embedding
reads. The new batching test also counts executed JDBI statements. Existing "mutation-checked"
labels below describe earlier verification; this pass did not run a mutation-testing tool.

| # | Situation | Expected behaviour | Tests | Status |
|---|---|---|---|---|
| 1 | VEX import writes a decision | Origin `LOCAL`, one `AUTHORED` finding change; over an inherited row it takes local ownership | `CycloneDXVexImporterTest#shouldWriteLocalOriginAndOneOutboxRow`, step 1 #33 | Tested |
| 2 | VEX import of many findings | Batches of at most 250 distinct findings; overlapping affects deduplicated; repeated decisions across entries retain order, versions and audit trail | `CycloneDXVexBatchTest#writingMoreDistinctFindingsUsesTheSameNumberOfJdbiStatements`, `#batchBoundaryKeepsEveryFinding`, `#overlappingAffectsAreAppliedOnlyOncePerVexEntry`, `#repeatedDecisionsForOneFindingKeepTheirOrderVersionsAndAuditTrail` | Tested; F15 fixed |
| 3 | Vulnerability policy applies during analysis | Origin `POLICY`, one finding change with the project's name and version, same transaction as the analysis | `VulnAnalysisWorkflowTest#policyDecisionDuringAnalysisIsOwnedByThePolicyAndRecorded` | Tested, mutation-checked |
| 4a | Unchanged policy on a row it wrote before the feature (no origin) | Ownership-only takeover: origin `POLICY`, one finding change | `VulnAnalysisWorkflowTest#unchangedPolicyTakesOwnershipOfARowItWroteBeforeTheFeature` | Tested, mutation-checked |
| 4b | Policy matches a hand-written decision | Nothing changes: stays `LOCAL`, nothing recorded (existing behaviour: equal values without a policy reference are left alone) | `VulnAnalysisWorkflowTest#policyMatchingAHandWrittenDecisionLeavesItLocal` | Tested |
| 5 | Policy no longer matches during analysis | Origin `NEUTRAL`, one finding change | `VulnAnalysisWorkflowTest#policyThatNoLongerMatchesLeavesTheRowNeutralAndIsRecorded` | Tested, mutation-checked |
| 6 | Policy deleted or unassigned by name | Affected rows `NEUTRAL`, one `POLICY_UNASSIGNED` change each | `VulnerabilityPolicyDaoTest#shouldUnassignAndDeleteByName` | Tested |
| 7 | Policy over a `LOCAL` row | Policy overrides, as before (decided: keep existing precedence) and the row becomes `POLICY` | covered by row 3's code path | Decided |
| 8 | Finding attribution added or removed by analysis | One `ATTRIBUTION` finding change with the project's name and version | `VulnAnalysisWorkflowTest#newlyAttributedFindingIsRecorded` | Tested, mutation-checked |
| 9 | BOM import changes the graph | Embedding index rebuilt; one `BOM_IMPORT` project change; rollback leaves nothing | `ImportBomActivityTest#importRecordsOneProjectRowAndOsEmbedding`, `#importIndexesOnlyAllowListedMarkerClassifiers`, `#importRollbackLeavesNoOutboxRow` | Tested |
| 10 | Project created | One `PROJECT_CREATED` change with its name and version, so markers that name it resolve | `ProjectResourceTest#createProjectRecordsAProjectChangeWithItsNameAndVersion` | Tested |
| 11 | Project renamed or version changed, by `POST` or `PATCH` | One `PROJECT_UPDATED` change carrying old and new name/version | `ProjectDaoTest#renameKeepsBothLookupKeysInOneOutboxRow`, `ProjectResourceTest#patchingTheNameRecordsAProjectChangeWithOldAndNewNames` (mutation-checked) | Tested |
| 12 | Project cloned | One `PROJECT_CLONED` change; inherited analyses are not copied | `ProjectDaoTest#cloneSkipsInheritedAnalysisAndRecordsOneProjectRow` | Tested |
| 13 | Project deleted, directly or by retention | `PROJECT_DELETED` for it and its descendants; the outbox row survives the delete | `ProjectDaoTest#deleteParentRecordsChildAndKeepsTheOutboxRow`, `#deleteProjectsRollbackLeavesNoOutboxRow`, `ProjectMaintenanceTaskTest#retentionDeleteRecordsDescendant` | Tested |
| 14 | Project parent changed | `ACCESS_CHANGED` for the project and its descendants (ADR: *"Changes to team access and to project parents are recorded"*) | `ProjectResourceTest#changingTheParentRecordsAnAccessChangeForTheProjectAndItsDescendants` | Tested |
| 15 | Component created, or its identity updated | Embedding index rebuilt, one `COMPONENT_CHANGED` project change; a description-only update records nothing | `ComponentResourceTest#createComponentRecordsAProjectChange`, `#updatingAComponentVersionRecordsAProjectChange` (was red: F26), `#updatingOnlyAComponentDescriptionRecordsNothing` | Tested |
| 16 | Component deleted | Embedding index rebuilt, one `COMPONENT_CHANGED` project change; rollback records nothing | `ComponentResourceTest#deleteComponentRecordsProjectOutbox`, `#deleteComponentRollbackRecordsNothing` | Tested |
| 17 | Team mapping on a project changed | `ACCESS_CHANGED` for the project and its descendants | `AccessControlResourceTest#mappingChangesRecordAssessmentAccessChangeForProjectAndDescendants` | Tested |
| 18 | Team deleted | `ACCESS_CHANGED` for every project the team could access | `TeamResourceTest#deleteTeamRecordsAssessmentAccessChangeForMappedProjects` | Tested |
| 19 | Portfolio access control toggled | `ACCESS_CHANGED` for every target with a marker | `ConfigPropertyResourceTest#shouldRecordAssessmentAccessChangeForEveryEmbeddingTargetWhenAclIsToggled` | Tested |
| 20 | Any structural writer in mode `OFF` | No outbox row, no embedding rebuild | `ComponentResourceTest#updatingAMarkerInModeOffBuildsNoEmbeddingAndRecordsNothing` (embeddings read through `AssessmentEmbeddingDao.findByMarkerNameAndVersion`) | Tested, mutation-checked |
| 21 | BOM upload changes an existing project's active flag | Capture `PROJECT_UPDATED` before asynchronous import; unchanged flag is a no-op; rollback removes both flag update and capture | `BomResourceTest#bomUploadCapturesActivationBeforeTheImportRuns` (16 cases: JSON/multipart, UUID/name-version, activation/deactivation/no-op, capture modes), `ProjectDaoTest#activationCaptureIsIdempotentAndIgnoresMissingProjects`, `#activationAndItsInvalidationRollbackTogether` | Tested; F28 fixed |
| 22 | Component-scoped VEX matches a component without an attributed finding | Do not create an analysis, origin or change for the missing finding | `CycloneDXVexBatchTest#componentScopedVexCannotCreateAnAnalysisForAnUnattributedFinding` | Failed before fix, passes now |
| 23 | Structural helper edge cases | Complete immutable distinct lookup keys; disabled modes execute no structural SQL; attribution filters missing/foreign rows; descendants deduplicated; ACL affects marker targets only; embedding and capture roll back together | `AssessmentStructureCaptureTest` (7 cases) | Tested |
| 24 | Batch rollback, empty input or repeated keys | Caller rollback removes analyses and capture; empty list does nothing; duplicate keys rejected before SQL | `CycloneDXVexBatchTest#callerRollbackRemovesEveryBatchEffect`, `#batchWriterIgnoresEmptyInputAndRejectsRepeatedFindingsBeforeAnySql` | Tested |

#### Bugs and code quality changes in this pass

| Finding | Evidence and fix |
|---|---|
| F28: activation could change source eligibility without capture | The four BOM upload paths previously changed `Project.active` before scheduling import; a failed import could leave targets stale. JSON activation regression cases failed before the fix. All paths now share `maybeUpdateProjectActive`; `ProjectDao.updateActive` locks the project and row, updates the flag/timestamp and records `PROJECT_UPDATED` atomically. JDO is refreshed after the native handle is released. |
| VEX could write an analysis for a nonexistent finding | The component-scoped path resolved a vulnerability globally and matched component identity without checking attribution. The new negative test failed before the fix. Matching is now restricted to the project's currently vulnerable components for that vulnerability. |
| F15: one authored-write round trip sequence per VEX finding | `AnalysisWriter.writeAll` loads/locks existing analyses in bulk, plans all changes before mutations, and batches analyses, comments, origins, capture and notifications. The importer bounds batches at 250, deduplicates overlapping affects within an entry and flushes before repeated findings across entries. Ordered audit comments and decision-version increments are preserved. |
| Repeated conversion, cache invalidation and lookup-key handling | Normalize one request per VEX vulnerability; use the last response directly. Share targeted invalidation through `AnalysisCache` instead of duplicating it in the legacy adapter and importer. Lookup keys are now complete, ordered, distinct and immutable. No new `QueryManager` API was added. |

The writer preserves the existing pure mutation planner and ownership rules. The caller owns the
transaction; VEX locks the project before lookups and joins the caller's transaction. Batch locking
uses canonical project UUID order. SQL uses explicit columns and preserves exact decimal scores.
JDO fields are resolved before lending the connection to native SQL, and invalidation is scoped to
touched analyses/comments. No migration change was needed.

#### Validation and coverage

The 309-test result below is historical validation at `c0e195d38`. The newer cross-step audit
above has 400 passing selected tests; the measured coverage table below is refreshed from that audit.

- **309 distinct selected tests passed across 18 classes**, with zero failures, errors or skips:
  a 307-test broad run, followed by the seven-test batch suite with two additional regressions.
  Suites cover VEX, structural helpers, analysis API/planner/authorship/locking, BOM uploads/import,
  policy writers, project/component hooks, retention, team/access mappings and ACL configuration.
- `make format-java AGENT=1`, `git diff --check` and `make build AGENT=1` passed, including the
  Java compiler/Error Prone checks. The full repository test suite was not run.
- JaCoCo data was reset before the broad run and then augmented by the final batch run. No coverage
  exclusions or weakened assertions were introduced. The statement-count test compares two and four
  distinct findings within one batch; it checks executed JDBI statements and resulting decisions,
  comments, origins and changes. It is not an end-to-end latency benchmark and does not count all
  JDO identity lookups.

| Measured Java scope | Lines | Branches |
|---|---:|---:|
| `AssessmentStructureCapture.java`, including nested classes | 63/63 (100%) | 16/16 (100%) |
| `AnalysisWriter.java`, including nested classes | 233/233 (100%) | 44/44 (100%) |
| `ProjectDao.updateActive` method | 18/18 (100%) | 4/4 (100%) |
| `BomResource.maybeUpdateProjectActive` method | 8/8 (100%) | 4/4 (100%) |
| `CycloneDXVexImporter.java`, whole file | 152/167 (91.0%) | 98/116 (84.5%) |
| `AnalysisCache.java`, whole file | 17/17 (100.0%) | 12/12 (100.0%) |

Coverage is **not perfect for all Step 3 files**. Remaining gaps include VEX parser/skip
branches and methods outside the selected hook scenarios in the
large query managers, resource classes and workflow classes. Concurrent lifecycle interleavings
and every database failure have not been exhaustively tested. Java coverage counters do not measure
SQL predicate coverage or prove bug absence. Whole-file counts for all measured scope files and
per-suite results are saved in `/workspace/artifacts/step3-coverage.json` and
`/workspace/artifacts/step3-tests.json`; the JaCoCo report is in
`apiserver/target/site/jacoco/`.

#### Reviewed files

- [x] `apiserver/src/main/java/org/dependencytrack/parser/cyclonedx/CycloneDXVexImporter.java`
- [x] `apiserver/src/main/java/org/dependencytrack/vulnanalysis/AnalysisDao.java`
- [x] `apiserver/src/main/java/org/dependencytrack/vulnanalysis/AnalysisReconciler.java`
- [x] `apiserver/src/main/java/org/dependencytrack/vulnanalysis/ReconcileVulnAnalysisResultsActivity.java`
- [x] `apiserver/src/main/java/org/dependencytrack/policy/vulnerability/VulnerabilityPolicyDao.java`
- [x] `apiserver/src/main/java/org/dependencytrack/tasks/ImportBomActivity.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentStructureCapture.java`
- [x] `apiserver/src/main/java/org/dependencytrack/persistence/ProjectQueryManager.java`
- [x] `apiserver/src/main/java/org/dependencytrack/persistence/ComponentQueryManager.java`
- [x] `apiserver/src/main/java/org/dependencytrack/persistence/jdbi/ProjectDao.java`
- [x] `apiserver/src/main/java/org/dependencytrack/persistence/jdbi/ComponentDao.java`
- [x] `apiserver/src/main/java/org/dependencytrack/resources/v1/TeamResource.java`
- [x] `apiserver/src/main/java/org/dependencytrack/resources/v1/AccessControlResource.java`
- [x] `apiserver/src/main/java/org/dependencytrack/resources/v1/ConfigPropertyResource.java`
- [x] `migration/src/main/resources/org/dependencytrack/migration/R__clone_project.sql`

Additional production files changed to complete Step 3:

- [x] `apiserver/src/main/java/org/dependencytrack/analysis/AnalysisWriter.java`
- [x] `apiserver/src/main/java/org/dependencytrack/persistence/AnalysisCache.java`
- [x] `apiserver/src/main/java/org/dependencytrack/persistence/AnalysisQueryManager.java` (shared invalidation)
- [x] `apiserver/src/main/java/org/dependencytrack/resources/v1/BomResource.java`

Regression tests added or extended (additional cross-step tests are listed in the audit above):

- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentStructureCaptureTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/parser/cyclonedx/CycloneDXVexBatchTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/resources/v1/BomResourceTest.java`
- [x] `apiserver/src/test/java/org/dependencytrack/persistence/jdbi/ProjectDaoTest.java`

### 4. Relay to Dex (outbox)

#### How it works

**What it does.** A scheduled background thread submits due outbox rows to Dex in batches. Dispatch
keeps the rows; expansion deletes each row only after its business transaction finishes. A crash
between Dex accepting a run and recording the dispatch attempt is recoverable by replay.

```mermaid
flowchart TD
    start["AssessmentSyncInitializer<br/>servlet startup after Dex"] --> loop
    loop["poll interval or failure backoff"] --> mode{"mode"}
    mode -- "OFF, CAPTURE" --> idle["skip cycle"]
    mode -- WITHDRAW --> work6["step 6: refresh work only"]
    mode -- ACTIVE --> lock{"transaction-scoped cluster lock"}
    lock -- held --> work6
    lock -- acquired --> poll["pollDue(batch-size)<br/>FOR UPDATE SKIP LOCKED"]
    poll --> create["Dex createRuns(batch)<br/>instance/concurrency key = assessment-expand:OUTBOX_ID"]
    create --> attempt["recordDispatchAttempts(batch)<br/>next dispatch = now + backoff"]
    attempt --> work6
    idle --> loop
    work6 --> loop
    loop -. shutdown .-> stop["cancel delayed polls<br/>interrupt active cycle and wait for termination"]
```

- **At most one active expand run per row.** Dex deduplicates active runs using the workflow instance
  ID; the concurrency key is the same value. A terminally failed run may be replaced while its outbox
  row remains. This is not a claim that only one run is ever created for a row.
- **Retry and backoff.** Both new submissions and already-active rows receive bounded exponential
  backoff (factor 1.5 with jitter). A failing cycle also backs off. A rejected Dex submission is a
  retryable cycle failure; rejection of the next scheduler task during shutdown is handled separately.
- **Transactions.** Each outbox/work scan holds the cluster advisory lock in its own application
  database transaction. Dex accepts runs in its own transaction. Recording dispatch attempts remains
  in the scan transaction; acceptance is not acknowledgement. `submit` shares the response mapping,
  next-dispatch calculation and batch bookkeeping between outbox and target work.
- **Shutdown and metrics.** Closing publishes the stopped state, cancels queued delays, interrupts an
  active cycle and waits for its termination. Interrupted cycles record matching `SKIPPED` counter and
  latency observations; an interrupted runtime failure is not classified as `FAILED`.

Status: Step 4 code/architecture reviewed and fixes committed/pushed in `03e8798c7`
(`Fix assessment relay shutdown and submission retries`), signed off as Nihad Uddin
`<nihad.uddin@rohde-schwarz.com>`. F31/F32 remain fixed; F19 was already fixed and its old
schema-version behavior/test entry below has been removed. New findings F43–F45 are fixed in this pass.

#### Findings and fixes

| Finding | Impact | Fix and evidence |
|---|---|---|
| F43: shutdown waited for a delayed poll/backoff | `ScheduledExecutorService.close()` allowed existing delayed tasks to run. A queued 60-second poll made close exceed the one-second regression deadline; the normal maximum retry delay could similarly hold up application shutdown. | Publish the stopped state through a volatile field, call `shutdownNow()` to cancel delays and interrupt active work, then wait with `close()`. Both queued-delay and active-submission shutdown regressions pass. The delayed-poll test failed before the fix. |
| F44: rejected workflow submission stopped polling permanently | A catch for `RejectedExecutionException` covered both `executeCycle` and scheduling. A transient rejection from Dex was treated as executor shutdown, so no retry was scheduled. | Catch scheduler rejection only in `scheduleNext`; a rejected submission follows the normal failure/backoff path. The regression failed before the fix. Two cases now pass: rejection before acceptance and rejection after Dex has committed the run; replay leaves one active run. |
| F45: interrupted-cycle metrics disagreed | Checked interruption stopped the latency timer without incrementing the cycle counter; an interrupted runtime exception was recorded as failure. | Use the same `recordCycle(SKIPPED, sample)` path and classify runtime cancellation from the interrupt flag. Tests assert the skipped counter/timer and absence of a failed-cycle counter during interrupted submission. |
| Duplicate dispatch bookkeeping | Outbox and target-work paths repeated the same response-ID classification, backoff map and attempt update loop. | Share `submit`, retaining typed row keys and caller-owned transaction boundaries. Mixed created/active results, outbox backoff, target backoff/reset, batching, replay and rollback regressions pass. |
| Stale review claims | The prior status still called F19 open and listed removed/nonexistent tests. | Replace the matrix with current test names and measured evidence. A checked file means its stated scope was reviewed, not that every method has perfect coverage. |

#### Behaviour matrix

Tests are in `AssessmentSyncRelayTest` unless a different class is named.

| # | Behaviour | Expected | Tests | Status |
|---|---|---|---|---|
| 1 | Dispatch a due outbox row twice | One active expand run; row remains; attempts advance | `duplicateDispatchDoesNotCreateASecondActiveRun`, `activeInstanceConflictDoesNotDeleteTheRow` | Tested |
| 2 | Bookkeeping fails after Dex accepts the run | Scan transaction rolls back; replay creates no second active run | `bookkeepingFailureLeavesTheRowAndReplayIsHarmless` | Tested |
| 3 | Expand run fails terminally | Retained row can create a replacement run after backoff; successful expansion deletes it | `terminalWorkflowFailureLeavesTheRowForRetryAfterBackoff` | Tested |
| 4 | Mode `WITHDRAW` | Leave outbox/reconciliation-only rows pending; dispatch refresh work | `withdrawalDispatchesOnlyTargetsWithARefreshPending` | Tested |
| 5 | Modes `OFF` and `CAPTURE` | Dispatch neither scope; keep rows pending | `captureAndOffDispatchNothing` | Tested |
| 6 | More due rows than batch size | Submit at most one batch, leaving later rows untouched | `batchSizeIsHonored` | Tested |
| 7 | Due/finished target work | Keep due rows until reconciliation; dispatch refresh-only work; ignore completed work | `dueWorkRowCreatesOneRunAndStaysPending`, `workWithOnlyARefreshPendingIsDispatched`, `finishedWorkIsNotDispatched`, `redispatchingABusyTargetCreatesNoSecondRun` | Tested (shared-helper regression scope) |
| 8 | Runs keep failing or remain busy | Increase dispatch delay for target work and outbox rows | `targetWhoseRunsKeepEndingWithoutProgressIsDispatchedLessOften`, `busyOutboxRowsUseIncreasingDispatchBackoff` | Tested |
| 9 | Target makes progress again | Reset attempts and dispatch promptly | `progressResetsTheDispatchDelayOfATarget` | Tested |
| 10 | Shutdown while idle/delayed/active | Stop further polls; cancel queued delay; interrupt active submission and do not retry it | `shutdownStopsFurtherPolls`, `shutdownDoesNotWaitForTheNextDelayedPoll`, `shutdownInterruptsAnActiveSubmissionAndDoesNotRetryIt` | Tested; F43 fixed |
| 11 | Dex rejects a submission before or after acceptance | Scheduler retries; accepted run is deduplicated on replay | `rejectedWorkflowSubmissionIsRetriedByTheScheduler` (2 cases) | Tested; pre-fix failure reproduced, F44 fixed |
| 12 | Another relay holds the cluster lock | Skip both scopes without changing attempts or creating runs | `anotherRelayHoldingTheClusterLockSkipsBothScopesWithoutBookkeeping` | Tested |
| 13 | Batch contains new and already-active runs | Retain both rows and count each outcome once, with bounded metric labels | `mixedCreatedAndActiveOutboxBatchKeepsBothRowsAndCountsEachOutcome`, `batchSizeIsHonored` | Tested |
| 14 | Interrupted cycle | Throw checked interruption or preserve runtime interrupt flag; record cancellation as skipped | `interruptionSkipsTheCycleAndRecordsMatchingCounterAndTimer`, active-submission shutdown case | Tested; F45 fixed |
| 15 | Lifecycle/setup | Start scheduled polling after Dex is available; fail early for invalid settings/missing Dex; harmless pre-start destruction; reject duplicate start | `AssessmentSyncInitializerTest` (4), `startingTwiceIsRejectedAndClosingTwiceIsHarmless` | Tested |
| 16 | Settings | Read every setting/all four modes; reject zero/negative values with the right key; enforce max-backoff bound; accept equality | `AssessmentSyncSettingsTest` (16) | Tested |

#### Validation and measured coverage

**100 selected tests passed in one combined run**, across 11 classes, with no failures, errors or skips.

| Suite | Cases |
|---|---:|
| `AssessmentSyncRelayTest` | 23 |
| `AssessmentSyncSettingsTest` | 16 |
| `AssessmentSyncInitializerTest` | 4 |
| `DexEngineInitializerTest` | 1 |
| `AssessmentSyncOutboxDaoTest` | 8 |
| `AssessmentSyncWorkDaoTest` | 8 |
| `ExpandAssessmentChangesWorkflowTest` | 14 |
| `AssessmentSyncArgumentsTest` | 5 |
| `AssessmentSyncMetricsTest` | 3 |
| `AssessmentSyncModeTest` | 11 |
| `AssessmentChangeRecorderTest` | 7 |

`make format-java AGENT=1`, `git diff --check` and `make build AGENT=1` passed, including compilation
with Error Prone. Build caching was disabled for the final build. Only Java files changed, so no
proto/migration change or associated lint was needed. The full repository test suite was not run.

JaCoCo execution data was reset before the combined run. No coverage exclusions or current class
removals were used. File counters include nested classes; exception-handler paths are not all
represented in JaCoCo's Java branch denominator.

| Measured scope | Lines | Branches |
|---|---:|---:|
| `AssessmentSyncInitializer.java` | 16/16 (100%) | 2/2 (100%) |
| `AssessmentSyncSettings.java` | 24/24 (100%) | 4/4 (100%) |
| `AssessmentSyncRelay.java` | 166/172 (96.5%) | 40/40 (100%) |
| Relay `dispatchOutbox`, `dispatchWork`, `submit`, response classification and backoff calculation, including their lambdas | 100% | 100% |
| `AssessmentSyncOutboxDao.java` (whole file; additional Step 2/5 methods included) | 112/116 (96.6%) | 13/14 (92.9%) |
| `DexEngineInitializer.java` (whole file; other subsystem configuration included) | 324/337 (96.1%) | 24/34 (70.6%) |
| `Application.java` (whole application bootstrap) | 0/153 | 0/20 |

**Coverage is not perfect for the full Step 4 file set.** The relay's six uncovered lines are the
uncaught-thread logger, the scheduler's checked-interruption catch and the rejection handler for
scheduling after shutdown. Two of those lines are new `scheduleNext` exception handling; changed-line
coverage is 25/27 and branches on changed lines are 8/8. Shutdown and cancellation behavior are
covered by real executor tests; these remaining paths were not forced using private-method calls
or assertions that merely mirror the implementation. The full Jetty bootstrap/listener ordering was
inspected in source and compiled, not executed end to end. Dex startup is tested directly; its
unrelated error/configuration paths remain partially covered. The outbox's JSON exception handlers
and empty dispatch-attempt batch remain outside this run's coverage. Java coverage does not prove
all SQL conditions, concurrency interleavings or external service failures are correct.

#### Per-file review evidence

| Step 4 file | Verified scope | Limit |
|---|---|---|
| `assessmentsync/AssessmentSyncInitializer.java` | Real scheduled OFF-mode polling and metrics binding with a mock servlet/Dex boundary; invalid settings, missing Dex and destruction | No full servlet container boot |
| `Application.java` | Inspected listener order: Dex initializer before assessment initializer; full build compiles the wiring | Whole bootstrap not executed |
| `assessmentsync/AssessmentSyncSettings.java` | All setting reads, supported modes, six bounds, equality and positive-int helper | Java coverage 100%; extreme operational values are not exhaustively enumerated |
| `assessmentsync/AssessmentSyncRelay.java` | Real PostgreSQL/Dex replay, terminal retry, batching, lock contention, scheduler recovery, shutdown and metrics | Six exception/logger lines listed above |
| `dex/DexEngineInitializer.java` | Startup integration executes workflow/activity registration and starts a real engine; relay/workflow integration tests exercise payloads and dispatch separately | Startup test asserts engine availability; not every registration is individually mutation-checked |
| `common/ConfigKeys.java` | Settings/lifecycle tests resolve the assessment-sync keys | Compile-time constants have no executable Java coverage counter |
| `main/resources/application.properties` | Inspected defaults/descriptions against setting reads and runtime modes; lifecycle/Dex tests load defaults | Configuration text has no Java line counter |
| `proto/.../argument_assessment_sync.proto` | Identifier-only arguments used through real Dex workflow serialization | Reviewed, unchanged; other messages belong to later steps |
| `proto/.../result_assessment_sync.proto` | Expansion result consumed by workflow integration tests | Reviewed, unchanged; later-step result messages not exhaustively audited here |
| `assessmentsync/AssessmentSyncOutboxDao.java` (`pollDue`, dispatch attempts) | Due-row locks, delayed/lower-ID commit, batch attempt bookkeeping, deletion survival and rollback/replay | Shared DAO exception handling limits listed above |

Production Java paths above are relative to `apiserver/src/main/java/org/dependencytrack/` unless
otherwise identified. Evidence is saved in `/workspace/artifacts/step4-review/audit.json`, with fresh
JaCoCo XML and the matching Surefire reports. The repeatable combined selection is in
`/workspace/artifacts/step4-review/validate.sh`.

- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncInitializer.java`
- [x] `apiserver/src/main/java/org/dependencytrack/Application.java` (listener order inspected; whole bootstrap not run)
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncSettings.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncRelay.java` (outbox plus shared scheduling/bookkeeping)
- [x] `apiserver/src/main/java/org/dependencytrack/dex/DexEngineInitializer.java` (assessment registration/startup scope)
- [x] `apiserver/src/main/java/org/dependencytrack/common/ConfigKeys.java`
- [x] `apiserver/src/main/resources/application.properties` (assessment defaults/descriptions)
- [x] `proto/src/main/proto/org/dependencytrack/internal/workflow/v1/argument_assessment_sync.proto` (Step 4 scope)
- [x] `proto/src/main/proto/org/dependencytrack/internal/workflow/v1/result_assessment_sync.proto` (Step 4 scope)
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncOutboxDao.java` (`pollDue` and attempt bookkeeping)
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncRelayTest.java` (23 passing cases)
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncSettingsTest.java` (16 passing cases)
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncInitializerTest.java` (4 passing cases)

### 5. Expand

#### How it works

**What it does.** Expansion turns one outbox row into durable work for each affected target. It pages
in PostgreSQL UUID order. Each page's requests and its cursor update or final deletion share one
transaction, so a retry resumes without losing a page or committing half of it.

```mermaid
sequenceDiagram
    participant W as ExpandAssessmentChangesWorkflow
    participant A as ExpandAssessmentChangesActivity
    participant F as AssessmentSyncFanoutDao
    participant K as AssessmentSyncWorkDao
    loop until complete (continue-as-new after max-batches)
        W->>A: expand(outboxId)
        A->>A: lock outbox row (gone -> alreadyCompleted)
        alt PROJECT scope
            A->>F: pageProjectTargets(cursor, batch + 1)
            A->>K: requestFull(page)
        else FINDING scope
            A->>F: pageFindingTargets(cursor, batch + 1, reconcile + 1)
            A->>A: classify at most one page into full/finding requests
            A->>K: requestWork(full targets, finding keys)
        end
        K->>K: one ordered work-row upsert<br/>allocate target revisions and store keys
        alt more targets
            A->>A: save FANOUT_CURSOR = last page target
        else last page
            A->>A: delete outbox row
        end
        A-->>W: hasMore, targetsRequested, alreadyCompleted
    end
```

A project change targets the changed project itself only if it has an embedding or inherited rows;
projects whose markers resolve to it; projects with markers matching old/new lookup keys; and targets
holding its copied provenance. A finding change narrows this to the exact copied source finding and
members with the vulnerability. Canonical component matching remains the reconciliation worker's job.
An own finding is eligible when it is on an embedded member or is inherited; a marker alone is not a
member. Discovery paths are deduplicated before paging/counting.

A target with **more than** `reconcile.batch-size` finding keys gets a full pass; equality keeps targeted
work. The activity fetches one extra target/key to decide these boundaries. Both configured sizes
must therefore leave room for `+1` in an integer.

`requestWork` validates and snapshots the inputs before writing. It deduplicates targets/keys and
allocates one revision per target in a single ordered SQL statement, regardless of whether a target
needs full or finding work. Full requests take precedence if the same target appears in both inputs.
`requestFull(Collection)` and `requestFindings(Map)` delegate to it. Finding keys receive their own
target's new revision; an active pass/cursor is preserved, and completing an older pass cannot delete
newer keys. Existing keys are retained until their pass is acknowledged.

Status: Step 5 code and architecture reviewed, fixed, committed and pushed in `792030291`
(`Order assessment expansion requests and validate batches before writing`), signed off as
Nihad Uddin `<nihad.uddin@rohde-schwarz.com>`. F33's own-target restriction remains in place;
new findings F46–F48 are fixed in this pass. Checkboxes mean reviewed scope; measured test coverage
and remaining limits are listed below.

#### Findings and fixes

| Finding | Impact | Fix and evidence |
|---|---|---|
| F46: mixed pages acquired target locks in inconsistent order | The activity requested all full-pass targets and then all finding-only targets. Each DAO call sorted its own rows, but two pages classifying the same targets differently could lock A/B in opposite orders. | A concurrent PostgreSQL regression failed before the fix with `ERROR: deadlock detected`. `requestWork` now upserts the entire page in one UUID order. The same test passes; both events commit, both cursors finish and each target advances exactly twice. |
| F47: invalid finding input could commit a partial request | The single-target `requestFindings` allocated a revision before checking for a null key. If a caller caught the validation error inside its transaction, it committed a request with no supplied keys. | The regression failed before the fix: a work row at revision 1 remained. Deduplicate/validate before SQL; mixed batches validate every target/key before any mutation. Tests catch the errors and commit, then assert that no row was created. |
| F48: lookahead addition could overflow | Positive `Integer.MAX_VALUE` fanout/reconcile sizes were accepted, but adding one made the SQL fetch bound negative. | Reject those values in the activity constructor before database work, retaining the existing non-positive guards. Boundary tests cover both fields, invalid/valid bounds, interruption and malformed arguments. |
| Duplicate bulk work-upsert logic | Full and finding batch requests duplicated revision/time allocation SQL and encouraged two lock phases in one expansion page. | Consolidate bulk requests in `requestWork`. A mixed batch executes one measured JDBI statement; full precedence, duplicate keys, target-specific revisions, active-pass preservation and rollback have outcome assertions. This is not a portfolio latency benchmark. |
| Redundant key-to-itself map and weak assertions | Deduplication stored each immutable key as both map key and value. The continuation test checked completion without asserting a new generation. | Use an insertion-ordered set, preserve behavior, and assert the real Dex continuation generation. Correct the old marker/member test name in this review. |

#### Behaviour matrix

Tests are in `ExpandAssessmentChangesWorkflowTest` unless a class is specified. Historical
"mutation-checked" labels from the prior review are not claims that this pass ran a mutation-testing tool.

| # | Behaviour | Expected | Tests | Status |
|---|---|---|---|---|
| 1 | More project targets than one page | Resume after the last page UUID; a later target before the cursor waits for another change | `fanoutCursorResumesAndIgnoresATargetBehindTheCursor` | Tested |
| 2 | Last project page | Delete outbox row and retain target work | `lastPageDeletesTheOutboxRowAndLeavesTargetWorkPending` | Tested |
| 3 | Source project deleted | Retained copied provenance still identifies targets for full work | `deletedSourceProjectStillEnqueuesContributionTargets` | Tested |
| 4 | Source renamed/version changed | Match markers under both old/new lookup keys and existing source resolution; exclude unrelated markers | `oldAndNewLookupKeysBothMatchMarkers` | Tested |
| 5 | Finding-key count exceeds or equals threshold | More keys -> full pass; equality -> targeted work | `findingOverTheReconcileBatchRequestsAFullPass`, `findingPaginationKeepsTheThresholdBoundaryAndDeduplicatesDiscoveryPaths` | Tested |
| 6 | Finding change with copied/embedded targets | Queue exact copied findings and members with that vulnerability; exclude unrelated components | `copiedFindingAndEmbeddingMemberAreEnqueued`, `embeddedMemberWithoutTheChangedFindingIsNotEnqueued` | Tested |
| 7 | Finding-scope targets span pages | Keep mixed full/finding requests on their page, advance to its last UUID and leave the lookahead target untouched | `findingPaginationKeepsTheThresholdBoundaryAndDeduplicatesDiscoveryPaths` | Tested |
| 8 | Work appears through multiple discovery paths | Deduplicate finding keys; do not cross the full-pass threshold artificially | Same threshold/pagination test | Tested |
| 9 | Changed project has no embedding/inherited rows | No work for itself | `projectChangeOfAProjectThatEmbedsNothingRequestsNoWorkForIt`, `ownFindingOutsideAnyEmbeddingRequestsNoWorkForTheProject` | Tested; F33 retained |
| 10 | Changed project embeds a source or holds inherited rows | Request a full pass for itself | `projectChangeOfAnEmbeddingProjectRequestsAFullPassForIt`, `projectChangeOfAProjectWithInheritedRowsRequestsAFullPassForIt` | Tested |
| 11 | Own finding on a member, marker alone or inherited row | Member/inherited row gets work; marker alone does not | `ownFindingOnAMemberRequestsWorkAndOneOnTheMarkerDoesNot`, `ownInheritedFindingRequestsWorkForTheProject` | Tested |
| 12 | More pages than `max-batches` | Continue-as-new, retain argument/cursor and finish later pages | `continueAsNewFinishesTargetsBeyondTheBatchLimit` (asserts `continued_as_new_generation = 1`) | Tested |
| 13 | Cursor update or final deletion fails | Roll back every work request on that page; retry advances exactly once | `pageRequestsRollBackWithTheirCursorUpdateOrFinalDeletion` (database fault trigger covers both operations) | Tested |
| 14 | Two mixed pages classify A/B oppositely | Serialize work rows in one global page order and commit both pages | `concurrentMixedPagesLockAllTargetsInTheSameOrder` | Failed before fix with real PostgreSQL deadlock; passes now |
| 15 | Empty project/finding page, or deleted row replay | Complete with zero targets; replay is already-completed and creates no work | `emptyPagesCompleteAndWorkflowReplayOfADeletedRowIsHarmless` (2 scopes) | Tested |
| 16 | Mixed request batch, duplicate targets/keys, overlap | One revision per target; full precedence; preserve active pass and old keys; one SQL statement | `AssessmentSyncWorkRequestTest#mixedBatchUsesOneStatementAndOneRevisionPerTargetWhilePreservingAnActivePass` | Tested |
| 17 | Newer finding revision arrives during an older pass | Old acknowledgement keeps the new keys pending | `AssessmentSyncWorkRequestTest#aNewBatchRevisionSurvivesAcknowledgementOfAnOlderPass`, existing WorkDao pass tests | Tested |
| 18 | Invalid single or mixed input is caught by caller | Commit no partial request; reject missing transaction | `AssessmentSyncWorkDaoTest#invalidFindingInputCannotLeaveACommittedRequestWhenTheCallerCatchesIt`, request suite invalid/transaction tests | Tested; single-target case failed before fix |
| 19 | Empty batches or explicit empty target keys | Empty batch performs no SQL; explicit target still allocates a revision, for both single/bulk forms | `AssessmentSyncWorkRequestTest#emptyBatchesExecuteNoSqlAndEmptyTargetKeysStillAllocateARevision` | Tested |
| 20 | Missing/invalid arguments, interruption or missing activity result | Reject before database work, propagate interruption and fail malformed activity result terminally | `ExpandAssessmentChangesValidationTest` (13), direct fanout guards (3) | Tested |

#### Validation and measured coverage

**111 distinct selected tests passed across 11 classes**, with no failures, errors or skips in the final reports: a 110-test combined run followed by the three affected suites with stronger continuation,
empty-key and missing-result assertions. This is not a claim of a single 111-test invocation.

| Suite | Cases |
|---|---:|
| `ExpandAssessmentChangesWorkflowTest` | 19 |
| `ExpandAssessmentChangesValidationTest` | 13 |
| `AssessmentSyncFanoutDaoTest` | 3 |
| `AssessmentSyncWorkDaoTest` | 9 |
| `AssessmentSyncWorkRequestTest` | 6 |
| `AssessmentSyncRelayTest` | 23 |
| `AssessmentSyncOutboxDaoTest` | 8 |
| `ReconcileProjectAssessmentsActivityTest` | 14 |
| `SynchronizeProjectAssessmentsWorkflowTest` | 8 |
| `AssessmentSyncArgumentsTest` | 5 |
| `AssessmentSyncMetricsTest` | 3 |

`make format-java AGENT=1`, `git diff --check` and `make build AGENT=1` passed, including compilation
with Error Prone. The final build used Maven build caching disabled. Only Java changed; there is no
schema/proto change requiring migration/proto lint. The full repository test suite was not run.

JaCoCo execution data was reset before the combined run and then augmented by the affected-suite
rerun. No coverage exclusions, weakened assertions or current-class removals were used.

| Measured Java scope (including nested types) | Lines | Branches |
|---|---:|---:|
| `ExpandAssessmentChangesActivity.java` | 65/65 (100%) | 30/30 (100%) |
| `AssessmentSyncFanoutDao.java` | 25/25 (100%) | No Java branches; SQL predicates are not measured |
| Work DAO `requestFull`/`requestFindings` overloads, `requestWork`, `dedupe` | 80/80 (100%) | 18/18 (100%) |
| `ExpandAssessmentChangesWorkflow.java` | 27/29 (93.1%) | 10/10 (100%) |
| `AssessmentSyncWorkDao.java`, whole file | 208/216 (96.3%) | 39/54 (72.2%) |
| Supporting `AssessmentSyncArguments.java` | 18/18 (100%) | 6/6 (100%) |

All **33/33 changed executable lines and 14/14 branches on changed lines** are covered. Coverage is
**not perfect across the whole file set**. The workflow report leaves the `continueAsNew` invocation
and following return uncovered: Dex throws `WorkflowRunContinuedAsNewError` at that boundary, so
normal return/probe execution does not occur. The integration test independently proves continuation
through its generation counter; the raw coverage counters are retained. Work DAO gaps are in later
pass/refresh/cancellation/read paths outside the Step 5 request methods. Java coverage does not measure
SQL predicate coverage or prove every concurrency interleaving correct. Discovery predicates and
ordering have real PostgreSQL outcome tests, but this pass does not claim an exhaustive database
fault matrix or a portfolio-scale timing benchmark.

#### Per-file evidence and checklist

- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/ExpandAssessmentChangesWorkflow.java`: real Dex pagination, generation-checked continuation, deleted-row replay; missing-result failure at the workflow API boundary.
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/ExpandAssessmentChangesActivity.java`: both scopes, exact/over threshold, lookahead, cursor/deletion rollback, interruption, bounds/arguments and concurrent pages.
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncFanoutDao.java`: project/finding discovery, old/new lookup keys, retained provenance after deletion, member/marker restrictions, deduplication and page order; direct transaction/input guards.
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncWorkDao.java`: `requestFull`, `requestFindings`, `requestWork`, and key deduplication; revisions, active-pass preservation, overlap/full precedence, rollback, invalid input and one-statement batching.
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/AssessmentSyncArguments.java` (supporting validation/recorded max-batches read; unchanged).
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/workflow/ExpandAssessmentChangesWorkflowTest.java` (19 passing cases).
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/workflow/ExpandAssessmentChangesValidationTest.java` (13 passing cases).
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncFanoutDaoTest.java` (3 passing cases).
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncWorkDaoTest.java` (9 passing cases).
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncWorkRequestTest.java` (6 passing cases).

Raw per-file/method counters, changed-line counters and per-suite results are saved in
`/workspace/artifacts/step5-review/audit.json`, with matching JaCoCo XML/Surefire reports and a
repeatable combined selection in `/workspace/artifacts/step5-review/validate.sh`.

### 6. Relay to Dex (work)

#### How it works

**What it does.** The relay's second scan submits one synchronize request per due target with unfinished
reconciliation or refresh. Outbox and work scans use separate transactions. An ordinary outbox runtime
failure is retained for reporting, while the independent work scan is still attempted. Interruption
between scopes stops the cycle immediately. If both scans fail, the first error is rethrown with a
different second error suppressed; the cycle remains failed and uses the existing retry backoff.

```mermaid
flowchart TD
    mode{"mode"} -- "OFF, CAPTURE" --> skip["no dispatch"]
    mode -- ACTIVE --> outbox["attempt outbox scan<br/>retain recoverable failure"]
    outbox --> interrupt{"interrupted?"}
    interrupt -- yes --> cancel["cancel cycle"]
    interrupt -- no --> lock["try cluster lock for work transaction"]
    mode -- WITHDRAW --> lock
    lock --> poll["pollDue(batch-size, includeReconciliation)"]
    poll --> eligible{"due and unfinished?"}
    eligible -- "ACTIVE: reconciliation or refresh" --> run["Dex createRuns(batch)<br/>assessment-sync:TARGET_UUID"]
    eligible -- "WITHDRAW: refresh only" --> run
    run --> attempts["recordDispatchAttempts(batch)<br/>retain work and revision counters"]
    attempts --> outcome["report cycle outcome<br/>rethrow retained failures after both scopes"]
```

A work row is unfinished when `COMPLETED_REVISION < REQUESTED_REVISION` or
`REFRESH_COMPLETED < REFRESH_REQUESTED`. `pollDue` orders by next-dispatch time and then target UUID,
limits the batch and uses `FOR UPDATE SKIP LOCKED`. Future, fully completed and currently locked rows
are not claimed. `WITHDRAW` polls only refresh-pending rows; `OFF` and `CAPTURE` dispatch neither scope.

The workflow instance ID and concurrency key are both `assessment-sync:TARGET_UUID`, so a replay of
an active run creates no second active run. A terminally ended run can be replaced while work remains.
Dex acceptance does not acknowledge work: reconciliation/refresh advance their completed counters.
Bookkeeping uses one batch SQL statement and is rolled back if it fails after Dex accepts the runs.
Replay then finds the accepted active run and safely records another attempt.

Pass progress, refresh progress and cancellation reset the attempt count. Advancing a valid active
pass now also makes remaining work due by shortening an obsolete future deadline. A mismatched pass
revision leaves both attempts and deadline unchanged. `scheduleDispatch` changes only the deadline,
without counting an attempt or completing work. Dispatch-batch keys/timestamps are validated and
paired in one input pass before SQL, preventing partial updates from an invalid target entry.

Status: Step 6 reviewed, fixed, committed and pushed in `8d922f655`
(`Keep assessment work dispatch independent and reset stale backoff`), signed off as
Nihad Uddin `<nihad.uddin@rohde-schwarz.com>`. F31/F34 remain fixed. New findings F49–F51 are fixed
in this pass. The old "not ACTIVE means no dispatch" row was incorrect for withdrawal and is replaced
with the actual mode behavior below.

#### Findings and fixes

| Finding | Impact | Fix and evidence |
|---|---|---|
| F49: outbox failures starved existing work | `dispatchDue` called the outbox scan first and propagated any failure before reaching `dispatchWork`. A retained bookkeeping/metadata failure could prevent every due target from being dispatched on every cycle. | The regression failed before the fix: no synchronize run was created. Retain ordinary runtime failures, attempt the independent work transaction unless interrupted, then rethrow for failed-cycle metrics/backoff. Tests cover failures before acceptance and during outbox bookkeeping, work-side bookkeeping replay, both failing scopes and repeated use of the same exception. |
| F50: pass progress retained stale dispatch backoff | `advancePass` reset attempts but left `NEXT_DISPATCH_AT` in the future. If the active run ended after making progress, remaining work still waited for its old failure delay. | The regression failed with a deadline one hour ahead after successful progress. Shorten the deadline to database time on a matching active revision. Tests verify immediate eligibility and that a stale revision changes neither deadline nor attempts. |
| F51: invalid dispatch target could be silently ignored while valid entries changed | A null UUID in the batch arrays matched no work row; other entries were still updated. The non-null target contract was not validated before SQL. | The regression expected rejection and failed before the fix. Validate the map, every UUID and timestamp before SQL; build the parallel arrays together in one pass. A caller can catch the validation error and commit without changing a valid target. |
| Coverage and consistency gaps | Existing replay/batch-limit assertions focused on outbox dispatch; direct work-poll/scheduling contracts were sparsely exercised. | Add work-side replay, batch limits, mixed outcome/argument correlation, both-scope cancellation, locked-row skipping, mode/due filtering, rollback and input tests. Reuse the shared positive-limit validator. No new persistence columns or exception-tracking framework were introduced. |

#### Behaviour matrix

Tests are in `AssessmentSyncRelayTest` unless `Dispatch` denotes `AssessmentSyncWorkDispatchTest`.
Historical mutation-test labels from earlier reviews are not claims of mutation testing in this pass.

| # | Behaviour | Expected | Tests | Status |
|---|---|---|---|---|
| 1 | Due unfinished reconciliation | One active run per target; requested/completed revisions are not acknowledged by dispatch | `dueWorkRowCreatesOneRunAndStaysPending` | Tested |
| 2 | Refresh only | Dispatch in ACTIVE and WITHDRAW | `workWithOnlyARefreshPendingIsDispatched`, `withdrawalDispatchesOnlyTargetsWithARefreshPending`, Dispatch `pollingHonorsBothKindsOfPendingWorkModeAndFutureDeferrals` | Tested |
| 3 | Both reconciliation and refresh finished | Do not dispatch | `finishedWorkIsNotDispatched`, Dispatch mode/due matrix | Tested |
| 4 | Mode OFF/CAPTURE | No work or outbox dispatch | `captureAndOffDispatchNothing` | Tested |
| 5 | Mode WITHDRAW | Dispatch refresh-pending targets, including those with reconciliation too; leave reconciliation-only rows pending | Withdrawal test and Dispatch mode/due matrix | Tested |
| 6 | Target remains busy or runs fail without progress | Deduplicate active runs and increase attempt-based backoff | `redispatchingABusyTargetCreatesNoSecondRun`, `targetWhoseRunsKeepEndingWithoutProgressIsDispatchedLessOften` | Tested; F31 retained |
| 7 | Target makes progress | Reset attempts and obsolete delay; preserve a stale revision's existing delay/count | `progressResetsTheDispatchDelayOfATarget`, Dispatch `advancingAnActivePassMakesRemainingWorkDueAndClearsBackoff` | Tested; F50 failed before fix |
| 8 | Outbox submission/bookkeeping fails | Work transaction still creates its due runs; failed cycle/error remains observable | `failingOutboxBookkeepingDoesNotStarveDueTargetWork`, `failingOutboxSubmissionDoesNotStarveARegisteredTargetWorkflow` | Tested; starvation reproduced before fix |
| 9 | Both scopes fail | Roll back each scope's bookkeeping; retain first/second diagnostics without self-suppression | `bothScopeFailuresRemainObservableWithoutCommittingBookkeeping` (2 cases) | Tested |
| 10 | Work bookkeeping fails after Dex accepts | Work attempt update rolls back; successful outbox transaction stays committed; replay creates no duplicate active work run | `workBookkeepingFailureRollsBackTheBatchAndReplayKeepsOneActiveRun` | Tested |
| 11 | More work targets than batch size, with active/new runs mixed | Submit one bounded batch; correlate target arguments, instance/concurrency keys, attempt updates and outcome metrics | `workBatchLimitOrdersTargetsAndCorrelatesMixedResponsesAndArguments` | Tested at Dex submission boundary, forwarding to real Dex |
| 12 | Another consumer locks an eligible row | Skip it, claim other rows promptly, and make it claimable after rollback | Dispatch `pollingSkipsRowsLockedByAnotherConsumerAndRollbackReleasesThem` | Tested with two real transactions and bounded lock timeout |
| 13 | Different due times or tied times | Order by due time, then UUID; count only rows actually dispatched | Dispatch `pollingPrioritizesDueTimeThenUuidAndCountsOnlyClaimedRows` | Tested |
| 14 | Scheduled deferral or missing target | Change deadline only; preserve attempts/revisions/keys; missing rows return false/are skipped | Dispatch `dispatchBatchCorrelatesTimesCountsMissingRowsAndPreservesWorkState` | Tested |
| 15 | Bookkeeping/scheduling transaction rolls back | Keep original deadline, attempts and revision state | Dispatch `rolledBackSchedulingAndBookkeepingLeaveTheOriginalStateIntact` | Tested |
| 16 | Invalid batch, missing transaction or invalid limit | Reject before mutation; an empty valid batch performs no update | Dispatch input/transaction tests and batch-correlation test | Tested; invalid target rejected after pre-fix failure |
| 17 | Cancellation during outbox or work submission | Interrupt active operation, retain pending work, classify skipped and do not retry or dispatch the other scope after interruption | `shutdownInterruptsAnActiveSubmissionAndDoesNotRetryIt` (2 scopes), `interruptionSkipsTheCycleAndRecordsMatchingCounterAndTimer` | Tested |

#### Validation and coverage

**163 selected tests passed in one fresh combined run**, across 16 classes, with zero failures,
errors or skips. This includes work/outbox replay plus expansion, reconciliation, refresh and lifecycle
regressions because the relay/DAO methods are shared.

| Suite | Cases |
|---|---:|
| `AssessmentSyncModeTest` | 11 |
| `AssessmentSyncFanoutDaoTest` | 3 |
| `ReconcileProjectAssessmentsActivityTest` | 14 |
| `ExpandAssessmentChangesWorkflowTest` | 19 |
| `AssessmentSyncInitializerTest` | 4 |
| `AssessmentSyncWorkRequestTest` | 6 |
| `AssessmentSyncMetricsTest` | 3 |
| `AssessmentSyncSettingsTest` | 16 |
| `AssessmentRefreshWorkflowTest` | 6 |
| `ExpandAssessmentChangesValidationTest` | 13 |
| `AssessmentSyncRelayTest` | 30 |
| `AssessmentSyncWorkDaoTest` | 9 |
| `SynchronizeProjectAssessmentsWorkflowTest` | 8 |
| `AssessmentSyncOutboxDaoTest` | 8 |
| `AssessmentSyncWorkDispatchTest` | 8 |
| `AssessmentSyncArgumentsTest` | 5 |

`make format-java AGENT=1`, `git diff --check` and `make build AGENT=1` passed, including Error Prone.
The final build disabled Maven build caching. Only Java changed; no migration/proto lint was required.
The full repository test suite was not run.

JaCoCo execution data was reset before the combined run. No coverage exclusions or current-class
removals were used. Exception-handler coverage is not fully represented by Java branch counts.

| Measured Java scope, including applicable lambdas/nested types | Lines | Branches |
|---|---:|---:|
| Relay work dispatch and shared cycle/submission/bookkeeping helpers | 76/76 (100%) | 30/30 (100%) |
| Work DAO `pollDue`, `scheduleDispatch`, dispatch-attempt methods and `advancePass` | 43/43 (100%) | 10/10 (100%) |
| `AssessmentSyncRelay.java`, whole file | 181/186 (97.3%) | 45/46 (97.8%) |
| `AssessmentSyncWorkDao.java`, whole file | 214/221 (96.8%) | 42/54 (77.8%) |

All **29/29 changed executable lines and 10/10 branches on changed lines** are covered. This is
**not perfect coverage of both whole files**. Relay gaps are the uncaught-thread logger, the
closed-relay callback guard and the scheduling-after-shutdown rejection catch. Remaining DAO gaps
are in later pass/refresh/cancellation/read paths outside this Step 6 scope. Payload assertions inspect
the submitted protobuf arguments and forward the batch to a real Dex engine; they do not claim that
an unprocessed CREATED run has a materialized public history. Java counters do not measure SQL
predicate coverage or prove every concurrent interleaving correct. Locking, failure/rollback and
state-transition behavior have real PostgreSQL tests, but no exhaustive database fault matrix or
portfolio-scale performance benchmark is claimed.

#### Per-file review evidence

- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncRelay.java`: `dispatchWork`, shared `dispatchDue`/`submit` paths, mode filtering, independent failure handling, run identity/arguments, counters and cancellation.
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncWorkDao.java`: `pollDue`, `scheduleDispatch`, `recordDispatchAttempt(s)` and the progress/backoff update in `advancePass`; direct SQL outcome/locking/rollback/validation tests.
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncRelayTest.java`: 30 passing cases, including work-side scope isolation, replay, batching and two-scope cancellation.
- [x] `apiserver/src/test/java/org/dependencytrack/assessmentsync/AssessmentSyncWorkDispatchTest.java`: 8 passing cases covering the dispatch DAO contract and stale-progress regression.

Supporting synchronization/pending-work workflow call sites were inspected and their existing integration
suites passed; later reconciliation/refresh algorithms are not reclassified as fully reviewed here.
F31/F34's earlier fixes remain in place. The superseded `inactiveModesLeaveRowsPending` name was replaced
with actual current tests and the correct withdrawal behavior.

Raw method/file and changed-line counters, per-suite results, JaCoCo XML and matching Surefire reports
are in `/workspace/artifacts/step6-review/`. The repeatable combined selection is saved in
`/workspace/artifacts/step6-review/validate.sh`.

### 7. Reconcile one target

#### How it works

**What it does.** This step brings one target up to date, one batch per transaction, and remembers where it got
to.

```mermaid
sequenceDiagram
    participant W as SynchronizeProjectAssessmentsWorkflow
    participant A as ReconcileProjectAssessmentsActivity
    participant K as AssessmentSyncWorkDao
    participant S as AssessmentSynchronizer
    loop up to max-batches
        W->>A: reconcile(target)
        alt mode is not ACTIVE
            A->>K: scheduleDispatch(now + backoff) and stop
        end
        A->>A: lockProject(target)
        A->>K: beginOrResumePass
        opt new full pass
            A->>A: AssessmentEmbeddingIndexer.rebuild
        end
        A->>A: page finding keys after the cursor
        A->>S: reconcileBatch(page) (step 8)
        opt machine fields changed
            A->>K: requestRefresh
        end
        A->>K: advancePass(cursor) or completePass
        A-->>W: hasMore, refreshRevision
    end
    W->>W: await refresh child (step 9), then read pending
```

**Revisions** make the work row safe under concurrent requests:

```mermaid
flowchart LR
    req["REQUESTED_REVISION<br/>bumped by every request"] --> act["ACTIVE_REVISION<br/>captured when a pass starts"]
    act --> cur["CURSOR<br/>last finding done"]
    cur --> comp["COMPLETED_REVISION<br/>= ACTIVE when the pass ends"]
    full["FULL_REVISION<br/>last full request"] -. "FULL > COMPLETED<br/>→ full pass" .-> act
```

A pass captures the current requested revision. Requests that arrive during the pass bump the revision again, so
the row stays pending and another pass follows. `completePass` deletes only the finding keys at or below the
captured revision.

**Which findings a pass looks at:**

- A *finding pass* reads the keys stored in `ASSESSMENT_SYNC_FINDING`.
- A *full pass* uses `InheritableFindingKeys`: findings on members, which can inherit, plus findings with inherited
  rows, which may need withdrawal. Other findings do not consume a page. Markers themselves are excluded unless they are members of another embedding.

**The embedding index** (`AssessmentEmbeddingIndexer`) is rebuilt from the stored dependency graph:

```mermaid
flowchart LR
    g["components + DIRECT_DEPENDENCIES"] --> dag["AssessmentGraph"]
    dag --> reach["reachable from the project root"]
    reach --> mk{"classifier in<br/>APPLICATION, CONTAINER, DEVICE,<br/>FIRMWARE, OPERATING_SYSTEM, PLATFORM<br/>and has name + version?"}
    mk -- yes --> marker["marker"]
    marker --> members["members = descendants<br/>(marker itself excluded)"]
    marker --> res["AssessmentSourceResolver<br/>marker name + version → source"]
    members --> tbl[("ASSESSMENT_EMBEDDING<br/>ASSESSMENT_EMBEDDING_MEMBER")]
    res --> tbl
```

`AssessmentSourceResolver` accepts a source only when exactly one active, non-collection project other than the
target has that name and version. With portfolio access control on, every team that can see the target must also
be able to see the source. Ambiguity is checked before access, so a hidden duplicate never makes a match look
unique.


- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/SynchronizeProjectAssessmentsWorkflow.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/ReconcileProjectAssessmentsActivity.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncWorkDao.java`: passes and cursor
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentEmbeddingIndexer.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentGraph.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentEmbeddingDao.java`

Status: Step 7 reviewed, fixed, committed and pushed in `c6d0c6276`
(`Harden assessment reconciliation bounds and recovery tests`), signed off as
Nihad Uddin `<nihad.uddin@rohde-schwarz.com>`. F5/F6 remain fixed; new findings F52–F54 are fixed.


| # | Behaviour | Expected | Test | Status |
|---|---|---|---|---|
| 1 | Agreeing sources | One copied decision, both explanations | `agreeingSourcesCopyOneTupleAndBothExplanations` | Tested (existing) |
| 2 | Conflicting sources | Inherited row withdrawn | `conflictingSourcesWithdrawAnInheritedRow` | Tested (existing) |
| 3 | Access gate toggled | Withdrawn, then restored | `sourceAccessGateWithdrawsAndRestoresInheritance` | Tested (existing) |
| 4 | Local row, local comment, row without origin | Unchanged | `localRowStaysWhenTheSourceChanges`, `localCommentRemains`, `analysisWithoutOriginIsUnchanged` | Tested (existing) |
| 5 | Full and finding passes over several batches | Cursor advances; pass completes once | `fullPassAndFindingPassBothMoveTheCursor` | Tested (existing); also covers F5 |
| 6 | Full pass with findings outside every embedding | They cost no page | `fullPassPagesOnlyFindingsThatCanInherit` | Tested, failed first (F6) |
| 7 | Target deleted | Work acknowledged | `deletedTargetAcknowledgesWork` | Tested (existing) |
| 8 | Mode `CAPTURE` | Nothing applied, revision pending, dispatch deferred | `captureModeAppliesNothingAndLeavesTheRevisionPending` | Tested (existing) |
| 9 | Failure after the write | Whole batch rolls back | `projectionWriteRollsBackWithTheBatch` | Tested (existing), see F11 |
| 10 | Invalid batch size or backoff | Reject zero/negative sizes and lookahead overflow; accept the largest safe lookahead; reject invalid backoff/hooks | `rejectsBatchSizeWhoseLookaheadWouldOverflow`, `validatesBackoffAndFaultHookAndAcceptsLargestSafeLookahead` | Overflow test failed before the fix; bounds now pass |
| 11 | Interruption before the batch | Throw before opening a transaction | `interruptionIsObservedBeforeOpeningTheBatchTransaction` | Tested |
| 12 | No work or already completed work | Idle result and unchanged persisted work | `existingProjectWithNoWorkOrCompletedWorkIsIdle` | Tested |
| 13 | Cursor/completion bookkeeping fails after projection and refresh writes | Roll back work, projection, contributions and rebuilt index; replay succeeds | `failedCursorOrCompletionBookkeepingRollsBackProjectionRefreshAndIndex` (2 cases) | Tested using PostgreSQL triggers |
| 14 | Missing, inactive or stale pass completion | No mutation or lost pending finding | `missingCompletedAndStalePassesCannotChangePersistedWork` | Tested |
| 15 | Cancellation and rollback | Preserve everything on rollback; successful cancellation clears active state/findings and catches up both counters | `cancellationClearsActiveCursorFindingsRefreshAndBackoffAtomically` | Tested |
| 16 | Every CycloneDX classifier, missing identity, cycles, foreign/unknown/unreachable UUIDs | Index only reachable assembled units with a complete identity; exclude each marker from its own membership | `AssessmentEmbeddingIndexerTest` | Tested against persisted graphs |
| 17 | Missing index, unchanged graph, removed roots and missing project | Repair, issue no replacement DML for unchanged membership, clear stale membership on rebuild, or no-op | `repairsMissingMarkersWithoutRewritingAnUnchangedIndexAndClearsRemovedGraph` | Tested |
| 18 | Invalid replacement or duplicate members | Validate before deleting existing rows; deduplicate members once | `validatesTheEntireReplacementBeforeDeletingExistingMembership`, existing DAO replacement test | Tested |
| 19 | Mutable input graph | Snapshot nodes and child lists | `graphTakesAnImmutableSnapshotOfEdgesAndNodes` | Tested |
| 20 | Deletion, missing activity results and work arriving during refresh | Stop on deletion, fail terminally on absent results, preserve target argument on continuation, use the project analysis key for refresh | `SynchronizeProjectAssessmentsWorkflowControlTest` | Tested at workflow activity/child boundaries |
| 21 | Backlog exceeds the run limit | Complete through a real Dex continuation | `continueAsNewDrainsABacklogLargerThanMaxBatches` | Tested; persisted generation is exactly 1 |

#### Code and architecture review

The target advisory lock and work-row lock protect pass capture and progress. Projection writes, refresh
requests, index replacement and cursor/completion updates share one JDBI transaction. Requests newer
than the captured revision survive completion. The workflow uses a separate project analysis concurrency
key for refresh children, and rereads pending work before deciding whether to continue. Graph traversal
uses an iterative walk and snapshots its inputs. Unresolved markers are retained, foreign component
UUIDs are excluded, and unchanged membership avoids replacement writes.

F52 rejects a reconciliation size whose `+1` lookahead would overflow, matching the expansion bounds
introduced in Step 5. F53 removes a temporary deduplication set per marker: the final ordered member
set already deduplicates the pair; positive-ID validation still runs before any delete. F54 narrows
`catch (Exception)` to `JsonProcessingException`, so unrelated runtime defects are not relabeled as
invalid JSON. No schema, protocol or substantial architecture change was needed.

#### Validation and coverage

**344 tests across 34 assessment-sync suites passed**, with zero failures, errors or skips.
The fresh combined run covered graph/index/DAO behavior, source matching and ownership, expansion,
relay, reconciliation, refresh, maintenance and initial materialization. The complete work-DAO and
reconciliation-activity suites were rerun after strengthening two state/page assertions.
`make format-java AGENT=1`, `git diff --check` and `make build AGENT=1` passed, including Error Prone;
the full build disabled Maven build caching. The full repository test suite was not run.

JaCoCo data was reset before the combined run and updated after the assertion refinements. These are
raw Java counters including applicable lambdas/nested types; no coverage exclusions were added.

| Measured scope | Lines | Branches |
|---|---:|---:|
| `AssessmentGraph.java`, whole file | 26/26 (100.0%) | 14/14 (100.0%) |
| `AssessmentEmbeddingDao.java`, whole file | 130/134 (97.0%) | 28/34 (82.4%) |
| `AssessmentEmbeddingIndexer.java`, whole file | 113/115 (98.3%) | 58/60 (96.7%) |
| `AssessmentSyncWorkDao.java`, whole file | 219/221 (99.1%) | 49/54 (90.7%) |
| `ReconcileProjectAssessmentsActivity.java`, whole file | 68/71 (95.8%) | 42/46 (91.3%) |
| `SynchronizeProjectAssessmentsWorkflow.java`, whole file | 68/74 (91.9%) | 30/30 (100.0%) |
| `InheritableFindingKeys.java`, whole file | 12/12 (100.0%) | 6/6 (100.0%) |
| Work DAO pass/cursor-progress/cancellation methods | 49/49 | 18/20 |

Coverage is **not perfect**. Five of six changed executable lines and all eight branches on changed
lines are covered; the changed parsing catch line is unprobed. Remaining gaps are explicit:

- Workflow: six unprobed lines at/after `continueAsNew`, which transfers control by throwing Dex's
  continuation error. The real generation assertion verifies continuation; all 30 Java branches are covered.
- Activity: three invariant-failure throws and four guard outcomes (empty lookahead page, failed progress/
  completion return, missing work row after progress) were not induced under the locked transaction.
  Actual SQL failures at both progress/completion boundaries were injected and proved rollback/replay.
- Indexer: the JSON parsing catch, null component name and blank persisted dependency text. PostgreSQL's
  non-null name and JSONB columns prevent these persisted states. Valid JSON containing an invalid UUID
  is tested and rejected. All classifiers and persisted incomplete identities are exercised.
- Embedding DAO: invalid numeric IDs and blank marker-record identity validation remain uncovered.
- Work DAO: false update-count outcomes in completion/cancellation, invalid refresh acknowledgment paths
  outside this step and a half-populated cursor guard remain uncovered. All pass/cancellation lines are covered.

Java branch counters do not measure SQL predicate coverage or prove every concurrent interleaving.
The SQL outcome, locking, revision-preservation and rollback tests provide behavioral evidence; no
exhaustive database fault matrix or portfolio-scale memory/throughput benchmark is claimed. Full graph
loading and descendant traversal can still be substantial for large, heavily overlapping marker graphs.

#### Per-file review evidence

- [x] `SynchronizeProjectAssessmentsWorkflow.java`: 8 real Dex/integration cases plus 8 control-boundary
  cases; continuation, deletion, refresh identity/concurrency, missing results and refresh races.
- [x] `ReconcileProjectAssessmentsActivity.java`: 22 cases; full/finding cursor progression, ownership,
  source agreement/access, marker page exclusion, idle/deleted/inactive behavior, interruption and rollback.
- [x] `AssessmentSyncWorkDao.java` (passes/cursor): complete 11-case DAO suite plus request, dispatch,
  workflow and refresh regressions; stale completion, captured/newer revisions, resume and cancellation.
- [x] `AssessmentEmbeddingIndexer.java`: 20 direct indexer cases plus structure capture, maintenance and
  reconciliation integration; all classifiers, graph filtering, repair/no-op/clear and malformed UUID behavior.
- [x] `AssessmentGraph.java`: 11 cases; cycles, missing nodes, shared paths, roots, depth and immutable inputs.
- [x] `AssessmentEmbeddingDao.java`: 2 direct database cases plus indexer/integration suites; replacement,
  unresolved sources, duplicates, validation-before-delete, empty membership and cascade cleanup.
- [x] All seven changed/new test files were run as complete suites; raw suite counts are in the audit JSON.

Evidence: `/workspace/artifacts/step7-review/audit.json`, `jacoco.xml`, `surefire-reports/`,
`overflow-before.log` and `validate.sh`. Standalone audit: `/workspace/artifacts/TEST-AUDIT-step7.md`.


### 8. Decide and write

#### How it works

**What it does.** For one page of target findings, this step works out what each finding should show, then
writes only the rows the worker owns.

```mermaid
flowchart TD
    load["load (one batch)<br/>lock target analyses<br/>load target rows and copied trails<br/>re-resolve sources for each member<br/>load source components and analyses"] --> each
    each["for each finding"] --> active{"target attribution<br/>active?"}
    active -- no --> un1["Unavailable: FINDING_INACTIVE"]
    active -- yes --> match["AssessmentMatcher.match<br/>per source project"]
    match -- "ambiguous or conflict" --> un2["Unavailable: blocks the finding"]
    match -- "matched" --> vuln["matchVulnerability<br/>same vulnerability UUID,<br/>both attributions active"]
    match -- "missing" --> next["source doesn't vote"]
    vuln --> voters["voters"]
    voters --> cons["AssessmentConsensus.resolve"]
    un1 --> diff
    un2 --> diff
    cons --> diff["AssessmentProjectionDiff.diff"]
    diff --> write["applyWorkerWrites<br/>(ownership and version guard)"]
    write --> notify["audit-change notifications<br/>if state or suppression changed"]
```

**Component matching** (`AssessmentMatcher`). The target's PURL is used first, and a concrete CPE only when the
target has no usable versioned PURL:

```mermaid
flowchart TD
    t{"target has a<br/>versioned PURL?"}
    t -- yes --> p{"candidate has the<br/>same canonical PURL?"}
    p -- no --> ign["ignore candidate"]
    p -- yes --> h1{"hashes conflict?"}
    h1 -- yes --> conf["CONFLICT"]
    h1 -- no --> m["MATCH"]
    t -- no --> c{"same concrete CPE?<br/>(no * or - version)"}
    c -- no --> ign
    c -- yes --> h2{"candidate has a PURL,<br/>hashes conflict, or<br/>name/version/classifier differ?"}
    h2 -- yes --> conf
    h2 -- no --> m
```

Across all candidates of one source: one match is `Matched`, more than one is `AMBIGUOUS_COMPONENT`, a match plus
a conflict is `IDENTITY_CONFLICT`, and nothing is `IDENTITY_MISSING`.

**Consensus** (`AssessmentConsensus`). Only authored rows (local, policy, or legacy) that hold a real decision
vote. Neutral rows and rows that are themselves inherited don't vote, so a decision never passes along a chain.
The decision compared is the whole tuple: state, justification, response, suppression and rating overrides.
Explanation text never votes.

| Voters | Result |
|---|---|
| none | `Unavailable(NO_AUTHORED_SOURCE)` |
| all the same decision | `Agreed(decision, contributors)` |
| any difference | `Conflict(contributors)` |

**Diff** (`AssessmentProjectionDiff`). This decides what happens to the target row:

| Target owner now | Agreed | Conflict or Unavailable |
|---|---|---|
| `LOCAL`, `POLICY`, legacy | left alone (`TARGET_LOCAL`) | left alone |
| `INHERITED` | update if decision or contributors changed | → `NEUTRAL`, trail removed, reason stored |
| `NEUTRAL` | → `INHERITED` | left alone |
| no analysis yet | insert a `NEUTRAL` row, then → `INHERITED` | nothing created |

**Write** (`AssessmentProjectionDao.applyWorkerWrites`) locks the rows again and checks each one:

| Check | Outcome |
|---|---|
| analysis or origin missing | `MISSING` |
| owner is authored now | `REJECTED_OWNERSHIP` (a user won the race) |
| version differs from what was read | `REJECTED_VERSION` |
| otherwise | `APPLIED`: machine fields, origin version and copied trail, in a fixed number of statements |

The copied trail is `ASSESSMENT_SOURCE_CONTRIBUTION` (one row per agreeing source, with that source's details)
and `ASSESSMENT_SOURCE_COMMENT` (the source's comments with their original timestamps). A copied comment retains its first captured timestamp, at the schema's millisecond precision,
when the same source comment is written again. Mutable comment text/author changes still synchronize;
timestamp changes and precision differences alone do not count as drift. The target's own
`ANALYSISCOMMENT` rows are never touched.


- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSynchronizer.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSourceResolver.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentMatcher.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentConsensus.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentDecision.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentProjectionDiff.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentProjectionDao.java`: `applyWorkerWrite`, `replaceContributions`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentReason.java`

Status: Step 8 reviewed, fixed, committed and pushed in `071487dcf`
(`Fix assessment hash matching and copied comment drift`), signed off as
Nihad Uddin `<nihad.uddin@rohde-schwarz.com>`. F8/F35 remain fixed. F7 remains partly fixed:
identities are parsed/indexed once per source per batch, while full source inventory loading remains.
New findings F55–F57 are fixed in this review.

| # | Behaviour | Expected | Test | Status |
|---|---|---|---|---|
| 1 | Component and vulnerability identity rules | PURL first, concrete CPE fallback, hash and field conflicts, ambiguity | `AssessmentMatcherTest` (38) | Tested (existing, pure rules) |
| 2 | Consensus rules | Agreement, field conflicts, neutral and inherited rows don't vote, legacy rows vote | `AssessmentConsensusTest` (30) | Tested (existing, pure rules) |
| 3 | Projection diff | Authored rows protected; withdraw only inherited rows | `AssessmentProjectionDiffTest` | Tested (existing, pure rules) |
| 4 | Source row that is itself inherited | Not passed on to the target | `inheritedSourceRowIsNotPassedOn` | Tested, mutation-checked (F8) |
| 5 | Agree, conflict, ACL gate, local rows, rollback | See step 7 rows 1 to 4 and 9 | `ReconcileProjectAssessmentsActivityTest` | Tested (existing) |
| 6 | Same hexadecimal hash with different letter case | Match, including persisted BLAKE3 values; a different digest still conflicts | `hexadecimalHashCaseDoesNotChangeComponentIdentity` (14 algorithms), `equalBlakeHashesWithDifferentHexCaseInherit`, existing hash-conflict case | Failed before fix; now passes (F55) |
| 7 | Source timestamp changes or has finer precision than copied storage | Keep the first copied timestamp; mutable text still updates; later passes report zero drift and perform no rewrite/refresh | `retainedSourceCommentTimestampDoesNotCausePerpetualDrift` (2 cases) | Failed before fix; now passes (F56) |
| 8 | Copied author, comment ID, details, contribution or comment is corrupted/missing | Repair provenance without changing decision version or requesting refresh; replay becomes a no-op | `repairsCopiedTrailDriftWithoutChangingTheDecisionOrRequestingRefresh` (5 cases) | Tested on PostgreSQL |
| 9 | Final version/ownership guard is lost after machine-field update | Throw and roll back the entire batch; retry succeeds | `lossOfTheFinalVersionOrOwnershipGuardRollsBackTheWholeBatch` (2 cases) | Tested with injected PostgreSQL triggers |
| 10 | Duplicate target writes or provenance/comment identities | Reject before mutation; missing origins remain protected | `duplicateWritesAreRejectedBeforeMutationAndMissingOriginsRemainProtected`, `duplicateProvenanceAndCommentIdentitiesAreRejectedBeforeWriting` | Tested |
| 11 | Same contributor supplies contradictory tuples | Conflict; never pick a winning tuple | `contradictoryRowsForTheSameContributorCannotSelectAWinningDecision` | Tested |
| 12 | Stale details/policy reference or reordered contributors | Clean stale machine references; contributor order alone is unchanged; withdrawal does not invent a trail | New `AssessmentProjectionDiffTest` cases | Tested |
| 13 | Source identity and access gates | Exact identity, active/non-collection/non-self, all direct/inherited target teams covered by source access; ACL-off and empty-team subset rules | `AssessmentSourceResolverTest` (3 cases) | Tested on PostgreSQL; duplicate project identities are schema-prohibited |
| 14 | One source has duplicate matching components or an identity/hash conflict, another source agrees | Withdraw the existing copy and all provenance; store the specific identity reason | `anAmbiguousOrConflictingSourceBlocksAnotherAgreeingSource` (2 cases) | Tested; duplicate candidate has no assessment of its own |
| 15 | Source or target attribution becomes inactive | Withdraw with `NO_AUTHORED_SOURCE` or `FINDING_INACTIVE` | `inactiveSourceOrTargetAttributionWithdrawsAnExistingCopy` (2 cases) | Tested |
| 16 | Duplicate/reversed keys, foreign or absent inventory, absent target, empty input, missing transaction | Deduplicate once, skip foreign/absent keys, return idle results where appropriate, enforce transaction boundary | `deduplicatesFindingsAndIgnoresForeignOrMissingInventory`, `requiresATransactionAndHandlesEmptyOrMissingTargetsWithoutWriting` | Tested |
| 17 | CPE with conflicting version/classifier, repeated candidate, clean match plus hash conflict | Preserve strict identity rules and order-independent rejection | New `AssessmentMatcherTest` cases | Tested |

#### Code and architecture review

The split between identity matching, consensus, pure projection diff and persistence remains useful.
Decision records canonicalize decimal scales, so numeric equality does not depend on decimal formatting;
null and explicit zero remain distinct. Only authored, non-neutral source decisions vote. The target's
local/policy/legacy ownership is protected independently of its current machine values. Component
ambiguity and identity conflicts block the entire finding, including an otherwise agreeing source.

The synchronizer batches reads and writes on the caller's transaction. Analysis locks are ordered;
worker writes recheck ownership/version, verify returned origin guards, then replace provenance.
A lost guard now fails before copied-trail DML is attempted; the enclosing transaction rolls back all
machine/origin writes. Project advisory locking remains the caller's responsibility. Source reads are
not locked and may lag concurrent source changes, as explicitly allowed by ADR 044's asynchronous
reconciliation model. Current source eligibility is resolved again rather than trusting stored UUIDs.

F55 fixes case-sensitive comparison of hexadecimal digests; this mattered for BLAKE hashes, whose
component setters preserve letter case. F56 aligns drift comparison with the writer's existing
first-timestamp retention rule and millisecond copied storage, preventing perpetual repair loops.
F57 replaces maps from a key to itself with ordered sets for source UUIDs, contributor identities and
comment IDs. Duplicate rejection and statement batching are preserved. The final origin guard is
checked before provenance replacement. No schema/protocol or substantial architecture change was needed.

F7 remains a performance limitation: each batch loads all components of its eligible source projects,
then indexes them in memory. Filtering to components with assessments would be incorrect: an otherwise
matching duplicate without an assessment must still block inheritance, which the new integration test
verifies. This review does not claim portfolio-scale throughput or memory performance.

#### Validation and coverage

**386 tests passed across 36 assessment-sync suites in one fresh combined run**, with zero failures,
errors or skips. All seven changed/new test files ran as complete suites. The run also covers relay,
expansion, pass/cursor recovery, refresh, initial materialization, ownership and maintenance regressions.
`make format-java AGENT=1`, `git diff --check` and `make build AGENT=1` passed, including Error Prone.
The full build disabled Maven build caching. No migration/proto changed; the full repository test suite
was not run.

JaCoCo data was reset before the combined run. No coverage exclusions or current-class removals were
used. Whole-file counters below include applicable lambdas/nested types.

| Measured Java scope | Lines | Branches |
|---|---:|---:|
| `AssessmentSynchronizer.java`, whole file | 532/570 (93.3%) | 217/267 (81.3%) |
| `AssessmentSourceResolver.java`, whole file | 41/41 (100.0%) | 12/16 (75.0%) |
| `AssessmentMatcher.java`, whole file | 166/173 (96.0%) | 95/118 (80.5%) |
| `AssessmentConsensus.java`, whole file | 61/63 (96.8%) | 32/34 (94.1%) |
| `AssessmentDecision.java`, whole file | 16/16 (100.0%) | 6/6 (100.0%) |
| `AssessmentProjectionDiff.java`, whole file | 37/37 (100.0%) | 18/19 (94.7%) |
| `AssessmentProjectionDao.java`, whole file | 360/363 (99.2%) | 70/78 (89.7%) |
| `AssessmentReason.java`, whole file | 9/9 (100.0%) | n/a |
| Projection DAO guarded-write methods/helpers, summed method counters including lambdas | 209/209 | 47/48 |
| Synchronizer `trailsDiffer` | 23/24 | 18/20 |
| Matcher `hashesConflict` | 6/6 | 6/6 |

All **11/11 changed executable lines and 10/10 branches on changed lines** are covered. Coverage is
**not perfect across the eight whole files**. The raw audit lists every missed line and branch location:

- Synchronizer: the concurrent-insert reread path, rejected-write/preparation fallbacks, some drift,
  notification and trail-comparison guards, and defensive nullable identity/decision mappings remain
  unprobed. Its 38 missed lines and 50 missed Java branches are not excluded from the counters.
- Matcher: malformed PURL handling, some nullable/blank comparable fields and CPE paths, and defensive
  duplicate-candidate/index-consistency branches remain unprobed. The hash comparison helper is 100% covered.
- Source resolver: three null-column outcomes and the multiple-project-candidate outcome are unprobed;
  non-null columns and `PROJECT_NAME_VERSION_IDX` prohibit those rows in the current schema. The ambiguity
  guard is retained and still runs before the access gate; constraints were not weakened to inflate coverage.
- Consensus: empty manually constructed `Agreed`/`Conflict` result rejection remains uncovered.
- Diff: the owner-only transition branch for an otherwise equal decision remains uncovered.
- Projection DAO: invalid worker IDs/versions/authored assignments, the stale-details-only version bump,
  nullable legacy decision fields and a withdrawal binder branch remain uncovered. All guarded-write
  method lines are covered; its remaining branch is the stale-details-only bump.

Java counters do not measure SQL predicate coverage or prove every interleaving. Real PostgreSQL tests
cover the final guard, rollback/retry, source eligibility and provenance repairs; pure-rule tests cover
all structured consensus fields. No exhaustive concurrency/fault matrix is claimed.

#### Per-file review evidence

- [x] `AssessmentSynchronizer.java`: reconciliation and drift inspection, ordered target locks, source
  re-resolution, duplicate/no-assessment candidates, inactive findings, copied trails, skipped results and
  audit notification decisions; 11 direct synchronizer cases plus 25 activity/integration cases and workflows.
- [x] `AssessmentSourceResolver.java`: 3 direct database cases plus access-gate and structural integration;
  exact identity, inactive/collection/self exclusion, hierarchy-derived teams and ACL modes.
- [x] `AssessmentMatcher.java`: 38 pure-rule cases plus real BLAKE3/ambiguous/conflicting-source integrations;
  canonical PURL, CPE fallback, hash conflicts/casing, duplicate candidates and vulnerability UUID rules.
- [x] `AssessmentConsensus.java`: 30 cases covering every decision field, decimal scales, neutral/inherited
  exclusions, legacy authorship, contributor ordering/deduplication and contradictory duplicate rows.
- [x] `AssessmentDecision.java`: complete line/branch coverage through consensus, diff and persistence tests;
  score canonicalization and null/zero distinction are asserted.
- [x] `AssessmentProjectionDiff.java`: 11 cases plus integration; protected owners, stale-field cleanup,
  contributor changes/order and withdrawal, with the remaining branch disclosed above.
- [x] `AssessmentProjectionDao.java` (`applyWorkerWrite(s)`, `replaceContributions` and shared helpers): 14
  direct database/contract cases plus synchronization/maintenance tests; rich tuples, scores, mixed guarded
  results, final-guard rollback, fixed statement counts, provenance replacement and comment retention.
- [x] `AssessmentReason.java`: all enum lines covered; specific inactive/identity reasons are asserted on
  persisted origins, with existing conflict/ownership tests covering other outcomes.

| Changed/new complete test suite | Cases |
|---|---:|
| `AssessmentMatcherTest` | 38 |
| `AssessmentConsensusTest` | 30 |
| `AssessmentProjectionDiffTest` | 11 |
| `AssessmentProjectionDaoTest` | 14 |
| `AssessmentSourceResolverTest` | 3 |
| `AssessmentSynchronizerTest` | 11 |
| `ReconcileProjectAssessmentsActivityTest` | 25 |

Evidence: `/workspace/artifacts/step8-review/audit.json`, `jacoco.xml`, `surefire-reports/`,
`hash-before.log`, `timestamp-before.log`, `validation.log` and `validate.sh`.
Standalone audit: `/workspace/artifacts/TEST-AUDIT-step8.md`.


### 9. Refresh

#### How it works

**What it does.** When synchronization changes a target's decisions, this step re-runs that target's policy
evaluation and metrics for the highest revision captured in a workflow run, coalescing that run's batches.

```mermaid
sequenceDiagram
    participant A as Reconcile activity
    participant K as ASSESSMENT_SYNC_WORK
    participant W as Synchronize workflow
    participant R as RefreshSynchronizedAssessmentsWorkflow
    A->>K: requestRefresh → REFRESH_REQUESTED = n
    A-->>W: refreshRevision = n
    Note over W: keeps the highest n of all batches in this run
    W->>R: child run assessment-refresh:TARGET:n, concurrency key = project analysis key
    R->>R: EvalProjectPoliciesActivity
    R->>R: UpdateProjectMetricsActivity (takes the project's sync lock)
    R->>K: CompleteAssessmentRefreshActivity → REFRESH_COMPLETED = max(…, n)
    W->>W: ReadAssessmentSyncPendingActivity
    alt reconciliation or newer refresh pending
        W->>W: continue-as-new
    else nothing left
        W->>W: finish
    end
```

- The child shares its concurrency key with project analysis, so a refresh never runs at the same time as a
  vulnerability analysis of the same project.
- Acknowledging a refresh only moves `REFRESH_COMPLETED` up to the captured revision. A refresh requested later
  stays pending.
- In `WITHDRAW` mode the relay still dispatches refresh-only work. That keeps policies and metrics correct after
  rows are withdrawn (step 11).


- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/RefreshSynchronizedAssessmentsWorkflow.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/CompleteAssessmentRefreshActivity.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/ReadAssessmentSyncPendingActivity.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncWorkDao.java`: `requestRefresh`, `acknowledgeRefresh`
- [x] `apiserver/src/main/java/org/dependencytrack/metrics/MetricsDao.java`

Status: Step 9 reviewed, fixed, committed and pushed in `db1c79a92`
(`Harden assessment refresh cancellation and metrics ordering`), signed off as
Nihad Uddin `<nihad.uddin@rohde-schwarz.com>`. F36 remains fixed; new findings F58–F60 are fixed.
The previous "No bugs found" statement is superseded by the metrics-ordering regression below.

| # | Behaviour | Expected | Test | Status |
|---|---|---|---|---|
| 1 | Refresh child | Evaluates policies, updates metrics, then acknowledges only the captured revision | `childAcksOnlyTheCapturedRevision` | Tested (existing) |
| 2 | Two batches in one run | One refresh, for the highest revision | `oneRunAcksOnlyTheHighestRefreshAfterBothBatches` | Tested (existing) |
| 3 | Target deleted | Acknowledgement completes; no refresh child | `deletedTargetAcknowledgementCompletes`, `deletedTargetSkipsTheRefreshChild` | Tested (existing) |
| 4 | Metrics update | Requires a transaction and waits for the target's sync lock | `updateProjectMetricsOutsideATransactionThrows`, `secondMetricsUpdateWaitsForTheAssessmentSyncLock` | Tested (existing); all four production callers run in a transaction |
| 5 | Missing or malformed workflow argument | Terminal failure, no retry | `AssessmentSyncArgumentsTest` | Tested (unit, pins existing behaviour) |
| 6 | Earlier-started transaction computes a later metrics snapshot | Latest metrics reflect the later computation, with one shared project/component timestamp | `metricsReflectComputationOrderEvenWhenTransactionsStartInTheOppositeOrder` | Failed before fix: latest component count was 0 instead of 1; now passes (F58) |
| 7 | Completion or pending-read activity starts interrupted | Checked interruption before argument handling/database access | `interruptedCompletionAndPendingReadStopBeforeArgumentOrDatabaseWork` (2 entry points) | Failed before fix; now passes (F59) |
| 8 | Null target in refresh instance ID | Reject instead of rendering a `null` target key | `refreshInstanceIdRejectsAMissingTarget` | Failed before fix; now passes (F60) |
| 9 | Policy evaluation or metrics activity fails | Leave refresh pending, skip later stages; a fresh run using the same instance ID succeeds | `policyOrMetricsFailureKeepsRefreshPendingAndAFreshRunRecovers` (2 cases) | Tested with injected terminal failures and real successful policy/metrics delegates |
| 10 | Two refreshes share the project analysis key | Second run stays CREATED while the first awaits its policy activity; both finish after release | `refreshesSharingTheProjectAnalysisKeyWaitForTheActiveRefresh` | Tested on real Dex engine |
| 11 | New refresh request arrives after metrics, before acknowledgment | Old completion does not consume it; parent continues and drains revision 2 | `refreshRequestedBetweenMetricsAndAcknowledgmentIsDrainedByTheParent` | Tested with two refresh children and persisted continuation generation 1 |
| 12 | Read pending work in OFF/CAPTURE/ACTIVE/WITHDRAW | Reconciliation pending only in ACTIVE; refresh remains visible; reading never acknowledges work | `pendingFlagsRespectModeAndReadingNeverAcknowledgesWork` (4 modes) | Tested |
| 13 | Work absent or target deleted | Empty/deleted pending response; deleted target plus absent work completes idempotently; existing target with absent work reports the invariant error | New missing-work/deletion activity cases | Tested |
| 14 | Zero/old/future captured refresh revision in DAO | Monotonic completion, clamped to requested; preserve active reconciliation, cursor and finding keys; reset dispatch attempts | `capturedAcknowledgmentsAreMonotonicClampedAndPreserveActiveReconciliation` | Tested on PostgreSQL |
| 15 | Refresh request/ack transaction rolls back | Original counters and dispatch state remain | `refreshRequestsAndAcknowledgmentsRollBackWithTheirTransaction` | Tested |
| 16 | Missing transaction, negative captured revision or missing work row | Reject without creating work | `refreshDaoRequiresATransactionAndRejectsInvalidOrMissingWork` | Tested |
| 17 | Missing/malformed arguments, nonpositive revision, maximum captured revision | Terminal activity/workflow validation; stable ID supports positive BIGINT range | `AssessmentRefreshValidationTest` (10 cases) | Tested |

#### Code and architecture review

Refresh remains three ordered activities: policy evaluation, project metrics, then acknowledgment.
Each stage commits independently; the flow does not claim one transaction across all three. A policy
or metrics failure leaves the refresh counter pending. Successful replay can repeat prior stages and
acknowledge only after both finish. The workflow instance ID includes the captured revision; the child
uses the project analysis concurrency key, distinct from its parent's assessment-sync key.

Refresh acknowledgment locks the work row and monotonically advances completion, clamped to the
requested revision. Newer refresh requests and active reconciliation state survive. Pending reads do
not mutate work and suppress reconciliation-pending status for inactive modes, while retaining refresh
status. Existing/deleted target and missing-work cases have explicit tests. Both refresh activities
now check interruption before entering their database batch, consistent with `docs/INTERRUPTIBILITY.md`.
The instance ID helper now enforces its non-null target contract at runtime.

`MetricsDao.updateProjectMetrics` still requires a caller transaction and acquires the target's
assessment-sync advisory lock before calling `UPDATE_PROJECT_METRICS`. F58 fixes the supporting
repeatable SQL procedure: it previously used `NOW()`, which is the transaction start time. A transaction
that started first but computed after another committed snapshot could backdate the new metrics,
leaving latest-metrics queries to return stale values. The procedure now captures one
`clock_timestamp()` at entry, after the wrapper's lock, and derives the UTC day and all project/component
snapshot timestamps from that same value. The real two-transaction test reproduces the stale result
before the fix and verifies correct snapshot order and matching project/component timestamps afterwards.
No table/protocol or substantial architecture change was needed.

#### Validation and coverage

**426 tests passed across 40 suites in one fresh combined run**, with zero failures, errors or skips.
All four changed/new test files ran as complete suites, along with every assessment-sync suite and the
existing `MetricsDaoTest`. This includes prior relay, expansion, reconciliation, ownership, refresh,
initial-materialization and maintenance regressions plus the affected metrics SQL behavior.

`make format-java AGENT=1`, `git diff --check`, `make build AGENT=1` and migration lint passed; the full
build disabled Maven build caching and included Error Prone. Migration lint found **0 issues in 3 files**
against the default `origin/main` baseline. The initially missing reference was fetched. The pinned
Squawk image was run as the checkout owner's UID because its default UID could not read the private
checkout; the same rules, image digest and migration baseline were retained. `validate.sh` records the
reproducible command.
The full repository test suite was not run.

JaCoCo execution data was reset before the combined run; no coverage exclusions or current-class
removals were used. Relevant refresh Java scopes are **76/76 lines and 26/26 branches (100%)**:

| Measured scope | Lines | Branches |
|---|---:|---:|
| `RefreshSynchronizedAssessmentsWorkflow.java`, whole file | 21/21 | 2/2 |
| `CompleteAssessmentRefreshActivity.java`, whole file | 13/13 | 6/6 |
| `ReadAssessmentSyncPendingActivity.java`, whole file | 20/20 | 12/12 |
| Work DAO `requestRefresh` and `acknowledgeRefresh` | 17/17 | 4/4 |
| Metrics DAO `updateProjectMetrics` transaction/lock wrapper | 5/5 | 2/2 |

All **5/5 changed executable Java lines and 4/4 branches on changed lines** are covered. This does not
mean perfect coverage of the broader DAO files or SQL:

| Broader supporting whole file | Lines | Branches |
|---|---:|---:|
| `AssessmentSyncWorkDao.java` | 221/221 | 51/54 |
| `MetricsDao.java` | 28/49 | 6/14 |
| `UpdateProjectMetricsActivity.java` | 5/6 | 1/2 |

The remaining work-DAO branches are false completion/cancellation update counts and a half-populated
cursor guard outside this step. Uncovered metrics-DAO defaults concern vulnerability/global/collection
metrics, retention and identifier-validation paths outside the refresh wrapper. The supporting metrics
activity's missing-argument rejection remains uncovered; refresh validates arguments before calling it.
Every missed source line and branch location is listed in the audit JSON.

JaCoCo measures Java bytecode, not the procedure or SQL predicates. The SQL timestamp fix is validated
by the real database ordering regression and the complete metrics suites, including changed/unchanged
snapshots, daily rows, migrated nullable data, aliases and component/project parity. Lock waiting is
observed using PostgreSQL locks. New workflow tests verify two refreshes sharing the exact analysis
key; they do not launch a full vulnerability analysis alongside refresh. No exhaustive failure/interleaving
matrix, clock-adjustment guarantee or portfolio-scale performance benchmark is claimed.

#### Per-file review evidence

- [x] `RefreshSynchronizedAssessmentsWorkflow.java`: ordering, captured revision, stable instance ID,
  failure/replay and project analysis key; complete 10-case Dex refresh suite and validation tests.
- [x] `CompleteAssessmentRefreshActivity.java`: checked interruption, validation, idempotent deletion,
  missing-work diagnostics and captured acknowledgment; 100% whole-file Java coverage.
- [x] `ReadAssessmentSyncPendingActivity.java`: checked interruption, missing/deleted targets, four modes,
  completed/pending flags and read-only behavior; 100% whole-file Java coverage.
- [x] `AssessmentSyncWorkDao.java` (`requestRefresh`, `acknowledgeRefresh`): monotonic/clamped completion,
  rollback, active-pass preservation, fresh work, dispatch state and invalid/transaction contracts;
  100% of these methods' Java lines/branches, with real SQL outcome assertions.
- [x] `MetricsDao.java`: the transaction/target-lock wrapper and its four production callers were reviewed;
  existing lock-wait/transaction regressions and complete 7-case DAO suite passed.
- [x] `migration/src/main/resources/org/dependencytrack/migration/R__update_project_metrics.sql`: shared
  computation timestamp and UTC day, both snapshot insert paths, repeatable-procedure update and lint.
- [x] All four changed/new test files ran completely; supporting metrics DAO tests ran too.

| Key complete test suite | Cases |
|---|---:|
| `AssessmentRefreshWorkflowTest` | 10 |
| `AssessmentRefreshActivityTest` | 9 |
| `AssessmentRefreshValidationTest` | 10 |
| `UpdateProjectMetricsActivityTest` | 10 |
| `MetricsDaoTest` | 7 |

Evidence: `/workspace/artifacts/step9-review/audit.json`, `jacoco.xml`, `surefire-reports/`,
`metrics-before.log`, `validation-before.log`, `tests-validation.log`, `migration-lint.log`,
`build.log` and `validate.sh`. Standalone audit: `/workspace/artifacts/TEST-AUDIT-step9.md`.

### 10. Read

#### How it works

**What it does.** This step shows an analysis together with where its decision came from. A caller sees source
text only for sources they can access right now.

```mermaid
flowchart TD
    get["GET /api/v1/analysis<br/>(also the PUT response)"] --> ar["AnalysisResource.trail"]
    ar --> asm["AssessmentTrailAssembler.assemble"]
    asm --> t["load target row in one SQL statement:<br/>machine fields, owner, version, local details"]
    asm --> ci["load contribution identities<br/>(no text yet)"]
    ci --> vis{"caller can read<br/>the source project now?<br/>and source still exists?"}
    vis -- no --> drop["omitted entirely<br/>(no hidden count)"]
    vis -- yes --> txt["load details and comments<br/>for visible sources only"]
    t --> resp["AnalysisTrailResponse<br/>decisionOrigin, decisionVersion,<br/>sources, comments"]
    txt --> resp
```

The machine decision (state, suppression and so on) is always shown, because it belongs to the target. Only the
source's identity and text are filtered. Access is checked with the request's principal. A handle without a
principal gets no source groups, because an unbound handle would treat the ACL as open.

**VEX/VDR export** (`ModelConverter` with `ExportedExplanation`). CycloneDX allows one `analysis.detail` per
finding:

```mermaid
flowchart LR
    q1{"target has<br/>local details?"} -- yes --> local["export the local details"]
    q1 -- no --> q2{"all readable sources<br/>have the same text?"}
    q2 -- yes --> src["export that text<br/>+ one dependency-track:assessment-source<br/>property per source"]
    q2 -- no --> none["export no detail"]
```


- [x] `apiserver/src/main/java/org/dependencytrack/resources/v1/AnalysisResource.java` (GET path)
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentTrailAssembler.java`
- [x] `apiserver/src/main/java/org/dependencytrack/resources/v1/vo/AnalysisTrailResponse.java`
- [x] `apiserver/src/main/java/org/dependencytrack/parser/cyclonedx/util/ModelConverter.java`

Status: Step 10 reviewed, fixed, committed and pushed in `b9e8cd6e6`
(`Keep assessment read snapshots and export provenance consistent`), signed off as
Nihad Uddin `<nihad.uddin@rohde-schwarz.com>`. F37 remains fixed; new findings F61–F63 are fixed.
The previous "No bugs found" statement is superseded by the regressions below.

| # | Behaviour | Expected | Test | Status |
|---|---|---|---|---|
| 1 | Caller can read target and source | Source group with text and comments | `bothSourceAndTargetAccessIncludesTheSourceGroup` | Tested (existing) |
| 2 | Caller cannot read the source | Machine decision stays, source group and text omitted, no hidden count | `targetOnlyAccessKeepsTheMachineDecisionAndOmitsTheSource`, `neitherAccessOmitsSourcesWithoutDroppingTheMachineDecision`, `mixedContributorsExposeOnlyTheAuthorizedGroup` | Tested (existing) |
| 3 | ACL off, portfolio bypass, API key | Same rules as project access | `portfolioAclDisabledIncludesExistingSources`, `portfolioBypassIncludesExistingSources`, `apiKeyAccessFollowsTheKeyTeam` | Tested (existing) |
| 4 | Source deleted or access revoked | Copied text hidden, machine decision stays | `deletionAndRevocationHideCopiedTextWhileTheMachineDecisionRemains` | Tested (existing) |
| 5 | Request without principal, or unbound handle | No source groups | `requestWithoutPrincipalAndUnboundHandleAreNotSourceAuthorization` | Tested, mutation-checked (rewritten for F37) |
| 6 | VEX/VDR export | Source text only when every authorized source has the same text; sources named by property | `ModelConverterTest` | Tested (existing) |
| 7 | Same source project, different source components, otherwise equal findings | Separate VEX/VDR entries with correct component provenance | `exportGroupsKeepTheCorrectSourceComponentForEachAffectedFinding` (2 variants, distinct sources) | Failed before fix: 1 group instead of 2 (F61) |
| 8 | Identical represented decision, detail and provenance | Preserve legitimate grouping into one entry affecting both target components | Same test (2 variants, shared source) | Tested |
| 9 | Writer commits after the JDO decision read, before native projection | Return machine fields and decision version from the same native row snapshot | `retrievalUsesOneDecisionSnapshotAndHandlesConcurrentDeletion` (update case) | Failed before fix: old `NOT_AFFECTED` paired with version 5; now passes (F62) |
| 10 | Writer updates copied text after target-header read | Return the old coherent projection, then the new coherent projection on the next request | `aConcurrentWriterCannotMixANewSourceTrailWithAnOldTargetDecision` | Passes; fails when read snapshot is temporarily disabled (F63) |
| 11 | Target analysis disappears during GET | Existing 404 handling remains effective | HTTP concurrent-deletion case | Tested; this case already passed before the fix |
| 12 | Caller has only source access, then both, then source access is revoked | HTTP 403 for inaccessible target; show group with both grants; hide it after revocation while keeping target machine fields | `sourceOnlyAccessCannotReadTheTargetAndSourceRevocationHidesItsProvenance` | Tested through HTTP |
| 13 | Every source is unreadable | No copied-detail/comment SQL queries; no serialized groups or hidden count | `unreadableSourcesNeverTriggerCopiedTextOrCommentQueries` and existing privacy cases | Tested |
| 14 | Source component or analysis is removed | Omit the entire group while retaining target machine fields and stored copied rows | `removedSourceComponentOrAnalysisHidesTheWholeGroup` (2 cases) | Tested |
| 15 | Batched input is reversed, duplicated, empty, invalid or contains a missing ID | Stable distinct input order; empty input performs no queries; reject invalid IDs; no per-finding query growth | `batchingDeduplicatesAndPreservesInputOrderWithoutAddingPerFindingQueries` | Tested; at most 6 data queries for the observed single/multiple-target batches |
| 16 | Local, absent, missing, conflicting or agreeing source explanations | Prefer fresh local text; omit text without a live trail; omit missing/conflicting source text; trim and attribute common text deterministically | `ExportedExplanationTest` (10 cases) | Tested |
| 17 | Legacy nullable justification/response | Preserve nulls and valid VEX/VDR output | `legacyNullableDecisionFieldsArePreservedInExports` (2 variants) | Tested |

#### Code and architecture review

Target authorization remains at the REST boundary: `AnalysisResource` requires access to the component's
project before projecting an analysis; VEX/BOM endpoints likewise check their target project. The assembler
filters sources using the request principal and current portfolio ACL within its read snapshot. Its direct
source-only unit case is not authorization to read that target through HTTP; the new endpoint test verifies
the distinction. Unbound/anonymous handles expose no source groups, even with ACL off. Hidden copied text
is not queried merely to filter it later. Deleted source projects, components and analyses are omitted.

F62 removes the split authority for machine values and optimistic version. `AssessmentTrailAssembler`
now reads an immutable `AnalysisSnapshot` together with origin/version/local details in one SQL statement.
The API response and represented CycloneDX analysis fields use that snapshot rather than older JDO scalar
values. Nullable legacy enum fields are preserved. Export explanations require a live assembled trail;
missing projections no longer fall back to raw stale JDO detail text. API field names and shapes remain the
same. Target-local audit comments still use their existing separate JDO mapping; this change does not claim
one snapshot for those comments and the native projection.

F63 makes a standalone assembly use a short repeatable-read transaction, so target headers, copied trails,
source liveness and source access checks share one database snapshot. Existing caller transactions are
joined without changing their isolation; their isolation/locking remains the caller's responsibility.
The PUT path already holds the project's mutation guard. This avoids adding project write locks to GET.
A real independent connection updates the decision/version/copied text during the regression; temporarily
disabling the read transaction makes that test return mismatched text and fail. The production guard was
restored before validation. These are bounded request snapshots, not a guarantee against permissions
changing after the authorization point.

F61 replaces the export key's project-UUID-only provenance with the complete immutable exported
explanation/provenance. Distinct source-component labels now split groups; identical visible payloads still
merge. Hidden sources do not participate in that key. The weaker, now-unused `sourceProjectUuids` helper
was removed, and conversion no longer checks whether a non-null snapshot state is null. Source reads remain
batched: the query-count test observes at most six data queries, excluding JDBC transaction-control commands.
Legacy per-finding JDO component/vulnerability/analysis lookups and full in-memory export construction remain;
no large-project throughput or memory benchmark is claimed.

#### Validation and coverage

**578 unique selected cases passed across 43 suites**, with zero failures, errors or skips. The fresh
combined run passed 547 cases. Affected converter/export suites were rerun after the non-null-state cleanup;
the final converter-only run also exercised its 29 nested hash cases and the two additional legacy-null
cases. Raw final XML cases were checked for duplicates before summing. All four changed/new test files ran
as complete suites; VEX/BOM resource suites ran their export methods, including permissions, versions,
formats and inactive-finding behavior. All assessment-sync suites were included.
`make format-java AGENT=1`, `git diff --check` and `make build AGENT=1` passed, including Error Prone.
The full build disabled Maven build caching. Final legacy cases were subsequently compiled and tested;
production code was unchanged after the passing build. Java alone changed, so no migration/proto/OpenAPI
lint was required. The full repository suite was not run.

JaCoCo data was reset before the combined run and refreshed after the affected reruns. No coverage
exclusions or current-class removals were used. Whole-file counters include applicable nested types/lambdas.

| Measured Java scope | Lines | Branches |
|---|---:|---:|
| `AssessmentTrailAssembler.java`, whole file | 201/202 | 49/50 |
| `AnalysisResource.java`, whole file | 108/108 | 37/40 |
| `AnalysisTrailResponse.java`, whole file | 53/53 | 7/8 |
| `ExportedExplanation.java`, whole file | 32/32 | 18/18 |
| `ModelConverter.java`, whole file | 413/825 | 161/435 |
| Analysis GET and trail methods/helpers, summed method counters | 30/30 | 10/10 |
| Converter grouping and trail-loading methods/helpers, summed method counters | 56/57 | 23/24 |
| Above plus vulnerability conversion (including unchanged ratings/CWEs), summed method counters | 112/172 | 46/84 |

All **59/59 changed executable lines and 16/16 branches on changed lines** are covered. Whole-file
coverage is **not perfect**:

- Assembler: the empty candidate-project return remains unprobed after a nonempty accessible subset;
  the access query selects only supplied source IDs, so this is a defensive guard.
- Response DTO: the fallback for a null JDO local-comment collection remains unprobed.
- Analysis resource: the remaining three branches are in PUT validation/shape checks outside the GET scope;
  all GET/trail lines and branches are covered.
- Export explanation: all lines and branches are covered.
- Converter grouping/trail loading: the missing-vulnerability skip guard remains unprobed. Broader converter
  gaps concern existing rating/CWE, component/service/metadata, import conversion and other utility paths;
  the whole-file counters retain those misses. They are not hidden by the narrower scope table.

Java counters do not measure SQL predicates or prove every concurrent interleaving. Tests cover two
specific independent-writer windows, existing joined write transactions, observable authorization outcomes,
source text query suppression, batching and exported payload attribution. They do not establish exhaustive
fault coverage or snapshot semantics for arbitrary caller transactions. Every missed line/branch location
is retained in the raw audit JSON.

#### Per-file review evidence

- [x] `AnalysisResource.java` GET path and shared trail response: access checks, missing/deleted rows,
  current principal forwarding, scalar/version coherence and the existing PUT transaction; 63 full HTTP cases.
- [x] `AssessmentTrailAssembler.java`: atomic target snapshot, source ACL/liveness, standalone versus joined
  transactions, ordering/deduplication, hidden-query avoidance, principal variants and independent writers;
  17 complete assembler cases plus HTTP/export/write regressions.
- [x] `AnalysisTrailResponse.java`: scalar values now come from the assembled snapshot; nullable fields,
  scores/vectors, own comments, source comments and JSON omission behavior remain covered by API/assembler tests.
- [x] `ModelConverter.java`: represented analysis fields, full explanation/provenance grouping, no-analysis
  handling and batched source loading; 40 complete cases including nested hash tests plus endpoint exports.
- [x] `ExportedExplanation.java` (supporting helper): missing trail fails closed, fresh local text precedence,
  common/missing/conflicting readable source text and stable labels; 10 complete pure cases plus real exports.
- [x] All four changed/new test files were executed completely.

| Key suite | Cases | Selection |
|---|---:|---|
| `AssessmentTrailAssemblerTest` | 17 | Complete |
| `AnalysisResourceTest` | 63 | Complete |
| `ModelConverterTest` | 40 | Complete, including nested cases |
| `ExportedExplanationTest` | 10 | Complete |
| `VexResourceTest` | 14 | Export methods |
| `BomResourceTest` | 37 | Export methods plus inactive-finding VDR case |

Evidence: `/workspace/artifacts/step10-review/audit.json`, `jacoco.xml`, `surefire-reports/`,
`before.log`, `snapshot-disabled.log`, `validation.log`, `export-final.log`, `legacy-final.log`,
`build.log` and `validate.sh`. Standalone audit: `/workspace/artifacts/TEST-AUDIT-step10.md`.


### 11. Background

#### How it works

**What it does.** A daily job keeps the system honest. It labels existing data when the feature is introduced,
repairs anything a missed hook got wrong, and removes copies when the feature is rolled back.

```mermaid
flowchart TD
    cron["TaskSchedulerInitializer<br/>dt.assessment-sync.maintenance.cron<br/>(default 0 3 * * *)"] --> sel{"mode"}
    sel -- OFF --> nothing["nothing"]
    sel -- CAPTURE --> boot["BOOTSTRAP"]
    sel -- ACTIVE --> ver["VERIFY"]
    sel -- WITHDRAW --> wd["WITHDRAW"]
    boot --> scan
    ver --> scan
    wd --> scan
    scan["MaintainAssessmentProjectionsWorkflow<br/>one page of project UUIDs per activity,<br/>cursor carried across continue-as-new"] --> each["per project, own transaction:<br/>lockProject"]
    each --> b1["BOOTSTRAP<br/>backfill origins<br/>rebuild embedding index<br/>requestFull if it can inherit"]
    each --> v1["VERIFY<br/>rebuild embedding index<br/>countDrift over inheritable findings<br/>requestFull if drift > 0"]
    each --> w1["WITHDRAW<br/>withdrawInherited → NEUTRAL,<br/>remove copied trails<br/>requestRefresh if machine fields changed"]
```

The workflow instance id is `assessment-maintenance:<operation>`, so the same operation never runs twice at
once. A scan checks the mode before each project and again after acquiring its guard, stopping once the mode no longer allows its operation. For example, switching from
`ACTIVE` to `OFF` halts a verification midway.

Drift detection reuses step 8's decision logic in read-only form (`AssessmentSynchronizer.countDrift`). It
reports how many finding projections would change, without writing those projections. Verification can rebuild the embedding index and request work.

**Rollout and rollback** follow the modes:

```mermaid
stateDiagram-v2
    direction LR
    OFF --> CAPTURE: start recording, bootstrap
    CAPTURE --> ACTIVE: apply decisions, verify daily
    ACTIVE --> CAPTURE: pause applying
    ACTIVE --> WITHDRAW: roll back
    WITHDRAW --> OFF: inherited rows gone
```

**Metrics** (`AssessmentSyncMetrics`, Micrometer gauges and counters):

| Metric | Meaning |
|---|---|
| `dt.assessment_sync.mode` | current mode |
| `dt.assessment_sync.backlog.events`, `…oldest_event_age_seconds` | outbox rows waiting for expansion |
| `dt.assessment_sync.backlog.work`, `…oldest_work_age_seconds` | targets with unfinished work |
| `dt.assessment_sync.inherited` | analyses currently owned by `INHERITED` |
| `dt.assessment_sync.rollback.incomplete` | 1 when mode is `OFF` and inherited rows or copied source trails remain |
| `dt.assessment_sync.drift` | findings found out of date by verification |
| `dt.assessment_sync.relay.*` | relay cycles, latency and dispatches (steps 4 and 6) |


- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/MaintainAssessmentProjectionsWorkflow.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/MaintainAssessmentProjectionsActivity.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentOriginDao.java`: `backfillProjectOrigins`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentProjectionDao.java`: `withdrawInherited`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/AssessmentSyncMetrics.java`
- [x] `apiserver/src/main/java/org/dependencytrack/tasks/TaskSchedulerInitializer.java`

Status: Step 11 reviewed, fixed, committed and pushed in `e6489d007`
with a one-line subject and `Signed-off-by: Nihad Uddin <nihad.uddin@rohde-schwarz.com>`.
F10/F11/F38–F41 were already fixed; their old open statuses below have been reconciled.
New findings F64/F65 are fixed. The daily workflow, per-project transaction and advisory guard,
UUID keyset cursor, idempotent origin backfill/index rebuild, read-only verification, withdrawal,
scheduler and metrics were reviewed together. No new persistence abstraction or workflow protocol was needed.

#### Findings and fixes

- **F64 — control state after a project-lock wait.** The activity checked the mode before acquiring the
  project guard. A waiting bootstrap, verify or withdrawal could therefore process a project after its mode
  stopped allowing that operation. The mode is now read after acquiring the guard. Interruption is also
  checked there before any project mutation. An obsolete operation returns without advancing its project
  cursor or requesting work. A mode change during an already running project still takes effect at the next
  project boundary. The redundant `mode.recordsOutbox()` condition in verification is removed because
  `MaintenanceOperations.runsIn` already restricts verification to the modes that record work.
- **F65 — drift lost on partial scans.** The drift counter was incremented only at the end of a project page.
  An early mode halt or a later failure discarded observations for earlier committed projects. Each successful
  project transaction now records its drift before the next project starts. Rolled-back projects add nothing.
  This remains an observation counter, so retries and repeated verification may count unresolved drift again.
- Corrected the rollback gauge description to include copied source trails on local rows. Updated the operations
  note with guard checks, counter semantics, transaction-size limits and the distinction between machine-field
  withdrawal (requests refresh) and provenance-only cleanup (does not request refresh).

#### Verification

| Behaviour | Evidence | Result |
|---|---|---|
| Mode changes while a project guard is held | `modeChangedWhileWaitingForTheProjectGuardStopsBeforeMutating` — real PostgreSQL advisory-lock waits for BOOTSTRAP/CAPTURE→OFF, VERIFY/ACTIVE→WITHDRAW and WITHDRAW→ACTIVE | All 3 cases failed before the fix (`scanned=1`), pass with `scanned=0`, unchanged cursor and no enqueued work |
| Drift committed before a mode halt | `committedDriftIsCountedWhenModeChangesBeforeTheNextProject` | Failed before the fix (`counter=0`, result drift 1); now agrees with committed result |
| Failure in a later project | `aLaterProjectFailureKeepsCommittedDriftAndRollsBackTheFailingProject` | Earlier work/counter retained; failing project's work rolled back |
| Interruption after guard acquisition | `interruptionAfterTheGuardStopsBeforeTheProjectIsMutated` | Checked interruption propagated; no work request |
| Interruption at project-list and finding-scan boundaries | `interruptionAtScanBoundariesRollsBackUnfinishedProjectWork` (2 variants) | Checked interruption propagated; unfinished embedding/work writes rolled back; no drift increment |
| Failed bootstrap work request | `bootstrapFailureRollsBackOriginsAndEmbeddingChangesWithTheWorkRequest` | Origin backfill, embedding writes and work request roll back together |
| Multiple finding pages during verification | `verificationPagesFindingsWithoutChangingTheirDecisions` | Three one-finding pages yield drift 3 and one full request; decisions untouched |
| Project disappears after listing; blank starting cursor | `aProjectDeletedAfterListingIsSkippedAndItsCursorStillAdvances` | Deleted UUID advances safely; no work created |
| Argument and workflow contracts | `AssessmentMaintenanceValidationTest` | Invalid sizes/registry/arguments/operation/cursor, pre-start interruption, missing activity result/cursor, page cursor propagation and continuation operation preservation |
| Existing daily scan scenarios | `AssessmentMaintenanceWorkflowTest` existing cases | Captured events, late commits, legacy protection, missed-hook repair, pause/resume, authored-row preservation and copied-trail cleanup pass |
| Scheduler evaluates mode at task execution | `maintenanceChoosesTheCurrentModeWhenTheTaskFires` | OFF creates nothing; CAPTURE/ACTIVE/WITHDRAW select BOOTSTRAP/VERIFY/WITHDRAW with matching instance and concurrency keys |
| Gauge modes, registration and pending work | `modesRemainOneHotAndBindingIsIdempotent`, `nullRegistryIsRejected`, `backlogAndAgeGaugesFollowBothKindsOfPendingWorkUntilCompletion` | All modes, repeated binding, outbox/work counts, reconciliation/refresh/both/completed targets, positive ages and idle zero ages pass |
| Query failure and rollback visibility | Existing `AssessmentSyncMetricsTest`, extended to oldest-event age | Failed queries return NaN; local copied provenance keeps rollback incomplete |

The before-fix run reproduced **4 failing cases** for F64/F65; `step11-review/before.log` preserves the output.
Only these four cases were demonstrated red against the original implementation in this step; additional tests
exercise the other contracts without claiming a mutation check for every new assertion.

Final validation: **616 distinct selected cases across 45 Surefire suites**, with **0 failures,
0 errors and 0 skips**. Reports were restricted to the final validation interval and checked for duplicate
`(classname, name)` pairs. All selected assessment-sync tests, complete AnalysisResource/ModelConverter tests,
export regressions and scheduler tests ran; ModelConverter also ran alone so mixed method selectors could not
omit its nested hash tests. Java formatting, `git diff --check` and the full reactor build passed with Maven
build caching disabled. No SQL migration, protobuf or OpenAPI files changed, so their lint targets were not required.

#### Coverage and limits

Fresh JaCoCo execution data was collected for the final test cohort. Whole-source figures include nested classes
and lambdas, and are distinct from the methods used only by Step 11:

| Source file | Covered executable lines | Covered Java branches |
|---|---:|---:|
| `AssessmentSyncMetrics.java` | 52/52 (100.0%) | 9/10 (90.0%) |
| `AssessmentOriginDao.java` | 69/69 (100.0%) | 12/12 (100.0%) |
| `AssessmentProjectionDao.java` | 360/363 (99.2%) | 70/78 (89.7%) |
| `AssessmentEmbeddingIndexer.java` | 113/115 (98.3%) | 58/60 (96.7%) |
| `MaintainAssessmentProjectionsActivity.java` | 103/104 (99.0%) | 49/51 (96.1%) |
| `MaintainAssessmentProjectionsWorkflow.java` | 42/44 (95.5%) | 10/10 (100.0%) |
| `MaintenanceOperations.java` | 17/18 (94.4%) | 12/13 (92.3%) |
| `TaskSchedulerInitializer.java` | 71/151 (47.0%) | 3/15 (20.0%) |

| Step 11 method scope | Covered executable lines | Covered Java branches |
|---|---:|---:|
| `origin_backfill` | 5/5 (100.0%) | — |
| `projection_withdrawal` | 11/11 (100.0%) | — |
| `maintenance_schedule_callback` | 4/4 (100.0%) | 2/2 (100.0%) |

| Production source changed in this commit | Covered executable lines | Covered Java branches |
|---|---:|---:|
| `AssessmentSyncMetrics.java` | 1/1 (100.0%) | — |
| `MaintainAssessmentProjectionsActivity.java` | 9/9 (100.0%) | 8/8 (100.0%) |

Coverage is **not perfect across every whole file**. Java instrumentation does not measure SQL predicate/CTE
branch coverage. Uncovered defensive paths (including operations rejected before the maintenance switch and the aggregate-null fallback) and the rest of the scheduler remain visible in the saved
JaCoCo report; a workflow `continueAsNew` transfers control by throwing, so its following return is not an ordinary
executable path. No exhaustive cluster-mode-change, crash-window, large-portfolio performance or full-repository
suite claim is made. Finding pages bound reads, but verification retains one transaction/project guard across all
pages, and bulk withdrawal is one statement per project. Work rows may be retained for completed targets, so the
work metrics must not be assumed constant-cost or backed by a permanently small table. Database timeouts and
operational monitoring remain relevant for large projects.

Evidence: `/workspace/artifacts/step11-review/audit.json`, `jacoco.xml`, `surefire-reports/`,
`tests.txt`, `validate.sh`, `collect.py`, `before.log`, `validation.log`, `boundaries.log` and `final-build.log`.
Standalone audit: `/workspace/artifacts/TEST-AUDIT-step11.md`.

### Docs and package info

- [x] `docs/adr/044-synchronize-assessments-from-embedded-sources.md`
- [x] `docs/assessment-sync-operations.md`
- [x] `docs/README.md`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/package-info.java`
- [x] `apiserver/src/main/java/org/dependencytrack/assessmentsync/workflow/package-info.java`

### Tests

To be reviewed alongside each step, or once the production code is done. Running them requires JDK 25+ and Docker.

- [x] Tests reviewed for the scoped Steps 1–11 changes
- [x] Selected tests run for Steps 1–11; per-step evidence and limits are recorded above

These checkboxes record completion of the scoped review, not full-repository execution or perfect coverage.

Agreed seams for steps 3–11:

- **Step 3:** each writer's public entry point: the v1 REST endpoints (VEX upload, project, component, team, ACL,
  config), `ImportBomActivity`, and the vulnerability analysis workflow, through their existing test harnesses.
  Observe ownership through GET (seam A) and recorded changes through `pollDue` (seam C).
- **Steps 4 and 6:** `AssessmentSyncRelay` cycles with the Dex test engine. Observe created runs and the outbox and
  work rows through the DAOs' public reads.
- **Step 5:** `ExpandAssessmentChangesWorkflow` run on the Dex test engine. Observe requested target work through
  `AssessmentSyncWorkDao`.
- **Steps 7–9:** `SynchronizeProjectAssessmentsWorkflow` end to end with real source and target projects
  (`ReconcileFixture`). Observe the target through GET and the notification outbox.
- **Step 8 logic:** `AssessmentMatcher`, `AssessmentConsensus`, and `AssessmentProjectionDiff` through their public
  methods, because the matching and agreement rules are complex.
- **Step 10:** GET `/api/v1/analysis` and the VEX/VDR export endpoints.
- **Step 11:** `MaintainAssessmentProjectionsWorkflow` on the Dex test engine. Observe through GET and the metrics
  gauges.

Agreed seams: **A** `PUT` then `GET /api/v1/analysis`; **B** `QueryManager.makeAnalysis` for non-HTTP writers;
**C** `AssessmentSyncOutboxDao.pollDue` for what step 1 hands to step 2. Real inheritance through
`ReconcileFixture` (D) was not chosen. Each new test was proven able to fail: a temporary mutation of the line it
guards must turn it red for the stated reason.

#### Step 1

- [x] Gap 1: editing a local decision advances the version (`changingALocalDecisionKeepsItLocalAndAdvancesTheVersion`)
- [x] Gap 2: `COMMENT_ONLY` creates a neutral row, and keeps a local row local
- [x] Gap 3: an old client echoing an inherited row without a comment changes nothing
- [x] Gap 4: takeover and release notify the audit change
- [x] Gap 5: a VEX-style `TAKE_LOCAL` write over an inherited row takes local ownership. F3 is decided: unchanged decisions preserve provenance; changed decisions or release remove it.
- [x] Gap 6: the recorded change names the finding, has reason `AUTHORED`, and carries the project name and version
- [x] Gap 7: an old client changing a neutral row takes local ownership
- [x] Owner, version, state, and suppression checks moved from SQL to GET; outbox counts moved to `pollDue`
- [x] Copied-trail behaviour is covered by `takingOverAnInheritedDecisionWithoutChangingItKeepsTheSourceTrail`, `takingOverAnInheritedDecisionWithADifferentDecisionDropsTheSourceTrail` and Step 11 withdrawal tests. DAO counts remain intentional persistence assertions, alongside Step 10 access-filtered API/export checks.
- [x] F13/F14 decisions and API regressions were completed in `e3979bd33`; `legacyExplanationEditTakesOwnershipAndKeepsStructuredDecisionProvenance` and `legacyDecisionEditTakesOwnershipOfAPolicyRow` pass again in the current cohort.

## Findings

Status is `open`, `fixed`, `accepted` (kept as is) or `question` (needs a decision).

| ID | Step | Kind | Status | Summary |
|---|---|---|---|---|
| F1 | 1 | Bug (contract) | fixed | `makeAnalysis` rejected any `expectedDecisionVersion` for a row without an origin record, on purpose according to the exception javadoc, while GET reports version `0` for such rows. A missing origin, or a missing analysis, is now version 0. The test `expectedVersionWithoutOriginReturnsConflict` was replaced by an accepted case (`0`) and a conflict case (`1`). |
| F2 | 1 | Bug (edge case) | fixed | Blank `analysisDetails` counted as a change from the stored `null`, both in `AnalysisResource.echoedDecisionDiffers` (taking over inherited rows) and in `AnalysisQueryManager.applySuppliedFields` (taking over neutral rows). Both now use `MakeAnalysisCommand.sameDetails`, which treats blank and null alike. |
| F3 | 1 | Bug (decided) | fixed | Taking over an inherited row deleted the copied source trail even when the decision stayed the same, so provenance was lost. Decided: not intended. A takeover now keeps the trail while the decision is still the inherited one, and removes it when the decision changes or is released. Withdrawal removes every copied trail on the project, including kept provenance, so rollback leaves no source text. ADR updated. Tests `takingOverAnInheritedDecisionWithoutChangingItKeepsTheSourceTrail` (failed first), `takingOverAnInheritedDecisionWithADifferentDecisionDropsTheSourceTrail` (mutation-checked), `withdrawalRemovesSourceTextKeptOnATakenOverRow` (failed first). |
| F4 | 1 | Readability | fixed | Added a comment in `AnalysisResource.commandFor` saying why the project is locked before the ownership read, and that the second lock in `makeAnalysis` is reentrant. |
| F12 | 1 | Bug | fixed | `RELEASE_LOCAL` was allowed on a row without an origin record even when a vulnerability policy wrote it (`VULNERABILITY_POLICY_ID` set), clearing a policy decision before backfill. ADR: *"Existing target analyses are recorded as local, or as policy when a vulnerability policy wrote them."* Now rejected with 409. |
| F13 | 1 | Docs (decided) | fixed | Editing `analysisDetails` takes local ownership, while the ADR said explanations may differ. Decided: keep the behaviour and adjust the ADR, which now says that changing the target's written explanation is an explicit local decision. Added API regression `legacyExplanationEditTakesOwnershipAndKeepsStructuredDecisionProvenance` in `e3979bd33`. |
| F14 | 1 | Docs (decided) | fixed | An `AUTO` edit with changed fields on a `POLICY` row relabels it `LOCAL`, but the state diagram had no Policy → Local edge. Decided: add it. The diagram now has `Policy --> Local: explicit target decision`. Added API regression `legacyDecisionEditTakesOwnershipOfAPolicyRow` in `e3979bd33`. |
| F15 | 1 | Performance | fixed | `AnalysisResource.commandFor` no longer locks and reads ownership itself. It sends the new `Option.V1_RESET_OMITTED_DECISION`, and `makeAnalysis` applies the v1 reset only when the row is not inherited. That removes three round trips per API call. `upsertOrigin` now takes a `decisionChanged` flag, so `bumpDecisionVersion` and its extra round trip are gone (also in `AnalysisDao` and `VulnerabilityPolicyDao`). Step 3 (`c0e195d38`) now uses bounded 250-finding VEX batches through `AnalysisWriter.writeAll`, preserving repeated-decision order and versions. Regression tests verify constant JDBI statement counts within a batch, the 251-finding boundary, deduplication and rollback; this is not a latency benchmark. |
| F16 | 1 | Cleanup | fixed (partly) | `releaseLocal` uses a `clearField` helper; `DecisionAction.VEX` is removed (the importer uses `TAKE_LOCAL`, which behaved the same); the owner decision is one `originWrite` method; `OriginWrite` has named constants and one factory instead of positional boolean constructors; `echoedDecisionDiffers` is gone, so field comparison lives in one place; unused `owner` fields were dropped from `PolicyFinding` and `UnassignedFinding`. Not done: porting `makeAnalysis` off JDO (`docs/PERSISTENCE.md`). That is a larger change, because the audit trail and notifications still use JDO. |
| F17 | 2 | Bug (spec) | fixed | `upsertOrigin` inserts a new origin row at version 0 even when the decision changed, and a missing origin also counts as version 0 (F1). So the first decision written to a finding with no origin row yet leaves the version at 0. That happens for a new analysis, or for a row from before the feature that hasn't been backfilled. A second client that read version 0 before that write still passes the check and overwrites it. ADR: *"A stale version returns a conflict."* Fixed: a new origin row starts at 1 when the decision changed. Tests `firstDecisionWithoutOriginRejectsALaterWriterWhoSawVersionZero` and `firstDecisionOnANewFindingRejectsALaterWriterWhoSawVersionZero` failed first; four tests that pinned version 0 after a first decision now expect 1. |
| F18 | 2 | Robustness | fixed | `AssessmentSyncMode.current()` throws on an unknown value, and it is read on every write. A typo in `dt.assessment-sync.mode` makes every analysis write, VEX import, policy run, and BOM import fail at runtime instead of at startup. Fixed: `AssessmentSyncSettings.read`, which runs at startup, now rejects an unknown mode (`AssessmentSyncSettingsTest`, failed first). The mode is still read on every write. |
| F19 | 2 | Smell (Speculative Generality) | fixed | The outbox `SCHEMA_VERSION` column (`CHECK = 1`), `OutboxEntry.schemaVersion`, the proto field and the checks in relay, workflow and activity supported a version that cannot exist. All removed, with the relay's `BLOCKED` dispatch outcome and the test for unknown versions. The outbox `LAST_ERROR_CODE`, only written by that check, went too. |
| F20 | 2 | Smell (Speculative Generality) | fixed | Every production caller passes `lastReason = null` to `upsertOrigin`, and the three-argument overload and `AssessmentSyncOutboxDao.record` (single) are used only by tests. Fixed: `upsertOrigin(analysisId, owner, decisionChanged)` is the only signature and clears `LAST_REASON` as before; `AssessmentSyncOutboxDao.record` is gone (tests use `recordAll`). |
| F21 | 2 | Smell (Primitive Obsession) | fixed | The change reason is a `String`, with constants split between `AssessmentChangeRecorder` (`AUTHORED`, `POLICY`, `POLICY_UNASSIGNED`) and `AssessmentStructureCapture`, and no database check. The outbox `REASON` column is never read, and coalescing silently keeps the first reason. Fixed: `AssessmentChange.Reason` enum with the 11 reasons writers use. The column stays because tests use it to see which writer recorded a change. Trade-off: if a later release adds a reason, older nodes fail to read those rows until upgraded. |
| F22 | 2, 3 | Smell (Duplicated Code, Middle Man) | fixed | `AssessmentChangeRecorder.recordAll` checks the mode, yet `AssessmentStructureCapture` checks it again in seven places before calling it, and `ReconcileVulnAnalysisResultsActivity` once. `AssessmentStructureCapture.keys(name, version)` only forwards to `AssessmentChangeRecorder.lookupKeys`, which itself belongs on `LookupKey`. Fixed: `LookupKey.listOf` replaces both helpers; the duplicate checks in `recordProject` and `recordProjects` are removed. The other checks stay because they skip real work (embedding rebuild, queries). |
| F23 | 2, 4 | Smell (Duplicated Code) | fixed | `AssessmentSyncOutboxDao.pollDue` and `lock` repeat the same 11-column select list. Fixed: shared `SELECT_ENTRY`. |
| F24 | 2 | Smell (Divergent Change) | fixed | `AssessmentProjectionDao` (910 lines) changed for authored origin writes, worker projection, backfill, withdrawal and trail loading. The ownership records that authored writers and backfill use (`findOrigin`, `upsertOrigin`, `deleteCopiedContributions`, `backfillProjectOrigins`, `Origin`) moved to `AssessmentOriginDao`. `backfillOrigins` had no production caller and was removed; its test now runs the per-project backfill that maintenance uses. |
| F25 | 2 | Docs | fixed | `findOrigin` javadoc says *"Null means the analysis is protected local state."* Since F12, a row without origin that a policy wrote counts as policy (ADR: *"recorded as local, or as policy when a vulnerability policy wrote them"*). |
| F26 | 3 | Bug | fixed | Updating a component through `POST /api/v1/component` recorded no change and did not rebuild the embedding index. `ComponentResource` changed the persistent object before calling `updateComponent`, which then took its "before" snapshot from the same, already-changed object. A product whose marker version changed kept reconciling against the old source until verification. `updateComponent(uuid, update, commitIndex)` now snapshots before applying the change; the unused move-between-projects branch is gone. |
| F27 | 3 | Checked, not a bug | accepted | Suspected the F26 pattern in `PATCH /api/v1/project/{uuid}`. It detaches the project (`detachWithGroups`) before editing, so `updateProject` still sees the stored values. Test `patchingTheNameRecordsAProjectChangeWithOldAndNewNames` pins it. |
| F28 | 3 | Gap (spec) | fixed | BOM uploads could change an existing project's `active` flag before asynchronous import without capture; failed imports could leave source eligibility stale. Fixed in `c0e195d38`: all four upload paths share `ProjectDao.updateActive`, which locks and updates the project and records `PROJECT_UPDATED` in the same transaction. JSON regression cases failed before the fix; all 16 upload cases plus DAO idempotence/missing-project and rollback tests pass. |
| F29 | 3 | Smell (Data Clumps) | fixed | Four of five `rebuildAndRecord` callers passed their project's name and version twice as "old" and "new". It now takes `List<LookupKey>`, like `recordProject`; only BOM import combines old and new keys. |
| F30 | 3 | Smell (Duplicated Code) | fixed | The ownership-only branch in `AnalysisReconciler` repeated the 18-argument `MakeAnalysisCommand` constructor used just below. The command is now built once. |
| F31 | 4 | Bug (robustness) | fixed | `dispatchWork` always scheduled the next check with `nextDispatchAt(0)`. A target whose runs kept failing, for example on bad data, got a new Dex run about every poll interval (1 s by default), each with three activity retries, forever. Outbox rows already back off by attempt count. Fixed: `ASSESSMENT_SYNC_WORK` has `DISPATCH_ATTEMPTS` (added to the unmerged migration), the relay backs off by it, and any pass, refresh or cancellation progress resets it. `pollDue` now reuses `selectWorkSql`. |
| F32 | 4 | Docs | fixed | `dt.assessment-sync.workflow.max-batches` was documented as the expansion batch limit, but the reconcile and maintenance workflows read it too. |
| F33 | 5 | Performance | fixed | Expansion always gave the changed project work for itself, so in mode `ACTIVE` every BOM upload, project update and analysis write started a Dex run, and project changes started a full pass, also for projects that embed no source. Decided: restrict it. A project change now gives the project work only when it has an embedding or inherited rows. A finding change does so only when the component is an embedded member or the row is inherited; a marker alone is not a member (as confirmed in the Step 5 re-review). A wrongly empty embedding index is then repaired by verification, as the ADR accepts for a missed hook. Three existing tests were updated, five added. |
| F34 | 6 | Smell (Speculative Generality) | fixed | `ASSESSMENT_SYNC_WORK."LAST_RESULT"` was never read or written, and the work row's `LAST_ERROR_CODE` was only ever cleared (both callers of `scheduleDispatch` passed `null`). Both columns, `WorkRow.lastErrorCode`, and the `scheduleDispatch` parameter are removed from the unmerged migration and the DAO. |
| F5 | 7 | Performance | fixed | `ReconcileProjectAssessmentsActivity` rebuilt the embedding index on every batch of a full pass. It now rebuilds only when the pass begins (`!pass.resumed()`). A newer full request during the pass starts a fresh pass afterwards, which rebuilds again. Covered by `fullPassAndFindingPassBothMoveTheCursor`. |
| F6 | 7 | Performance | fixed | Full-pass paging now includes active findings on embedded members and inherited rows that may need withdrawal, excluding unrelated and marker-only findings from the page budget. `fullPassPagesOnlyFindingsThatCanInherit` failed first. Step 7 additionally strengthens `theMarkerItselfDoesNotInherit`: a marker with its own source finding consumes no page when the member batch size is 1. The old claim that the query included markers was stale and is corrected. |
| F7 | 8 | Performance | fixed (partly) | `AssessmentMatcher.match` parsed PURL and CPE of every source component for every target finding. Each batch now builds one `AssessmentMatcher.Candidates` per source, with PURL and CPE parsed once and indexed by canonical versioned PURL and concrete CPE, so a target looks only at candidates with its own identity. Match results are unchanged (`AssessmentMatcherTest` runs unchanged through the list overload). `loadSourceComponents` still loads every component of each source per batch: narrowing that query would change how duplicate source components are detected, so it stays. |
| F8 | 8 | Cleanup | fixed | `decide` passed `origin = null` into `AssessmentMatcher.match`, so its origin check never ran in production, and `addVoter` checked eligibility again before consensus did. `SourceCandidate` is gone: the matcher takes and returns `ComponentIdentity`, and only `AssessmentConsensus` decides who votes. The three matcher tests for origin were removed; `inheritedSourceRowIsNotPassedOn` covers the rule end to end and failed when the consensus check was removed. |
| F35 | 8 | Smell (Duplicated Code) | fixed | "Written by a person or a policy" was spelled out in seven places (`origin == null \|\| LOCAL \|\| POLICY` and variants) across consensus, diff, synchronizer and the projection DAO. Now `AssessmentOwnership.authored`. |
| F36 | 9 | Smell (Duplicated Code) | fixed | The same "project_uuid must be a UUID" validation was written out in five workflows and activities. Now `AssessmentSyncArguments.require` and `projectUuid`, with a unit test. |
| F37 | 10 | Smell (redundant parameter) | fixed | `AssessmentTrailAssembler.assemble` took a principal that both callers read from the same request the handle is bound to, and then only checked that the two matched. The assembler now reads the caller from the bound request; the principal plumbing in `AnalysisResource` and `ModelConverter` is gone. |
| F38 | 11 | Smell (Duplicated Code), Performance | fixed | Verification paged findings with its own copy of the full-pass query, without the F6 restriction. Only markers, embedded members and inherited rows can drift, so both now use `InheritableFindingKeys.page`. |
| F39 | 11 | Performance | fixed | Daily verification rebuilt every project's embedding index, and `replaceMembership` always deleted and reinserted the rows. It now compares the stored markers and members with the desired ones and writes nothing when they match. |
| F40 | 11 | Performance | fixed | The inherited-row gauge counted `ASSESSMENT_ORIGIN` rows with `OWNER = 'INHERITED'` without an index, a full scan per scrape. The unmerged migration now adds the partial index `ASSESSMENT_ORIGIN_INHERITED_IDX`. The index is present and inherited-row visibility is revalidated in Step 11. Work rows can be retained for completed targets; no bounded table-size or scrape-cost claim is made. |
| F41 | 11 | Observability | fixed | A failing gauge query logged a warning and reported 0, which looked like an empty backlog. It now reports `NaN`, and the rollback gauge passes `NaN` through instead of reading it as "nothing left". Operations note updated. Test `gaugeWhoseQueryFailsReportsNaNInsteadOfAnEmptyBacklog` failed first. |
| F42 | 1, 3 | Bug | fixed | Scoped JDO invalidation missed analyses loaded before a standalone or joined transaction, because DataNucleus `getManagedObjects` only reports enlisted objects. Database writes succeeded while cached values stayed stale. Fixed in `e3979bd33` by snapshotting the first-level cache and evicting affected analyses/comments. The decimal round-trip test failed before the fix; both transaction contexts, unrelated caches and empty input now have passing regressions. |
| F43 | 4 | Bug (shutdown) | fixed | Closing the scheduled executor waited for queued delayed polls/backoff. A 60-second poll made the one-second shutdown regression time out before the fix. `03e8798c7` publishes stopped state, cancels delays and interrupts active cycles before waiting for termination. Queued-delay and active-submission shutdown tests pass. |
| F44 | 4 | Bug (retry) | fixed | A `RejectedExecutionException` from Dex was caught as scheduler shutdown, permanently stopping relay polling. Fixed in `03e8798c7`: only scheduling catches scheduler rejection; submission rejection backs off and retries. Pre-fix failure reproduced; rejection before/after Dex acceptance now passes with one active run. |
| F45 | 4 | Bug (metrics) | fixed | Checked interruption stopped the latency timer without incrementing the skipped-cycle counter; runtime cancellation counted as failed. Fixed in `03e8798c7` with consistent skipped-cycle recording/classification. Counter/timer and active-submission cancellation assertions pass. |
| F46 | 5 | Bug (concurrency) | fixed | Full and finding-only subsets were requested in two lock phases, allowing mixed pages to lock targets in opposite orders. The regression failed with PostgreSQL `deadlock detected`. Fixed in `792030291` with one ordered `requestWork` batch for the entire page; both concurrent events now commit and advance each target exactly twice. |
| F47 | 5 | Bug (partial mutation) | fixed | Single-target `requestFindings` allocated a revision before validating null keys. Catching the exception inside a transaction committed an empty partial request; the regression failed with a revision-1 work row remaining. Fixed in `792030291` by validating/deduplicating before SQL. Mixed-batch validation and rollback are tested too. |
| F48 | 5 | Bug (bounds) | fixed | Positive `Integer.MAX_VALUE` batch sizes overflowed when the activity added its lookahead row/key. Fixed in `792030291` by rejecting sizes without room for `+1` in the constructor. Both fields and the largest representable lookahead have regression tests. |
| F49 | 6 | Bug (starvation) | fixed | An outbox runtime failure exited the relay cycle before work dispatch, starving due targets on every retry. The pre-fix regression created no synchronize run. Fixed in `8d922f655`: attempt independent scopes before reporting ordinary failures, retain both diagnostics, and stop immediately on interruption. Work-side replay/batch/cancellation regressions pass. |
| F50 | 6 | Bug (backoff) | fixed | `advancePass` reset dispatch attempts but kept a future deadline, delaying redispatch after actual progress. The regression remained deferred by one hour. Fixed in `8d922f655`: shorten the deadline to database time for a matching active revision; stale revisions leave attempts/deadline unchanged. |
| F51 | 6 | Bug (input validation) | fixed | A null target in a dispatch batch silently matched no row while valid entries were updated. The rejection regression failed before the fix. `8d922f655` validates the map, keys and timestamps before SQL and pairs both arrays in one pass; invalid batches cannot partially update valid targets. |
| F52 | 7 | Bug (bounds) | fixed | Reconciliation accepted `Integer.MAX_VALUE`, which overflows the `+1` lookahead and produces an invalid SQL limit. The rejection test failed before the fix. `c6d0c6276` rejects that value while allowing `Integer.MAX_VALUE - 1`; zero/negative sizes and invalid backoff/hooks are also tested. |
| F53 | 7 | Cleanup | fixed | Embedding replacement deduplicated each marker's descendants into a temporary set and then deduplicated the same pairs in the final member set. `c6d0c6276` removes the redundant set and validates IDs during final-set construction before any SQL mutation. Duplicate-member and caught-validation regressions pass. |
| F54 | 7 | Cleanup | fixed | The dependency parser caught every `Exception`, relabeling unrelated runtime failures as malformed JSON. `c6d0c6276` catches only `JsonProcessingException`. Invalid dependency UUIDs retain their dedicated rejection; the JSON catch itself remains an explicitly documented coverage gap because stored dependency documents are JSONB. |
| F55 | 8 | Bug (identity) | fixed | Equal hexadecimal digests with different letter case were treated as conflicting hashes. BLAKE component setters preserve casing, so valid matching packages could lose inheritance. The 14-algorithm rule regression and real BLAKE3 integration failed before the fix. `071487dcf` compares shared hash values case-insensitively; genuinely different digests still conflict. |
| F56 | 8 | Bug (perpetual drift) | fixed | The writer intentionally retains a copied comment's first timestamp, but `trailsDiffer` compared it against the latest source timestamp. Source edits or source precision finer than copied `TIMESTAMPTZ(3)` storage left permanent drift and repeated rewrites. Both timestamp regressions failed before the fix. `071487dcf` compares mutable comment identity/text/author while retaining the original copied timestamp; edits propagate and subsequent drift/pass checks are no-ops. |
| F57 | 8 | Cleanup | fixed | Source UUID and provenance/comment identity deduplication used maps from keys to themselves. `071487dcf` uses ordered sets while retaining duplicate rejection and batch SQL. It also verifies returned origin guards before attempting copied-trail replacement. Duplicate input, fixed statement count and injected final version/ownership guard failures are tested. |
| F58 | 9 | Bug (metrics order) | fixed | `UPDATE_PROJECT_METRICS` used transaction-start `NOW()` for snapshot timestamps and its UTC day. An older transaction computing later could backdate the new snapshot, making latest metrics return stale values. The real two-transaction regression failed with 0 components instead of 1. `db1c79a92` captures one wall-clock timestamp at procedure entry after the project lock, shared by day selection and all snapshot timestamps. Ordering and project/component timestamp assertions now pass. |
| F59 | 9 | Bug (cancellation) | fixed | Completion and pending-read activities did not check interruption at their database batch boundary. The regressions continued into argument validation instead of reporting checked cancellation. `db1c79a92` checks `Thread.interrupted()` first and propagates `InterruptedException`, matching the repository interruptibility rules. Both entry-point regressions and all refresh workflow tests pass. |
| F60 | 9 | Robustness | fixed | `RefreshSynchronizedAssessmentsWorkflow.instanceId` rendered a missing target as `assessment-refresh:null:REVISION`. The null-target rejection test failed before the fix. `db1c79a92` enforces the non-null target contract; positive revision bounds, maximum BIGINT revision and actual child IDs are tested. |
| F61 | 10 | Bug (export provenance) | fixed | The grouping key compared source project UUIDs but exported source-component labels too. Equal decisions/details for different source components in one source project were merged under the first component's provenance. VEX and VDR regressions failed with 1 group instead of 2. `b9e8cd6e6` keys on the complete exported explanation/provenance and removes the weaker unused helper; identical visible payloads still group correctly. |
| F62 | 10 | Bug (read/version coherence) | fixed | GET took machine fields from a JDO read and the optimistic version from a later SQL read. A committed update could pair an old decision with a new version, weakening stale-write detection. The HTTP regression reproduced `NOT_AFFECTED` paired with version 5. `b9e8cd6e6` reads immutable machine values and origin/version together, and uses that projection for API/export analysis fields. Missing export trails no longer fall back to stale JDO details; legacy nulls and existing deletion handling are tested. |
| F63 | 10 | Bug (mixed projection) | fixed | Autocommit trail queries could combine an old target header with copied text from a later committed update. `b9e8cd6e6` uses a repeatable-read transaction for standalone assemblies while joining caller transactions unchanged. The independent-writer regression passes, fails when this protection is disabled, and passes with the restored production code. Caller isolation/locking and separate legacy local-comment reads remain explicit limits. |
| F9 | 3 | Cleanup | fixed | `ImportBomActivity` used a `boolean[] projectLocked` flag to get a value out of a lambda. `lockIfExists` now returns it. The import also recorded old and new lookup keys from values read after `processProject`, which never changes name or version, so both pairs were the same; it now records one pair. |
| F64 | 11 | Bug (stale control state after lock wait) | fixed | Maintenance read the mode before waiting for the project guard and could execute obsolete bootstrap/verify/withdrawal work. `e6489d007` rechecks mode and interruption after acquiring the guard, before any project mutation. All three real advisory-lock mode-transition regressions failed before the fix and now preserve the cursor without enqueuing work. |
| F65 | 11 | Bug (partial-scan observability) | fixed | A page-end drift increment lost observations for committed projects when a later project halted or failed. `e6489d007` records drift per committed project. The mode-halt regression failed before the fix; later-project failure also preserves earlier work and observations while rolling back the failing project. Counter semantics and transaction-size limits are documented. |

| F10 | 11 | Cleanup | fixed | `withdrawInherited` ended with `WHERE (SELECT COUNT(*) FROM dropped) >= 0`, which is unnecessary because Postgres always runs data-modifying CTEs. Removed. |
| F11 | 5, 7 | Cleanup | fixed | Static test hooks (`FAIL_AFTER_WRITE`, `FAIL_TERMINAL`) were global mutable state in production activities. Each activity now takes its hook through a constructor (`afterWrite` package-private, `beforeExpand` public because the relay test lives in another package); production passes a no-op. |

Checked and fine:

- `AssessmentSynchronizer.emitAuditChanges` pairs subjects with audits by index. That is safe because
  `getForProjectAuditChanges` orders by `WITH ORDINALITY` and inner-joins only rows that exist, the same pattern as
  `ReconcileVulnAnalysisResultsActivity`.
