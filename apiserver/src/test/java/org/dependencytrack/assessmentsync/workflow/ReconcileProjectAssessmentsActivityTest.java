/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.assessmentsync.workflow;

import alpine.model.Team;
import org.dependencytrack.PersistenceCapableTest;
import org.dependencytrack.assessmentsync.AssessmentSyncWorkDao.WorkRow;
import org.dependencytrack.assessmentsync.AssessmentSynchronizer;
import org.dependencytrack.common.ConfigKeys;
import org.dependencytrack.dex.api.ActivityContext;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Classifier;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.ConfigPropertyConstants;
import org.dependencytrack.model.FindingKey;
import org.dependencytrack.model.Project;
import org.dependencytrack.notification.NotificationScope;
import org.dependencytrack.notification.NotificationTestUtil;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.persistence.jdbi.ProjectDao;
import org.dependencytrack.proto.internal.workflow.v1.ReconcileProjectAssessmentsRes;
import org.dependencytrack.proto.internal.workflow.v1.SynchronizeProjectAssessmentsArg;
import org.dependencytrack.support.config.source.memory.MemoryConfigSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.dependencytrack.persistence.jdbi.ConfigPropertyTestUtil.createConfigProperty;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.inJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiTransaction;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

class ReconcileProjectAssessmentsActivityTest extends PersistenceCapableTest {

    private static final ActivityContext CONTEXT = () -> UUID.randomUUID();

    @BeforeEach
    void enableActiveMode() {
        MemoryConfigSource.setProperty(ConfigKeys.ASSESSMENT_SYNC_MODE, "ACTIVE");
    }

    @AfterEach
    void clearMode() {
        MemoryConfigSource.removeProperty(ConfigKeys.ASSESSMENT_SYNC_MODE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"2024-01-02T03:04:05Z", "2024-01-02T03:04:05.123456Z"})
    void retainedSourceCommentTimestampDoesNotCausePerpetualDrift(final String timestamp) throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        useJdbiTransaction(h -> h.createUpdate("""
                UPDATE "ANALYSISCOMMENT" SET "TIMESTAMP" = CAST(:timestamp AS timestamptz)
                 WHERE "ANALYSIS_ID" = :id
                """)
                .bind("timestamp", timestamp)
                .bind("id", fixture.alpineAnalysisId)
                .execute());
        ReconcileFixture.requestFull(fixture.target.getUuid());
        assertThat(reconcile(fixture.target.getUuid(), 10).getApplied()).isEqualTo(1);
        final Instant copiedTimestamp =
                ReconcileFixture.copiedCommentTimestamp(fixture.library().getId(), fixture.vulnerability.getId());
        final var keys = List.of(new FindingKey(fixture.library().getId(), fixture.vulnerability.getId()));
        final int initialDrift =
                inJdbiTransaction(h -> new AssessmentSynchronizer().countDrift(h, fixture.target.getUuid(), keys));
        assertThat(initialDrift).isZero();
        useJdbiTransaction(
                h -> h.createUpdate("""
                UPDATE "ANALYSISCOMMENT" SET "TIMESTAMP" = "TIMESTAMP" + interval '1 day', "COMMENT" = 'revised text'
                 WHERE "ANALYSIS_ID" = :id
                """).bind("id", fixture.alpineAnalysisId).execute());
        ReconcileFixture.requestFindings(fixture.target.getUuid(), keys);
        assertThat(reconcile(fixture.target.getUuid(), 10).getApplied()).isEqualTo(1);
        final int retainedTimestamp = withJdbiHandle(h -> h.createQuery("""
                SELECT count(*) FROM "ASSESSMENT_SOURCE_COMMENT"
                 WHERE "SOURCE_ANALYSIS_ID" = :id AND "ORIGINAL_TIMESTAMP" = CAST(:timestamp AS timestamptz)
                """)
                .bind("id", fixture.alpineAnalysisId)
                .bind("timestamp", copiedTimestamp.toString())
                .mapTo(int.class)
                .one());
        assertThat(retainedTimestamp).isEqualTo(1);
        final int drift =
                inJdbiTransaction(h -> new AssessmentSynchronizer().countDrift(h, fixture.target.getUuid(), keys));
        assertThat(drift).isZero();
        ReconcileFixture.requestFindings(fixture.target.getUuid(), keys);
        final ReconcileProjectAssessmentsRes unchanged = reconcile(fixture.target.getUuid(), 10);
        assertThat(unchanged.getApplied()).isZero();
        assertThat(unchanged.getSkipped()).isEqualTo(1);
        assertThat(unchanged.getRefreshRevision()).isZero();
    }

    @Test
    void equalBlakeHashesWithDifferentHexCaseInherit() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        useJdbiTransaction(h -> {
            h.createUpdate("UPDATE \"COMPONENT\" SET \"BLAKE3\" = :hash WHERE \"PROJECT_ID\" = :projectId")
                    .bind("hash", "abcdef0123456789".repeat(4))
                    .bind("projectId", fixture.alpine.getId())
                    .execute();
            h.createUpdate("UPDATE \"COMPONENT\" SET \"BLAKE3\" = :hash WHERE \"ID\" = :id")
                    .bind("hash", "ABCDEF0123456789".repeat(4))
                    .bind("id", fixture.library().getId())
                    .execute();
        });
        ReconcileFixture.requestFull(fixture.target.getUuid());
        assertThat(reconcile(fixture.target.getUuid(), 10).getApplied()).isEqualTo(1);
        assertThat(ReconcileFixture.owner(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("INHERITED");
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, Integer.MAX_VALUE})
    void rejectsBatchSizeWhoseLookaheadWouldOverflow(final int size) {
        assertThatThrownBy(() -> new ReconcileProjectAssessmentsActivity(size, Duration.ofMinutes(1)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void validatesBackoffAndFaultHookAndAcceptsLargestSafeLookahead() {
        assertThat(new ReconcileProjectAssessmentsActivity(Integer.MAX_VALUE - 1, Duration.ofSeconds(1)))
                .isNotNull();
        for (final Duration backoff : java.util.Arrays.asList(null, Duration.ZERO, Duration.ofSeconds(-1))) {
            assertThatThrownBy(() -> new ReconcileProjectAssessmentsActivity(1, backoff))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("inactiveBackoff must be positive");
        }
        assertThatThrownBy(() -> new ReconcileProjectAssessmentsActivity(1, Duration.ofSeconds(1), null))
                .isInstanceOf(NullPointerException.class)
                .hasMessage("afterWrite must not be null");
    }

    @Test
    void interruptionIsObservedBeforeOpeningTheBatchTransaction() {
        Thread.currentThread().interrupt();
        try {
            assertThatThrownBy(() -> reconcile(UUID.randomUUID(), 1))
                    .isInstanceOf(InterruptedException.class)
                    .hasMessage("Interrupted before assessment reconciliation");
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void existingProjectWithNoWorkOrCompletedWorkIsIdle() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        assertThat(reconcile(fixture.target.getUuid(), 1))
                .isEqualTo(ReconcileProjectAssessmentsRes.getDefaultInstance());
        ReconcileFixture.requestFull(fixture.target.getUuid());
        reconcile(fixture.target.getUuid(), 1);
        final WorkRow completed = ReconcileFixture.work(fixture.target.getUuid());
        assertThat(reconcile(fixture.target.getUuid(), 1))
                .isEqualTo(ReconcileProjectAssessmentsRes.getDefaultInstance());
        assertThat(ReconcileFixture.work(fixture.target.getUuid())).isEqualTo(completed);
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 2})
    void failedCursorOrCompletionBookkeepingRollsBackProjectionRefreshAndIndex(final int libraries) throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, libraries);
        ReconcileFixture.requestFull(fixture.target.getUuid());
        useJdbiTransaction(h -> {
            h.createUpdate("DELETE FROM \"ASSESSMENT_EMBEDDING\" WHERE \"TARGET_PROJECT_ID\" = :id")
                    .bind("id", fixture.target.getId())
                    .execute();
            h.execute("""
                    CREATE FUNCTION assessment_fail_pass_bookkeeping() RETURNS trigger
                    LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'pass bookkeeping failed'; END; $$
                    """);
            h.execute("""
                    CREATE TRIGGER assessment_fail_pass_bookkeeping
                    BEFORE UPDATE OF "CURSOR_COMPONENT_ID", "COMPLETED_REVISION" ON "ASSESSMENT_SYNC_WORK"
                    FOR EACH ROW WHEN (NEW."CURSOR_COMPONENT_ID" IS NOT NULL OR NEW."COMPLETED_REVISION" > 0)
                    EXECUTE FUNCTION assessment_fail_pass_bookkeeping()
                    """);
        });
        final WorkRow before = ReconcileFixture.work(fixture.target.getUuid());
        try {
            assertThatThrownBy(() -> reconcile(fixture.target.getUuid(), 1))
                    .hasStackTraceContaining("pass bookkeeping failed");
            assertThat(ReconcileFixture.work(fixture.target.getUuid())).isEqualTo(before);
            assertThat(ReconcileFixture.state(fixture.library().getId(), fixture.vulnerability.getId()))
                    .isNull();
            assertThat(ReconcileFixture.contributionCount(fixture.library().getId(), fixture.vulnerability.getId()))
                    .isZero();
            final int embeddings = withJdbiHandle(h -> h.createQuery(
                            "SELECT count(*) FROM \"ASSESSMENT_EMBEDDING\" WHERE \"TARGET_PROJECT_ID\" = :id")
                    .bind("id", fixture.target.getId())
                    .mapTo(int.class)
                    .one());
            assertThat(embeddings).isZero();
        } finally {
            useJdbiTransaction(h -> {
                h.execute("DROP TRIGGER assessment_fail_pass_bookkeeping ON \"ASSESSMENT_SYNC_WORK\"");
                h.execute("DROP FUNCTION assessment_fail_pass_bookkeeping()");
            });
        }
        assertThat(reconcile(fixture.target.getUuid(), 1).getApplied()).isEqualTo(1);
    }

    @Test
    void agreeingSourcesCopyOneTupleAndBothExplanations() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.twoSources(qm);
        NotificationTestUtil.createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);
        ReconcileFixture.requestFull(fixture.target.getUuid());

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

        final long componentId = fixture.library().getId();
        final long vulnerabilityId = fixture.vulnerability.getId();
        assertThat(result.getApplied()).isEqualTo(1);
        assertThat(result.getWithdrawn()).isZero();
        assertThat(result.getRefreshRevision()).isEqualTo(1);
        assertThat(result.getHasMore()).isFalse();
        assertThat(ReconcileFixture.state(componentId, vulnerabilityId)).isEqualTo("EXPLOITABLE");
        assertThat(ReconcileFixture.owner(componentId, vulnerabilityId)).isEqualTo("INHERITED");
        assertThat(ReconcileFixture.details(componentId, vulnerabilityId)).isNull();
        assertThat(ReconcileFixture.contributionDetails(componentId, vulnerabilityId))
                .containsExactly(ReconcileFixture.ALPINE_DETAILS, ReconcileFixture.DEBIAN_DETAILS);
        assertThat(ReconcileFixture.copiedCommentTimestamp(componentId, vulnerabilityId))
                .isEqualTo(ReconcileFixture.ALPINE_NOTE_AT);
        assertThat(notificationGroups()).containsExactly("PROJECT_AUDIT_CHANGE");
    }

    @Test
    void conflictingSourcesWithdrawAnInheritedRow() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.twoSources(qm);
        ReconcileFixture.requestFull(fixture.target.getUuid());
        reconcile(fixture.target.getUuid(), 50);
        qm.makeAnalysis(new MakeAnalysisCommand(fixture.debianLibrary, fixture.vulnerability)
                .withState(AnalysisState.NOT_AFFECTED)
                .withDetails("from-debian-disagrees")
                .withOptions(Set.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));
        ReconcileFixture.requestFull(fixture.target.getUuid());

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

        final long componentId = fixture.library().getId();
        final long vulnerabilityId = fixture.vulnerability.getId();
        assertThat(result.getWithdrawn()).isEqualTo(1);
        assertThat(result.getApplied()).isZero();
        assertThat(ReconcileFixture.state(componentId, vulnerabilityId)).isEqualTo("NOT_SET");
        assertThat(ReconcileFixture.owner(componentId, vulnerabilityId)).isEqualTo("NEUTRAL");
        assertThat(ReconcileFixture.details(componentId, vulnerabilityId)).isNull();
        assertThat(ReconcileFixture.contributionCount(componentId, vulnerabilityId))
                .isZero();
    }

    @Test
    void sourceAccessGateWithdrawsAndRestoresInheritance() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        final long componentId = fixture.library().getId();
        final long vulnerabilityId = fixture.vulnerability.getId();
        ReconcileFixture.requestFull(fixture.target.getUuid());
        reconcile(fixture.target.getUuid(), 50);
        assertThat(ReconcileFixture.owner(componentId, vulnerabilityId)).isEqualTo("INHERITED");

        createConfigProperty(ConfigPropertyConstants.ACCESS_MANAGEMENT_ACL_ENABLED, "true");
        final Team productTeam = qm.createTeam("product-team");
        fixture.target.addAccessTeam(productTeam);
        qm.persist(fixture.target);
        ReconcileFixture.requestFull(fixture.target.getUuid());

        reconcile(fixture.target.getUuid(), 50);

        assertThat(ReconcileFixture.state(componentId, vulnerabilityId))
                .as("the product team cannot see the source, so its decision must not reach the product")
                .isEqualTo("NOT_SET");
        assertThat(ReconcileFixture.owner(componentId, vulnerabilityId)).isEqualTo("NEUTRAL");
        assertThat(ReconcileFixture.contributionCount(componentId, vulnerabilityId))
                .isZero();

        final var platform = new Project();
        platform.setName("platform");
        platform.setVersion("all");
        platform.addAccessTeam(productTeam);
        final Project persistedPlatform = qm.persist(platform);
        fixture.alpine.setParent(persistedPlatform);
        qm.persist(fixture.alpine);
        ReconcileFixture.requestFull(fixture.target.getUuid());

        reconcile(fixture.target.getUuid(), 50);

        assertThat(ReconcileFixture.state(componentId, vulnerabilityId))
                .as("access through the source's parent counts")
                .isEqualTo("EXPLOITABLE");
        assertThat(ReconcileFixture.owner(componentId, vulnerabilityId)).isEqualTo("INHERITED");
    }

    @Test
    void analysisWithoutOriginIsUnchanged() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.twoSources(qm);
        qm.makeAnalysis(new MakeAnalysisCommand(fixture.library(), fixture.vulnerability)
                .withState(AnalysisState.IN_TRIAGE)
                .withDetails("keep-me")
                .withOptions(Set.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));
        useJdbiTransaction(handle -> handle.createUpdate("""
                        DELETE FROM "ASSESSMENT_ORIGIN"
                         WHERE "ANALYSIS_ID" IN (
                           SELECT "ID" FROM "ANALYSIS"
                            WHERE "COMPONENT_ID" = :componentId
                              AND "VULNERABILITY_ID" = :vulnerabilityId
                         )
                        """)
                .bind("componentId", fixture.library().getId())
                .bind("vulnerabilityId", fixture.vulnerability.getId())
                .execute());
        ReconcileFixture.requestFull(fixture.target.getUuid());

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

        assertThat(result.getApplied()).isZero();
        assertThat(result.getWithdrawn()).isZero();
        assertThat(result.getSkipped()).isEqualTo(1);
        assertThat(ReconcileFixture.state(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("IN_TRIAGE");
        assertThat(ReconcileFixture.details(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("keep-me");
        assertThat(ReconcileFixture.owner(fixture.library().getId(), fixture.vulnerability.getId()))
                .isNull();
        assertThat(ReconcileFixture.contributionCount(fixture.library().getId(), fixture.vulnerability.getId()))
                .isZero();
    }

    @Test
    void localRowStaysWhenTheSourceChanges() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.twoSources(qm);
        qm.makeAnalysis(new MakeAnalysisCommand(fixture.library(), fixture.vulnerability)
                .withState(AnalysisState.FALSE_POSITIVE)
                .withOptions(Set.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));
        ReconcileFixture.requestFull(fixture.target.getUuid());

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

        assertThat(result.getApplied()).isZero();
        assertThat(result.getRefreshRevision()).isZero();
        assertThat(ReconcileFixture.state(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("FALSE_POSITIVE");
        assertThat(ReconcileFixture.owner(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("LOCAL");
        assertThat(ReconcileFixture.contributionCount(fixture.library().getId(), fixture.vulnerability.getId()))
                .isZero();
    }

    @Test
    void localCommentRemains() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.twoSources(qm);
        qm.makeAnalysis(new MakeAnalysisCommand(fixture.library(), fixture.vulnerability)
                .withDecisionAction(MakeAnalysisCommand.DecisionAction.COMMENT_ONLY)
                .withComment("local-only")
                .withCommenter("pat")
                .withOptions(Set.of(MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));
        ReconcileFixture.requestFull(fixture.target.getUuid());

        reconcile(fixture.target.getUuid(), 50);

        assertThat(ReconcileFixture.state(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("EXPLOITABLE");
        assertThat(ReconcileFixture.owner(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("INHERITED");
        assertThat(ReconcileFixture.localComments(fixture.library().getId(), fixture.vulnerability.getId()))
                .contains("local-only");
    }

    @Test
    void removingOneAgreeingSourceDropsOnlyThatContribution() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.twoSources(qm);
        ReconcileFixture.requestFull(fixture.target.getUuid());
        reconcile(fixture.target.getUuid(), 50);
        useJdbiTransaction(handle -> handle.createUpdate("""
                        DELETE FROM "ANALYSIS" WHERE "ID" = :analysisId
                        """)
                .bind("analysisId", fixture.debianAnalysisId)
                .execute());
        ReconcileFixture.requestFull(fixture.target.getUuid());

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

        assertThat(result.getRefreshRevision()).isZero();
        assertThat(ReconcileFixture.state(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("EXPLOITABLE");
        assertThat(ReconcileFixture.owner(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("INHERITED");
        assertThat(ReconcileFixture.contributionDetails(fixture.library().getId(), fixture.vulnerability.getId()))
                .containsExactly(ReconcileFixture.ALPINE_DETAILS);
    }

    @Test
    void fullPassAndFindingPassBothMoveTheCursor() throws Exception {
        final ReconcileFixture full = ReconcileFixture.oneSource(qm, 2);
        ReconcileFixture.requestFull(full.target.getUuid());
        final long firstComponentId =
                Math.min(full.libraries.get(0).getId(), full.libraries.get(1).getId());
        final long vulnerabilityId = full.vulnerability.getId();

        final ReconcileProjectAssessmentsRes firstPage = reconcile(full.target.getUuid(), 1);

        assertThat(firstPage.getHasMore()).isTrue();
        assertThat(firstPage.getApplied()).isEqualTo(1);
        WorkRow afterFirst = ReconcileFixture.work(full.target.getUuid());
        assertThat(afterFirst).isNotNull();
        assertThat(afterFirst.cursorComponentId()).isEqualTo(firstComponentId);
        assertThat(afterFirst.cursorVulnerabilityId()).isEqualTo(vulnerabilityId);
        assertThat(afterFirst.completedRevision()).isZero();

        final ReconcileProjectAssessmentsRes secondPage = reconcile(full.target.getUuid(), 1);

        assertThat(secondPage.getHasMore()).isFalse();
        assertThat(secondPage.getApplied()).isEqualTo(1);
        final WorkRow afterFull = ReconcileFixture.work(full.target.getUuid());
        assertThat(afterFull).isNotNull();
        assertThat(afterFull.cursorComponentId()).isNull();
        assertThat(afterFull.completedRevision()).isEqualTo(1);
        assertThat(ReconcileFixture.state(full.libraries.get(0).getId(), vulnerabilityId))
                .isEqualTo("EXPLOITABLE");
        assertThat(ReconcileFixture.state(full.libraries.get(1).getId(), vulnerabilityId))
                .isEqualTo("EXPLOITABLE");

        final ReconcileFixture finding = ReconcileFixture.oneSource(qm, 2);
        final long findingVulnerabilityId = finding.vulnerability.getId();
        final long lowerFindingComponentId = Math.min(
                finding.libraries.get(0).getId(), finding.libraries.get(1).getId());
        ReconcileFixture.requestFindings(
                finding.target.getUuid(),
                List.of(
                        new FindingKey(finding.libraries.get(0).getId(), findingVulnerabilityId),
                        new FindingKey(finding.libraries.get(1).getId(), findingVulnerabilityId)));

        final ReconcileProjectAssessmentsRes findingPage = reconcile(finding.target.getUuid(), 1);

        assertThat(findingPage.getHasMore()).isTrue();
        final WorkRow findingCursor = ReconcileFixture.work(finding.target.getUuid());
        assertThat(findingCursor).isNotNull();
        assertThat(findingCursor.activeFull()).isFalse();
        assertThat(findingCursor.cursorComponentId()).isEqualTo(lowerFindingComponentId);
        assertThat(findingCursor.completedRevision()).isZero();

        final ReconcileProjectAssessmentsRes findingDone = reconcile(finding.target.getUuid(), 1);

        assertThat(findingDone.getHasMore()).isFalse();
        final WorkRow findingWork = ReconcileFixture.work(finding.target.getUuid());
        assertThat(findingWork).isNotNull();
        assertThat(findingWork.completedRevision()).isEqualTo(findingWork.requestedRevision());
        assertThat(findingWork.cursorComponentId()).isNull();
    }

    @Test
    void fullPassPagesOnlyFindingsThatCanInherit() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        final var outsider = new Component();
        outsider.setProject(fixture.target);
        outsider.setName("app-lib");
        outsider.setVersion("1.0.0");
        outsider.setClassifier(Classifier.LIBRARY);
        qm.addVulnerability(fixture.vulnerability, qm.persist(outsider), "internal");
        ReconcileFixture.requestFull(fixture.target.getUuid());

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 1);

        assertThat(result.getHasMore()).isFalse();
        assertThat(result.getApplied()).isEqualTo(1);
        assertThat(ReconcileFixture.work(fixture.target.getUuid()).completedRevision())
                .isEqualTo(1);
    }

    @Test
    void theMarkerItselfDoesNotInherit() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        final String markerPurl = "pkg:generic/" + fixture.alpine.getName() + "@" + fixture.alpine.getVersion();
        final long markerId = withJdbiHandle(handle -> handle.createQuery("""
                        UPDATE "COMPONENT"
                           SET "PURL" = :purl
                         WHERE "PROJECT_ID" = :projectId
                           AND "CLASSIFIER" = 'OPERATING_SYSTEM'
                        RETURNING "ID"
                        """)
                .bind("purl", markerPurl)
                .bind("projectId", fixture.target.getId())
                .mapTo(long.class)
                .one());
        qm.getPersistenceManager().evictAll();
        final Component marker = qm.getObjectById(Component.class, markerId);
        qm.addVulnerability(fixture.vulnerability, marker, "internal");
        final var sourceMarker = new Component();
        sourceMarker.setProject(fixture.alpine);
        sourceMarker.setName(fixture.alpine.getName());
        sourceMarker.setVersion(fixture.alpine.getVersion());
        sourceMarker.setPurl(markerPurl);
        final Component persistedSourceMarker = qm.createComponent(sourceMarker, false);
        qm.addVulnerability(fixture.vulnerability, persistedSourceMarker, "internal");
        qm.makeAnalysis(new MakeAnalysisCommand(persistedSourceMarker, fixture.vulnerability)
                .withState(AnalysisState.EXPLOITABLE)
                .withOptions(Set.of(MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));
        ReconcileFixture.requestFull(fixture.target.getUuid());

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 1);
        assertThat(result.getApplied()).isEqualTo(1);
        assertThat(result.getHasMore())
                .as("the marker finding must not consume a full-pass page")
                .isFalse();

        assertThat(ReconcileFixture.owner(fixture.library().getId(), fixture.vulnerability.getId()))
                .isEqualTo("INHERITED");
        assertThat(ReconcileFixture.owner(markerId, fixture.vulnerability.getId()))
                .isNotEqualTo("INHERITED");
    }

    @Test
    void inheritedSourceRowIsNotPassedOn() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        useJdbiTransaction(handle -> handle.createUpdate("""
                        INSERT INTO "ASSESSMENT_ORIGIN" ("ANALYSIS_ID", "OWNER")
                        VALUES (:analysisId, 'INHERITED')
                        ON CONFLICT ("ANALYSIS_ID") DO UPDATE
                        SET "OWNER" = 'INHERITED'
                        """)
                .bind("analysisId", fixture.alpineAnalysisId)
                .execute());
        ReconcileFixture.requestFull(fixture.target.getUuid());

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

        assertThat(result.getApplied()).isZero();
        assertThat(ReconcileFixture.state(fixture.library().getId(), fixture.vulnerability.getId()))
                .isNull();
    }

    @Test
    void deletingTheTargetRemovesItsWork() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        ReconcileFixture.requestFull(fixture.target.getUuid());
        useJdbiTransaction(handle -> handle.attach(ProjectDao.class).deleteProject(fixture.target.getUuid()));
        assertThat(ReconcileFixture.work(fixture.target.getUuid())).isNull();

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

        assertThat(result.getTargetDeleted()).isTrue();
        assertThat(result.getHasMore()).isFalse();
    }

    @Test
    void workRequestedAfterTheTargetWasDeletedIsRemovedWhenReconciled() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        useJdbiTransaction(handle -> handle.attach(ProjectDao.class).deleteProject(fixture.target.getUuid()));
        ReconcileFixture.requestFull(fixture.target.getUuid());
        assertThat(ReconcileFixture.work(fixture.target.getUuid())).isNotNull();

        final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

        assertThat(result.getTargetDeleted()).isTrue();
        assertThat(ReconcileFixture.work(fixture.target.getUuid())).isNull();
    }

    @Test
    void captureModeAppliesNothingAndLeavesTheRevisionPending() throws Exception {
        final ReconcileFixture fixture = ReconcileFixture.oneSource(qm, 1);
        ReconcileFixture.requestFull(fixture.target.getUuid());
        MemoryConfigSource.setProperty(ConfigKeys.ASSESSMENT_SYNC_MODE, "CAPTURE");
        final Instant before = Instant.now();
        try {
            final ReconcileProjectAssessmentsRes result = reconcile(fixture.target.getUuid(), 50);

            assertThat(result.getHasMore()).isFalse();
            assertThat(result.getApplied()).isZero();
            assertThat(result.getTargetDeleted()).isFalse();
            assertThat(ReconcileFixture.state(fixture.library().getId(), fixture.vulnerability.getId()))
                    .isNull();
            final WorkRow work = ReconcileFixture.work(fixture.target.getUuid());
            assertThat(work).isNotNull();
            assertThat(work.requestedRevision()).isEqualTo(1);
            assertThat(work.completedRevision()).isZero();
            assertThat(work.nextDispatchAt()).isAfter(before.plus(Duration.ofMinutes(9)));
        } finally {
            MemoryConfigSource.removeProperty(ConfigKeys.ASSESSMENT_SYNC_MODE);
        }
    }

    @Test
    void projectionWriteRollsBackWithTheBatch() {
        final ReconcileFixture fixture = ReconcileFixture.twoSources(qm);
        NotificationTestUtil.createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);
        ReconcileFixture.requestFull(fixture.target.getUuid());
        final var failingAfterWrite = new ReconcileProjectAssessmentsActivity(50, Duration.ofMinutes(10), () -> {
            throw new IllegalStateException("forced assessment reconciliation failure");
        });

        assertThatThrownBy(() -> failingAfterWrite.execute(
                        CONTEXT,
                        SynchronizeProjectAssessmentsArg.newBuilder()
                                .setProjectUuid(fixture.target.getUuid().toString())
                                .build()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("forced assessment reconciliation failure");

        assertThat(ReconcileFixture.state(fixture.library().getId(), fixture.vulnerability.getId()))
                .isNull();
        assertThat(ReconcileFixture.contributionCount(fixture.library().getId(), fixture.vulnerability.getId()))
                .isZero();
        assertThat(notificationGroups()).isEmpty();
        final WorkRow work = ReconcileFixture.work(fixture.target.getUuid());
        assertThat(work).isNotNull();
        assertThat(work.completedRevision()).isZero();
        assertThat(work.activeRevision()).isNull();
        assertThat(work.cursorComponentId()).isNull();
        assertThat(work.refreshRequested()).isZero();
    }

    private static ReconcileProjectAssessmentsRes reconcile(final UUID targetUuid, final int batchSize)
            throws Exception {
        final var activity = new ReconcileProjectAssessmentsActivity(batchSize, Duration.ofMinutes(10));
        return activity.execute(
                CONTEXT,
                SynchronizeProjectAssessmentsArg.newBuilder()
                        .setProjectUuid(targetUuid.toString())
                        .build());
    }

    private static List<String> notificationGroups() {
        return withJdbiHandle(
                handle -> handle.createQuery("""
                        SELECT "GROUP"
                          FROM "NOTIFICATION_OUTBOX"
                         ORDER BY "GROUP"
                        """).mapTo(String.class).list());
    }
}
