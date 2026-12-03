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
package org.dependencytrack.resources.v1;

import alpine.model.ManagedUser;
import alpine.server.auth.SessionTokenService;
import alpine.server.filters.ApiFilter;
import alpine.server.filters.AuthFeature;
import org.apache.http.HttpStatus;
import org.dependencytrack.JerseyTestExtension;
import org.dependencytrack.ResourceTest;
import org.dependencytrack.assessmentsync.AssessmentChange;
import org.dependencytrack.assessmentsync.AssessmentReason;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.common.ConfigKeys;
import org.dependencytrack.common.datasource.DataSourceRegistry;
import org.dependencytrack.model.Analysis;
import org.dependencytrack.model.AnalysisJustification;
import org.dependencytrack.model.AnalysisResponse;
import org.dependencytrack.model.AnalysisState;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Severity;
import org.dependencytrack.model.Vulnerability;
import org.dependencytrack.notification.NotificationScope;
import org.dependencytrack.persistence.command.MakeAnalysisCommand;
import org.dependencytrack.policy.vulnerability.VulnerabilityPolicy;
import org.dependencytrack.policy.vulnerability.VulnerabilityPolicyAnalysis;
import org.dependencytrack.policy.vulnerability.VulnerabilityPolicyDao;
import org.dependencytrack.policy.vulnerability.VulnerabilityPolicyDao.VulnPolicyIdentityRow;
import org.dependencytrack.resources.v1.vo.AnalysisRequest;
import org.dependencytrack.support.config.source.memory.MemoryConfigSource;
import org.glassfish.jersey.server.ResourceConfig;
import org.jdbi.v3.core.statement.SqlLogger;
import org.jdbi.v3.core.statement.SqlStatements;
import org.jdbi.v3.core.statement.StatementContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.math.BigDecimal;
import java.sql.SQLException;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static org.assertj.core.api.Assertions.assertThat;
import static org.dependencytrack.assessmentsync.AssessmentSyncTestSupport.recordedChanges;
import static org.dependencytrack.notification.NotificationTestUtil.createCatchAllNotificationRule;
import static org.dependencytrack.notification.NotificationTestUtil.getNotificationOutbox;
import static org.dependencytrack.notification.proto.v1.Group.GROUP_PROJECT_AUDIT_CHANGE;
import static org.dependencytrack.notification.proto.v1.Level.LEVEL_INFORMATIONAL;
import static org.dependencytrack.notification.proto.v1.Scope.SCOPE_PORTFOLIO;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.createJdbi;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.useJdbiHandle;
import static org.dependencytrack.persistence.jdbi.JdbiFactory.withJdbiHandle;

class AnalysisResourceTest extends ResourceTest {

    @RegisterExtension
    static JerseyTestExtension jersey = new JerseyTestExtension(
            new ResourceConfig(AnalysisResource.class).register(ApiFilter.class).register(AuthFeature.class));

    @Test
    void sourceOnlyAccessCannotReadTheTargetAndSourceRevocationHidesItsProvenance() {
        enablePortfolioAccessControl();
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFromALiveSource();
        final UUID sourceUuid = withJdbiHandle(h -> h.createQuery(
                        "SELECT \"SOURCE_PROJECT_UUID\" FROM \"ASSESSMENT_SOURCE_CONTRIBUTION\" WHERE \"TARGET_ANALYSIS_ID\" = :id")
                .bind("id", fixture.analysisId())
                .mapTo(UUID.class)
                .one());
        final Project source = qm.getObjectByUuid(Project.class, sourceUuid.toString());
        source.addAccessTeam(super.team);
        qm.persist(source);
        try (Response denied = jersey.target(V1_ANALYSIS)
                .queryParam("component", fixture.component().getUuid())
                .queryParam("vulnerability", fixture.vulnerability().getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get()) {
            assertThat(denied.getStatus()).isEqualTo(HttpStatus.SC_FORBIDDEN);
            assertThat(getPlainTextBody(denied)).doesNotContain("copied", sourceUuid.toString());
        }
        fixture.project().addAccessTeam(super.team);
        qm.persist(fixture.project());
        assertThat(getAnalysis(fixture).getJsonArray("sourceAssessments")).hasSize(1);
        source.removeAccessTeam(super.team);
        qm.persist(source);
        final JsonObject after = getAnalysis(fixture);
        assertThat(after.getString("analysisState")).isEqualTo("NOT_AFFECTED");
        assertThat(after.getBoolean("isSuppressed")).isTrue();
        assertThat(after.containsKey("sourceAssessments")).isFalse();
        assertThat(after.toString()).doesNotContain("copied", sourceUuid.toString(), "Acme Source");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void retrievalUsesOneDecisionSnapshotAndHandlesConcurrentDeletion(final boolean deleted) {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFinding();
        final var jdbi = createJdbi();
        final var previous = jdbi.getConfig(SqlStatements.class).getSqlLogger();
        final var changed = new AtomicBoolean();
        jdbi.setSqlLogger(new SqlLogger() {
            @Override
            public void logBeforeExecution(final StatementContext ctx) {
                if (ctx.getRenderedSql().contains("o.\"DECISION_VERSION\"")
                        && ctx.getRenderedSql().contains("FROM \"ANALYSIS\" AS a")
                        && changed.compareAndSet(false, true)) {
                    final String sql = deleted ? "DELETE FROM \"ANALYSIS\" WHERE \"ID\" = ?" : """
                            WITH changed AS (
                              UPDATE "ANALYSIS" SET "STATE" = 'EXPLOITABLE', "SUPPRESSED" = FALSE,
                                     "CVSSV3SCORE" = 3.2, "DETAILS" = 'latest explanation'
                               WHERE "ID" = ? RETURNING "ID"
                            )
                            UPDATE "ASSESSMENT_ORIGIN" SET "OWNER" = 'LOCAL', "DECISION_VERSION" = 5
                             WHERE "ANALYSIS_ID" IN (SELECT "ID" FROM changed)
                            """;
                    try (var writer = DataSourceRegistry.getInstance()
                                    .getDefault()
                                    .getConnection();
                            var statement = writer.prepareStatement(sql)) {
                        statement.setLong(1, fixture.analysisId());
                        statement.executeUpdate();
                    } catch (SQLException e) {
                        throw new IllegalStateException(e);
                    }
                }
            }
        });
        try (Response response = jersey.target(V1_ANALYSIS)
                .queryParam("component", fixture.component().getUuid())
                .queryParam("vulnerability", fixture.vulnerability().getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class)) {
            assertThat(changed).isTrue();
            assertThat(response.getStatus()).isEqualTo(deleted ? HttpStatus.SC_NOT_FOUND : HttpStatus.SC_OK);
            if (!deleted) {
                final JsonObject body = parseJsonObject(response);
                assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(5);
                assertThat(body.getString("analysisState")).isEqualTo("EXPLOITABLE");
                assertThat(body.getBoolean("isSuppressed")).isFalse();
                assertThat(body.getJsonNumber("cvssV3Score").bigDecimalValue()).isEqualByComparingTo("3.2");
                assertThat(body.getString("analysisDetails")).isEqualTo("latest explanation");
            }
        } finally {
            jdbi.setSqlLogger(previous);
        }
    }

    @Test
    void retrieveAnalysisTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        qm.makeAnalysis(new MakeAnalysisCommand(component, vulnerability)
                .withState(AnalysisState.NOT_AFFECTED)
                .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)
                .withResponse(AnalysisResponse.WILL_NOT_FIX)
                .withDetails("Analysis details here")
                .withSuppress(true)
                .withCommenter("Jane Doe")
                .withComment("Analysis comment here")
                .withOptions(EnumSet.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));

        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("project", project.getUuid())
                .queryParam("component", component.getUuid())
                .queryParam("vulnerability", vulnerability.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "analysisState": "NOT_AFFECTED",
                  "analysisJustification": "CODE_NOT_REACHABLE",
                  "analysisResponse": "WILL_NOT_FIX",
                  "analysisDetails": "Analysis details here",
                  "analysisComments": [
                    {
                      "timestamp": "${json-unit.any-number}",
                      "comment": "Analysis comment here",
                      "commenter": "Jane Doe"
                    }
                  ],
                  "isSuppressed": true,
                  "decisionOrigin": "LOCAL",
                  "decisionVersion": 1
                }
                """);
    }

    @Test
    void retrieveAnalysisWithSeverityAndScoresTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        qm.makeAnalysis(new MakeAnalysisCommand(component, vulnerability)
                .withState(AnalysisState.EXPLOITABLE)
                .withOwasp("OWASP/K9:M1:O0:Z2/D1:X1:W1:L1/C1:I1:A1:T1/F1:R1:S1:P1/", new BigDecimal("4.5"))
                .withOptions(EnumSet.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));

        final Analysis analysis = qm.getAnalysis(component, vulnerability);
        analysis.setSeverity(Severity.MEDIUM);
        analysis.setCvssV2Vector("AV:N/AC:L/Au:N/C:P/I:P/A:P");
        analysis.setCvssV2Score(new BigDecimal("7.5"));
        analysis.setCvssV3Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        analysis.setCvssV3Score(new BigDecimal("9.8"));
        analysis.setCvssV4Vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");
        analysis.setCvssV4Score(new BigDecimal("9.3"));
        qm.persist(analysis);

        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("project", project.getUuid())
                .queryParam("component", component.getUuid())
                .queryParam("vulnerability", vulnerability.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "analysisState": "EXPLOITABLE",
                  "analysisJustification": "NOT_SET",
                  "analysisResponse": "NOT_SET",
                  "analysisComments": [],
                  "isSuppressed": false,
                  "severity": "MEDIUM",
                  "cvssV2Vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
                  "cvssV2Score": 7.5,
                  "cvssV3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                  "cvssV3Score": 9.8,
                  "cvssV4Vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                  "cvssV4Score": 9.3,
                  "owaspVector": "OWASP/K9:M1:O0:Z2/D1:X1:W1:L1/C1:I1:A1:T1/F1:R1:S1:P1/",
                  "owaspScore": 4.5,
                  "decisionOrigin": "LOCAL",
                  "decisionVersion": 1
                }
                """);
    }

    @Test
    void retrieveAnalysisWithoutExistingAnalysisTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("project", project.getUuid())
                .queryParam("component", component.getUuid())
                .queryParam("vulnerability", vulnerability.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_NOT_FOUND);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
        assertThat(getPlainTextBody(response)).isEqualTo("No analysis exists.");
    }

    @Test
    void noAnalysisExists() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("2.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-003");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("component", component.getUuid())
                .queryParam("vulnerability", vulnerability.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_NOT_FOUND);
        assertThat(getPlainTextBody(response)).isEqualTo("No analysis exists.");
    }

    @Test
    void retrieveAnalysisWithProjectNotFoundTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("project", UUID.randomUUID())
                .queryParam("component", component.getUuid())
                .queryParam("vulnerability", vulnerability.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_NOT_FOUND);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
        assertThat(getPlainTextBody(response)).isEqualTo("The project could not be found.");
    }

    @Test
    void retrieveAnalysisWithComponentNotFoundTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("project", project.getUuid())
                .queryParam("component", UUID.randomUUID())
                .queryParam("vulnerability", vulnerability.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_NOT_FOUND);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
        assertThat(getPlainTextBody(response)).isEqualTo("The component could not be found.");
    }

    @Test
    void retrieveAnalysisWithVulnerabilityNotFoundTest() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("project", project.getUuid())
                .queryParam("component", component.getUuid())
                .queryParam("vulnerability", UUID.randomUUID())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_NOT_FOUND);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
        assertThat(getPlainTextBody(response)).isEqualTo("The vulnerability could not be found.");
    }

    @Test
    void retrieveAnalysisUnauthorizedTest() {
        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("project", UUID.randomUUID())
                .queryParam("component", UUID.randomUUID())
                .queryParam("vulnerability", UUID.randomUUID())
                .request()
                .header(X_API_KEY, apiKey)
                .get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_FORBIDDEN);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
    }

    @Test
    void retrieveAnalysisWithAclTest() {
        enablePortfolioAccessControl();

        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("INT-001");
        vuln.setSource(Vulnerability.Source.INTERNAL);
        qm.persist(vuln);

        qm.makeAnalysis(new MakeAnalysisCommand(component, vuln)
                .withState(AnalysisState.NOT_AFFECTED)
                .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)
                .withResponse(AnalysisResponse.WILL_NOT_FIX)
                .withDetails("Analysis details here")
                .withSuppress(true));

        final Supplier<Response> responseSupplier = () -> jersey.target(V1_ANALYSIS)
                .queryParam("component", component.getUuid())
                .queryParam("vulnerability", vuln.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        Response response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_FORBIDDEN);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);

        project.addAccessTeam(super.team);

        response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
    }

    @Test
    void updateAnalysisCreateNewTest() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);

        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                component.getUuid().toString(),
                vulnerability.getUuid().toString(),
                AnalysisState.NOT_AFFECTED,
                AnalysisJustification.CODE_NOT_REACHABLE,
                AnalysisResponse.WILL_NOT_FIX,
                "Analysis details here",
                "Analysis comment here",
                true,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "analysisState": "NOT_AFFECTED",
                  "analysisJustification": "CODE_NOT_REACHABLE",
                  "analysisResponse": "WILL_NOT_FIX",
                  "analysisDetails": "Analysis details here",
                  "analysisComments": [
                    {
                      "timestamp": "${json-unit.any-number}",
                      "comment": "Analysis: NOT_SET → NOT_AFFECTED",
                      "commenter": "Test Users"
                    },
                    {
                      "timestamp": "${json-unit.any-number}",
                      "comment": "Justification: NOT_SET → CODE_NOT_REACHABLE",
                      "commenter": "Test Users"
                    },
                    {
                      "timestamp": "${json-unit.any-number}",
                      "comment": "Vendor Response: NOT_SET → WILL_NOT_FIX",
                      "commenter": "Test Users"
                    },
                    {
                      "timestamp": "${json-unit.any-number}",
                      "comment": "Details: Analysis details here",
                      "commenter": "Test Users"
                    },
                    {
                      "timestamp": "${json-unit.any-number}",
                      "comment": "Suppressed",
                      "commenter": "Test Users"
                    },
                    {
                      "timestamp": "${json-unit.any-number}",
                      "comment": "Analysis comment here",
                      "commenter": "Test Users"
                    }
                  ],
                  "isSuppressed": true,
                  "decisionOrigin": "LOCAL",
                  "decisionVersion": 1
                }
                """);

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getScope()).isEqualTo(SCOPE_PORTFOLIO);
            assertThat(notification.getGroup()).isEqualTo(GROUP_PROJECT_AUDIT_CHANGE);
            assertThat(notification.getLevel()).isEqualTo(LEVEL_INFORMATIONAL);
            assertThat(notification.getTitle()).isEqualTo("Analysis Decision: NOT_AFFECTED");
            assertThat(notification.getContent())
                    .isEqualTo("An analysis decision was made to a finding affecting a project");
        });
    }

    @Test
    void updateAnalysisCreateNewWithUserTest() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);

        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        ManagedUser testUser = qm.createManagedUser("testuser", TEST_USER_PASSWORD_HASH);
        String sessionToken = new SessionTokenService().createSession(testUser.getId());
        qm.addUserToTeam(testUser, team);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                component.getUuid().toString(),
                vulnerability.getUuid().toString(),
                AnalysisState.NOT_AFFECTED,
                AnalysisJustification.CODE_NOT_REACHABLE,
                AnalysisResponse.WILL_NOT_FIX,
                "Analysis details here",
                "Analysis comment here",
                true,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header("Authorization", "Bearer " + sessionToken)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson).isNotNull();
        assertThat(responseJson.getString("analysisState")).isEqualTo(AnalysisState.NOT_AFFECTED.name());
        assertThat(responseJson.getString("analysisJustification"))
                .isEqualTo(AnalysisJustification.CODE_NOT_REACHABLE.name());
        assertThat(responseJson.getString("analysisResponse")).isEqualTo(AnalysisResponse.WILL_NOT_FIX.name());
        assertThat(responseJson.getString("analysisDetails")).isEqualTo("Analysis details here");
        assertThat(responseJson.getJsonArray("analysisComments")).hasSize(6);
        assertThat(responseJson.getJsonArray("analysisComments").getJsonObject(0))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Analysis: NOT_SET → NOT_AFFECTED"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("testuser"));
        assertThat(responseJson.getJsonArray("analysisComments").getJsonObject(1))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Justification: NOT_SET → CODE_NOT_REACHABLE"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("testuser"));
        assertThat(responseJson.getJsonArray("analysisComments").getJsonObject(2))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Vendor Response: NOT_SET → WILL_NOT_FIX"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("testuser"));
        assertThat(responseJson.getJsonArray("analysisComments").getJsonObject(3))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Details: Analysis details here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("testuser"));
        assertThat(responseJson.getJsonArray("analysisComments").getJsonObject(4))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Suppressed"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("testuser"));
        assertThat(responseJson.getJsonArray("analysisComments").getJsonObject(5))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Analysis comment here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("testuser"));
        assertThat(responseJson.getBoolean("isSuppressed")).isTrue();

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getScope()).isEqualTo(SCOPE_PORTFOLIO);
            assertThat(notification.getGroup()).isEqualTo(GROUP_PROJECT_AUDIT_CHANGE);
            assertThat(notification.getLevel()).isEqualTo(LEVEL_INFORMATIONAL);
            assertThat(notification.getTitle()).isEqualTo("Analysis Decision: NOT_AFFECTED");
            assertThat(notification.getContent())
                    .isEqualTo("An analysis decision was made to a finding affecting a project");
        });
    }

    @Test
    void updateAnalysisCreateNewWithEmptyRequestTest() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                component.getUuid().toString(),
                vulnerability.getUuid().toString(),
                null,
                null,
                null,
                null,
                null,
                null,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson).isNotNull();
        assertThat(responseJson.getString("analysisState")).isEqualTo(AnalysisState.NOT_SET.name());
        assertThat(responseJson.getString("analysisJustification")).isEqualTo(AnalysisJustification.NOT_SET.name());
        assertThat(responseJson.getString("analysisResponse")).isEqualTo(AnalysisResponse.NOT_SET.name());
        assertThat(responseJson.getJsonString("analysisDetails")).isNull();
        assertThat(responseJson.getJsonArray("analysisComments")).isEmpty();
        assertThat(responseJson.getBoolean("isSuppressed")).isFalse();

        assertThat(getNotificationOutbox()).isEmpty();
    }

    @Test
    void updateAnalysisUpdateExistingTest() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);

        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        qm.makeAnalysis(new MakeAnalysisCommand(component, vulnerability)
                .withState(AnalysisState.NOT_AFFECTED)
                .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)
                .withResponse(AnalysisResponse.WILL_NOT_FIX)
                .withDetails("Analysis details here")
                .withSuppress(true)
                .withCommenter("Jane Doe")
                .withComment("Analysis comment here")
                .withOptions(EnumSet.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                component.getUuid().toString(),
                vulnerability.getUuid().toString(),
                AnalysisState.EXPLOITABLE,
                AnalysisJustification.NOT_SET,
                AnalysisResponse.UPDATE,
                "New analysis details here",
                "New analysis comment here",
                false,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson).isNotNull();
        assertThat(responseJson.getString("analysisState")).isEqualTo(AnalysisState.EXPLOITABLE.name());
        assertThat(responseJson.getString("analysisJustification")).isEqualTo(AnalysisJustification.NOT_SET.name());
        assertThat(responseJson.getString("analysisResponse")).isEqualTo(AnalysisResponse.UPDATE.name());
        assertThat(responseJson.getString("analysisDetails")).isEqualTo("New analysis details here");

        final JsonArray analysisComments = responseJson.getJsonArray("analysisComments");
        assertThat(analysisComments).hasSize(7);
        assertThat(analysisComments.getJsonObject(0))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Analysis comment here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Jane Doe"));
        assertThat(analysisComments.getJsonObject(1))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Analysis: NOT_AFFECTED → EXPLOITABLE"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(2))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Justification: CODE_NOT_REACHABLE → NOT_SET"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(3))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Vendor Response: WILL_NOT_FIX → UPDATE"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(4))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Details: New analysis details here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(5))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Unsuppressed"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(6))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("New analysis comment here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(responseJson.getBoolean("isSuppressed")).isFalse();

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getScope()).isEqualTo(SCOPE_PORTFOLIO);
            assertThat(notification.getGroup()).isEqualTo(GROUP_PROJECT_AUDIT_CHANGE);
            assertThat(notification.getLevel()).isEqualTo(LEVEL_INFORMATIONAL);
            assertThat(notification.getTitle()).isEqualTo("Analysis Decision: EXPLOITABLE");
            assertThat(notification.getContent())
                    .isEqualTo("An analysis decision was made to a finding affecting a project");
        });
    }

    @Test
    void updateAnalysisWithNoChangesTest() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        qm.makeAnalysis(new MakeAnalysisCommand(component, vulnerability)
                .withState(AnalysisState.NOT_AFFECTED)
                .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)
                .withResponse(AnalysisResponse.WILL_NOT_FIX)
                .withDetails("Analysis details here")
                .withSuppress(true)
                .withCommenter("Jane Doe")
                .withComment("Analysis comment here")
                .withOptions(EnumSet.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                component.getUuid().toString(),
                vulnerability.getUuid().toString(),
                AnalysisState.NOT_AFFECTED,
                AnalysisJustification.CODE_NOT_REACHABLE,
                AnalysisResponse.WILL_NOT_FIX,
                "Analysis details here",
                null,
                true,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson).isNotNull();
        assertThat(responseJson.getString("analysisState")).isEqualTo(AnalysisState.NOT_AFFECTED.name());
        assertThat(responseJson.getString("analysisJustification"))
                .isEqualTo(AnalysisJustification.CODE_NOT_REACHABLE.name());
        assertThat(responseJson.getString("analysisResponse")).isEqualTo(AnalysisResponse.WILL_NOT_FIX.name());
        assertThat(responseJson.getString("analysisDetails")).isEqualTo("Analysis details here");

        final JsonArray analysisComments = responseJson.getJsonArray("analysisComments");
        assertThat(analysisComments).hasSize(1);
        assertThat(analysisComments.getJsonObject(0))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Analysis comment here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Jane Doe"));

        assertThat(getNotificationOutbox()).isEmpty();
    }

    @Test
    void updateAnalysisUpdateExistingWithEmptyRequestTest() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);

        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        qm.makeAnalysis(new MakeAnalysisCommand(component, vulnerability)
                .withState(AnalysisState.NOT_AFFECTED)
                .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)
                .withResponse(AnalysisResponse.WILL_NOT_FIX)
                .withDetails("Analysis details here")
                .withSuppress(true)
                .withCommenter("Jane Doe")
                .withComment("Analysis comment here")
                .withOptions(EnumSet.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                component.getUuid().toString(),
                vulnerability.getUuid().toString(),
                null,
                null,
                null,
                null,
                null,
                null,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson).isNotNull();
        assertThat(responseJson.getString("analysisState")).isEqualTo(AnalysisState.NOT_SET.name());
        assertThat(responseJson.getString("analysisJustification")).isEqualTo(AnalysisJustification.NOT_SET.name());
        assertThat(responseJson.getString("analysisResponse")).isEqualTo(AnalysisResponse.NOT_SET.name());
        assertThat(responseJson.getString("analysisDetails")).isEqualTo("Analysis details here");

        final JsonArray analysisComments = responseJson.getJsonArray("analysisComments");
        assertThat(analysisComments).hasSize(4);
        assertThat(analysisComments.getJsonObject(0))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Analysis comment here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Jane Doe"));
        assertThat(analysisComments.getJsonObject(1))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Analysis: NOT_AFFECTED → NOT_SET"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(2))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Justification: CODE_NOT_REACHABLE → NOT_SET"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(3))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Vendor Response: WILL_NOT_FIX → NOT_SET"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getScope()).isEqualTo(SCOPE_PORTFOLIO);
            assertThat(notification.getGroup()).isEqualTo(GROUP_PROJECT_AUDIT_CHANGE);
            assertThat(notification.getLevel()).isEqualTo(LEVEL_INFORMATIONAL);
            assertThat(notification.getTitle()).isEqualTo("Analysis Decision: NOT_SET");
            assertThat(notification.getContent())
                    .isEqualTo("An analysis decision was made to a finding affecting a project");
        });
    }

    @Test
    void updateAnalysisWithComponentNotFoundTest() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                UUID.randomUUID().toString(),
                vulnerability.getUuid().toString(),
                AnalysisState.NOT_AFFECTED,
                AnalysisJustification.CODE_NOT_REACHABLE,
                AnalysisResponse.WILL_NOT_FIX,
                "Analysis details here",
                "Analysis comment here",
                true,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_NOT_FOUND);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
        assertThat(getPlainTextBody(response)).isEqualTo("The component could not be found.");
    }

    @Test
    void updateAnalysisWithVulnerabilityNotFoundTest() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                component.getUuid().toString(),
                UUID.randomUUID().toString(),
                AnalysisState.NOT_AFFECTED,
                AnalysisJustification.CODE_NOT_REACHABLE,
                AnalysisResponse.WILL_NOT_FIX,
                "Analysis details here",
                "Analysis comment here",
                true,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_NOT_FOUND);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
        assertThat(getPlainTextBody(response)).isEqualTo("The vulnerability could not be found.");
    }

    // Test the scenario where an analysis was created with Dependency-Track <= 4.3.6,
    // before the additional fields "analysisJustification" and "analysisResponse" were introduced.
    // Performing an analysis with those request fields set in >= 4.4.0 then resulted in NPEs,
    // see https://github.com/DependencyTrack/dependency-track/issues/1409
    @Test
    void updateAnalysisIssue1409Test() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);

        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);

        final var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        qm.createComponent(component, false);

        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-001");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability.setComponents(List.of(component));
        vulnerability = qm.createVulnerability(vulnerability);

        qm.makeAnalysis(new MakeAnalysisCommand(component, vulnerability)
                .withState(AnalysisState.IN_TRIAGE)
                .withOptions(EnumSet.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));

        final var analysisRequest = new AnalysisRequest(
                project.getUuid().toString(),
                component.getUuid().toString(),
                vulnerability.getUuid().toString(),
                AnalysisState.NOT_AFFECTED,
                AnalysisJustification.PROTECTED_BY_MITIGATING_CONTROL,
                AnalysisResponse.UPDATE,
                "New analysis details here",
                "New analysis comment here",
                false,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        final JsonObject responseJson = parseJsonObject(response);
        assertThat(responseJson).isNotNull();
        assertThat(responseJson.getString("analysisState")).isEqualTo(AnalysisState.NOT_AFFECTED.name());
        assertThat(responseJson.getString("analysisJustification"))
                .isEqualTo(AnalysisJustification.PROTECTED_BY_MITIGATING_CONTROL.name());
        assertThat(responseJson.getString("analysisResponse")).isEqualTo(AnalysisResponse.UPDATE.name());
        assertThat(responseJson.getString("analysisDetails")).isEqualTo("New analysis details here");

        final JsonArray analysisComments = responseJson.getJsonArray("analysisComments");
        assertThat(analysisComments).hasSize(5);
        assertThat(analysisComments.getJsonObject(0))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Analysis: IN_TRIAGE → NOT_AFFECTED"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(1))
                .hasFieldOrPropertyWithValue(
                        "comment", Json.createValue("Justification: NOT_SET → PROTECTED_BY_MITIGATING_CONTROL"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(2))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Vendor Response: NOT_SET → UPDATE"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(3))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("Details: New analysis details here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(analysisComments.getJsonObject(4))
                .hasFieldOrPropertyWithValue("comment", Json.createValue("New analysis comment here"))
                .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
        assertThat(responseJson.getBoolean("isSuppressed")).isFalse();

        assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
            assertThat(notification.getScope()).isEqualTo(SCOPE_PORTFOLIO);
            assertThat(notification.getGroup()).isEqualTo(GROUP_PROJECT_AUDIT_CHANGE);
            assertThat(notification.getLevel()).isEqualTo(LEVEL_INFORMATIONAL);
            assertThat(notification.getTitle()).isEqualTo("Analysis Decision: NOT_AFFECTED");
            assertThat(notification.getContent())
                    .isEqualTo("An analysis decision was made to a finding affecting a project");
        });
    }

    @Test
    void updateAnalysisUnauthorizedTest() {
        final var analysisRequest = new AnalysisRequest(
                UUID.randomUUID().toString(),
                UUID.randomUUID().toString(),
                UUID.randomUUID().toString(),
                AnalysisState.NOT_AFFECTED,
                AnalysisJustification.PROTECTED_BY_MITIGATING_CONTROL,
                AnalysisResponse.UPDATE,
                "Analysis details here",
                "Analysis comment here",
                false,
                AnalysisRequest.DecisionAction.AUTO,
                null);

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(analysisRequest, MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_FORBIDDEN);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
    }

    @Test
    void updateAnalysisWithAclTest() {
        enablePortfolioAccessControl();

        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("INT-001");
        vuln.setSource(Vulnerability.Source.INTERNAL);
        qm.persist(vuln);

        final Supplier<Response> responseSupplier = () -> jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.json(
                        /* language=JSON */ """
                        {
                          "project": "%s",
                          "component": "%s",
                          "vulnerability": "%s",
                          "comment": "bar"
                        }
                        """.formatted(project.getUuid(), component.getUuid(), vuln.getUuid())));

        Response response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_FORBIDDEN);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
        assertThatJson(getPlainTextBody(response)).isEqualTo(/* language=JSON */ """
                {
                  "status": 403,
                  "title": "Project access denied",
                  "detail": "Access to the requested project is forbidden"
                }
                """);

        project.addAccessTeam(super.team);

        response = responseSupplier.get();
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();
    }

    @Test
    void updateAnalysisWithAssociatedVulnerabilityPolicyTest() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);

        final var project = new Project();
        project.setName("acme-app");
        qm.persist(project);

        final var component = new Component();
        component.setProject(project);
        component.setName("acme-lib");
        qm.persist(component);

        final var vuln = new Vulnerability();
        vuln.setVulnId("CVE-123");
        vuln.setSource(Vulnerability.Source.NVD);
        qm.persist(vuln);

        qm.addVulnerability(vuln, component, "internal");
        final long analysisId = qm.makeAnalysis(new MakeAnalysisCommand(component, vuln)
                .withState(AnalysisState.NOT_AFFECTED)
                .withSuppress(true));

        final VulnPolicyIdentityRow vulnPolicy = withJdbiHandle(handle -> {
            final var policyAnalysis = new VulnerabilityPolicyAnalysis();
            policyAnalysis.setState(VulnerabilityPolicyAnalysis.State.EXPLOITABLE);

            final var policy = new VulnerabilityPolicy();
            policy.setName("foo");
            policy.setAnalysis(policyAnalysis);
            policy.setCondition("true");
            return handle.attach(VulnerabilityPolicyDao.class).create(policy);
        });

        useJdbiHandle(handle -> handle.createUpdate("""
                        WITH "VULN_POLICY" AS (
                          SELECT "ID"
                            FROM "VULNERABILITY_POLICY"
                           WHERE "NAME" = :policyName
                        )
                        UPDATE "ANALYSIS"
                           SET "VULNERABILITY_POLICY_ID" = (SELECT "ID" FROM "VULN_POLICY")
                         WHERE "ID" = :analysisId
                        """)
                .bind("policyName", vulnPolicy.name())
                .bind("analysisId", analysisId)
                .execute());

        final Response response = jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(
                        """
                        {
                          "project": "%s",
                          "component": "%s",
                          "vulnerability": "%s",
                          "comment": "foo"
                        }
                        """.formatted(project.getUuid(), component.getUuid(), vuln.getUuid()),
                        MediaType.APPLICATION_JSON));
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void commentOnlyOnInheritedRowKeepsOwnerAndMachineFields() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "comment": "local only",
                      "decisionAction": "COMMENT_ONLY"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("analysisState")).isEqualTo("NOT_AFFECTED");
            assertThat(body.getString("decisionOrigin")).isEqualTo("INHERITED");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(4);
            assertThat(body.containsKey("inheritanceStatus")).isFalse();
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .contains("local note", "local only");
            assertThat(contributionCount(fixture.analysisId())).isEqualTo(1);
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @Test
    void takeLocalWithSameValuesSetsLocalAndWritesOutbox() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "NOT_AFFECTED",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 4
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("analysisState")).isEqualTo("NOT_AFFECTED");
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(5);
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .containsExactly("local note", "Ownership: INHERITED → LOCAL");
            assertThat(body.getJsonArray("analysisComments").getJsonObject(1))
                    .hasFieldOrPropertyWithValue("comment", Json.createValue("Ownership: INHERITED → LOCAL"))
                    .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @Test
    void takingOverAnInheritedDecisionWithoutChangingItKeepsTheSourceTrail() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFromALiveSource();
        assertThat(getAnalysis(fixture).getJsonArray("sourceAssessments")).hasSize(1);
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 4
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

            final JsonObject body = getAnalysis(fixture);
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(body.getJsonArray("sourceAssessments"))
                    .extracting(value -> ((JsonObject) value).getString("sourceDetails"))
                    .containsExactly("copied");
        });
    }

    @Test
    void releasingAnUnchangedTakeoverDoesNotAttributeTheCopiedDecisionToTheCaller() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFromALiveSource();
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 4
                    }
                    """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "RELEASE_LOCAL",
                      "expectedDecisionVersion": 5
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("decisionOrigin")).isEqualTo("NEUTRAL");
            assertThat(body.getString("analysisState")).isEqualTo("NOT_SET");
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .containsExactly("local note", "Ownership: INHERITED → LOCAL", "Ownership: LOCAL → NEUTRAL");
        });
    }

    @Test
    void takingOverAnInheritedDecisionWithADifferentDecisionDropsTheSourceTrail() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFromALiveSource();
        assertThat(getAnalysis(fixture).getJsonArray("sourceAssessments")).hasSize(1);
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 4
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

            final JsonObject body = getAnalysis(fixture);
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(body.containsKey("sourceAssessments")).isFalse();
        });
    }

    @Test
    void changingAKeptTrailDecisionFromAnOldClientDropsTheSourceTrail() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFromALiveSource();
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 4
                    }
                    """).getStatus()).isEqualTo(HttpStatus.SC_OK);
            assertThat(getAnalysis(fixture).getJsonArray("sourceAssessments")).hasSize(1);

            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);

            final JsonObject body = getAnalysis(fixture);
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(body.containsKey("sourceAssessments")).isFalse();
        });
    }

    @Test
    void releaseLocalClearsMachineFieldsAndKeepsComment() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = findingOwnedBy("LOCAL");
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "comment": "released",
                      "decisionAction": "RELEASE_LOCAL",
                      "expectedDecisionVersion": 4
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("analysisState")).isEqualTo("NOT_SET");
            assertThat(body.getString("analysisJustification")).isEqualTo("NOT_SET");
            assertThat(body.getString("analysisResponse")).isEqualTo("NOT_SET");
            assertThat(body.getBoolean("isSuppressed")).isFalse();
            assertThat(body.containsKey("analysisDetails")).isFalse();
            assertThat(body.getString("decisionOrigin")).isEqualTo("NEUTRAL");
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .containsExactly(
                            "local note",
                            "Ownership: LOCAL → NEUTRAL",
                            "Analysis: NOT_AFFECTED → NOT_SET",
                            "Justification: CODE_NOT_REACHABLE → NOT_SET",
                            "Unsuppressed",
                            "released");
            assertThat(body.getJsonArray("analysisComments").getJsonObject(1))
                    .hasFieldOrPropertyWithValue("comment", Json.createValue("Ownership: LOCAL → NEUTRAL"))
                    .hasFieldOrPropertyWithValue("commenter", Json.createValue("Test Users"));
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"INHERITED", "POLICY", "NEUTRAL"})
    void releaseIsRejectedUnlessTheDecisionIsLocal(final String owner) {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = findingOwnedBy(owner);
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "RELEASE_LOCAL"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("decisionOrigin")).isEqualTo(owner);
            assertThat(analysis.getBoolean("isSuppressed")).isTrue();
            assertThat(recordedChanges()).isEmpty();
        });
    }

    @Test
    void releaseOfLegacyRowWithoutOriginIsAllowed() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = findingOwnedBy("LOCAL");
        useJdbiHandle(handle -> handle.createUpdate("""
                        DELETE FROM "ASSESSMENT_ORIGIN"
                         WHERE "ANALYSIS_ID" = :analysisId
                        """)
                .bind("analysisId", fixture.analysisId())
                .execute());
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "RELEASE_LOCAL"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("decisionOrigin")).isEqualTo("NEUTRAL");
            assertThat(body.getBoolean("isSuppressed")).isFalse();
        });
    }

    @Test
    void releaseWithoutExistingAnalysisIsRejected() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);
        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-NONE");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);
        final var fixture = new FindingFixture(project, component, vulnerability, 0);
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "RELEASE_LOCAL"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
            assertThat(qm.getAnalysis(fixture.component(), fixture.vulnerability()))
                    .isNull();
            assertThat(recordedChanges()).isEmpty();
        });
    }

    @Test
    void staleDecisionVersionReturnsConflict() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 1
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("INHERITED");
            assertThat(analysis.getJsonNumber("decisionVersion").longValue()).isEqualTo(4);
            assertThat(recordedChanges()).isEmpty();
        });
    }

    @Test
    void legacyCommentWithChangedDecisionOnInheritedRowTakesLocalAndStoresBoth() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "comment": "exploitable in the product",
                      "analysisState": "EXPLOITABLE"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("analysisState")).isEqualTo("EXPLOITABLE");
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(5);
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .contains("exploitable in the product");
            assertThat(contributionCount(fixture.analysisId())).isZero();
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @Test
    void legacyCommentWithEchoedDecisionOnInheritedRowKeepsInheritance() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            // A v1 client re-sends the values it displays together with its comment.
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "comment": "agree with the source",
                      "analysisState": "NOT_AFFECTED",
                      "analysisJustification": "CODE_NOT_REACHABLE"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("decisionOrigin")).isEqualTo("INHERITED");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(4);
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .contains("agree with the source");
            assertThat(contributionCount(fixture.analysisId())).isEqualTo(1);
        });
    }

    @Test
    void takeLocalKeepsFieldsTheClientDidNotSend() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE",
                      "decisionAction": "TAKE_LOCAL"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("analysisState")).isEqualTo("EXPLOITABLE");
            assertThat(body.getString("analysisJustification")).isEqualTo("CODE_NOT_REACHABLE");
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"""
                {"component": "%s", "vulnerability": "%s", "decisionAction": "COMMENT_ONLY"}
                """, """
                {"component": "%s", "vulnerability": "%s", "decisionAction": "COMMENT_ONLY",
                 "comment": "note", "analysisState": "EXPLOITABLE"}
                """, """
                {"component": "%s", "vulnerability": "%s", "decisionAction": "RELEASE_LOCAL",
                 "isSuppressed": false}
                """})
    void rejectsDecisionActionThatDoesNotMatchTheFields(final String json) {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, json);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_BAD_REQUEST);
            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("INHERITED");
            assertThat(analysis.getJsonNumber("decisionVersion").longValue()).isEqualTo(4);
            assertThat(recordedChanges()).isEmpty();
        });
    }

    @Test
    void modeOffWritesAnalysisWithoutOutbox() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);
        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-OFF");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);
        final var fixture = new FindingFixture(project, component, vulnerability, 0);
        final Response response = putAnalysis(fixture, """
                {
                  "component": "%s",
                  "vulnerability": "%s",
                  "analysisState": "NOT_AFFECTED"
                }
                """);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        assertThat(parseJsonObject(response).getString("analysisState")).isEqualTo("NOT_AFFECTED");
        assertThat(recordedChanges()).isEmpty();
    }

    @Test
    void expectedVersionZeroWithoutOriginIsAccepted() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = findingWithoutOrigin();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 0
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("analysisState")).isEqualTo("EXPLOITABLE");
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @Test
    void firstDecisionWithoutOriginRejectsALaterWriterWhoSawVersionZero() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = findingWithoutOrigin();
        withCapture(() -> {
            final Response first = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 0
                    }
                    """);
            assertThat(first.getStatus()).isEqualTo(HttpStatus.SC_OK);
            assertThat(parseJsonObject(first).getJsonNumber("decisionVersion").longValue())
                    .isEqualTo(1);

            final Response stale = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "FALSE_POSITIVE",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 0
                    }
                    """);
            assertThat(stale.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
        });
    }

    @Test
    void firstDecisionOnANewFindingRejectsALaterWriterWhoSawVersionZero() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = findingWithoutAnalysis();
        withCapture(() -> {
            final Response first = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 0
                    }
                    """);
            assertThat(first.getStatus()).isEqualTo(HttpStatus.SC_OK);
            assertThat(parseJsonObject(first).getJsonNumber("decisionVersion").longValue())
                    .isEqualTo(1);

            final Response stale = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "FALSE_POSITIVE",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 0
                    }
                    """);
            assertThat(stale.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
        });
    }

    @Test
    void expectedNonZeroVersionWithoutOriginReturnsConflict() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = findingWithoutOrigin();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 1
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
            assertThat(getAnalysis(fixture).getString("analysisState")).isEqualTo("NOT_AFFECTED");
            assertThat(recordedChanges()).isEmpty();
        });
    }

    @Test
    void takingOverAPolicyRowWithoutOriginMovesTheVersion() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = policyRowWithoutOrigin();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "TAKE_LOCAL",
                      "expectedDecisionVersion": 0
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(1);

            final Response stale = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE",
                      "expectedDecisionVersion": 0
                    }
                    """);
            assertThat(stale.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
        });
    }

    @Test
    void staleCommentOnlyWithoutOriginReturnsConflict() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = findingWithoutOrigin();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "comment": "late note",
                      "decisionAction": "COMMENT_ONLY",
                      "expectedDecisionVersion": 1
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
            assertThat(getAnalysis(fixture).toString()).doesNotContain("late note");
            assertThat(recordedChanges()).isEmpty();
        });
    }

    @Test
    void releaseOfPolicyRowWithoutOriginIsRejected() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = policyRowWithoutOrigin();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "decisionAction": "RELEASE_LOCAL"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_CONFLICT);
            assertThat(getAnalysis(fixture).getBoolean("isSuppressed")).isTrue();
            assertThat(recordedChanges()).isEmpty();
        });
    }

    @Test
    void legacyCommentWithBlankDetailsOnInheritedRowKeepsInheritance() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            final Response response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "comment": "agree with the source",
                      "analysisState": "NOT_AFFECTED",
                      "analysisJustification": "CODE_NOT_REACHABLE",
                      "analysisDetails": " "
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final JsonObject body = parseJsonObject(response);
            assertThat(body.getString("decisionOrigin")).isEqualTo("INHERITED");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(4);
            assertThat(contributionCount(fixture.analysisId())).isEqualTo(1);
        });
    }

    @Test
    void legacyCommentWithOmittedFieldsKeepsEveryInheritedDecisionField() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        final var stored = qm.getObjectById(Analysis.class, fixture.analysisId());
        stored.setAnalysisResponse(AnalysisResponse.CAN_NOT_FIX);
        stored.setAnalysisDetails("source explanation");
        qm.persist(stored);
        withCapture(() -> {
            final var response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "comment": "only a comment"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final var body = parseJsonObject(response);
            assertThat(body.getString("analysisState")).isEqualTo("NOT_AFFECTED");
            assertThat(body.getString("analysisJustification")).isEqualTo("CODE_NOT_REACHABLE");
            assertThat(body.getString("analysisResponse")).isEqualTo("CAN_NOT_FIX");
            // The inherited trail response renders source explanations separately. Check the stored
            // target explanation directly so this regression covers writing, independent of rendering.
            final String details = withJdbiHandle(
                    handle -> handle.createQuery("SELECT \"DETAILS\" FROM \"ANALYSIS\" WHERE \"ID\" = :id")
                            .bind("id", fixture.analysisId())
                            .mapTo(String.class)
                            .one());
            assertThat(details).isEqualTo("source explanation");
            assertThat(body.getBoolean("isSuppressed")).isTrue();
            assertThat(body.getString("decisionOrigin")).isEqualTo("INHERITED");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(4);
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .containsExactly("local note", "only a comment");
            assertThat(contributionCount(fixture.analysisId())).isEqualTo(1);
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @Test
    void legacyExplanationEditTakesOwnershipAndKeepsStructuredDecisionProvenance() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            final var response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisDetails": "target explanation"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final var body = parseJsonObject(response);
            assertThat(body.getString("analysisDetails")).isEqualTo("target explanation");
            assertThat(body.getString("analysisState")).isEqualTo("NOT_AFFECTED");
            assertThat(body.getString("analysisJustification")).isEqualTo("CODE_NOT_REACHABLE");
            assertThat(body.getBoolean("isSuppressed")).isTrue();
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(5);
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .containsExactly("local note", "Ownership: INHERITED → LOCAL", "Details: target explanation");
            assertThat(contributionCount(fixture.analysisId())).isEqualTo(1);
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @Test
    void legacyDecisionEditTakesOwnershipOfAPolicyRow() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = findingOwnedBy("POLICY");
        withCapture(() -> {
            final var response = putAnalysis(fixture, """
                    {
                      "component": "%s",
                      "vulnerability": "%s",
                      "analysisState": "EXPLOITABLE"
                    }
                    """);
            assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
            final var body = parseJsonObject(response);
            assertThat(body.getString("analysisState")).isEqualTo("EXPLOITABLE");
            assertThat(body.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(body.getJsonNumber("decisionVersion").longValue()).isEqualTo(5);
            assertThat(body.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .contains("Analysis: NOT_AFFECTED → EXPLOITABLE");
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @Test
    void localEditOfAPolicyRowSurvivesThePolicyBeingUnassigned() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = policyRowWithoutOrigin();
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "analysisState": "EXPLOITABLE"
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            final List<VulnerabilityPolicyDao.UnassignedAnalysisRow> unassigned = withJdbiHandle(
                    handle -> handle.attach(VulnerabilityPolicyDao.class).unassignFromAnalysesByName("kernel-policy"));
            assertThat(unassigned).isEmpty();
            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("analysisState")).isEqualTo("EXPLOITABLE");
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("LOCAL");
        });
    }

    @Test
    void changingALocalDecisionKeepsItLocalAndAdvancesTheVersion() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = findingOwnedBy("LOCAL");
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "analysisState": "EXPLOITABLE",
                              "analysisJustification": "CODE_NOT_REACHABLE",
                              "isSuppressed": true
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("analysisState")).isEqualTo("EXPLOITABLE");
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(analysis.getJsonNumber("decisionVersion").longValue()).isEqualTo(5);
        });
    }

    @Test
    void commentOnlyWithoutAnAnalysisCreatesANeutralOne() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = findingWithoutAnalysis();
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "comment": "looking into it",
                              "decisionAction": "COMMENT_ONLY"
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("analysisState")).isEqualTo("NOT_SET");
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("NEUTRAL");
            assertThat(analysis.getJsonNumber("decisionVersion").longValue()).isZero();
            assertThat(analysis.getJsonArray("analysisComments"))
                    .extracting(value -> ((JsonObject) value).getString("comment"))
                    .containsExactly("looking into it");
        });
    }

    @Test
    void commentOnlyOnALocalDecisionKeepsItLocal() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = findingOwnedBy("LOCAL");
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "comment": "still not affected",
                              "decisionAction": "COMMENT_ONLY"
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("analysisState")).isEqualTo("NOT_AFFECTED");
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(analysis.getJsonNumber("decisionVersion").longValue()).isEqualTo(4);
        });
    }

    @Test
    void legacyEchoWithoutCommentOnInheritedRowChangesNothing() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "analysisState": "NOT_AFFECTED",
                              "analysisJustification": "CODE_NOT_REACHABLE",
                              "isSuppressed": true
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("INHERITED");
            assertThat(analysis.getJsonNumber("decisionVersion").longValue()).isEqualTo(4);
            assertThat(recordedChanges()).isEmpty();
        });
    }

    @Test
    void legacyDecisionChangeOnNeutralRowTakesLocalOwnership() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS, Permissions.VIEW_VULNERABILITY);
        final var fixture = findingOwnedBy("NEUTRAL");
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "analysisState": "EXPLOITABLE"
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("analysisState")).isEqualTo("EXPLOITABLE");
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(analysis.getJsonNumber("decisionVersion").longValue()).isEqualTo(5);
        });
    }

    @Test
    void takingOverAnInheritedDecisionNotifiesTheAuditChange() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "analysisState": "EXPLOITABLE"
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
                assertThat(notification.getGroup()).isEqualTo(GROUP_PROJECT_AUDIT_CHANGE);
                assertThat(notification.getTitle()).isEqualTo("Analysis Decision: EXPLOITABLE");
            });
        });
    }

    @Test
    void releasingALocalDecisionNotifiesTheAuditChange() {
        createCatchAllNotificationRule(qm, NotificationScope.PORTFOLIO);
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = findingOwnedBy("LOCAL");
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "decisionAction": "RELEASE_LOCAL"
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            assertThat(getNotificationOutbox()).satisfiesExactly(notification -> {
                assertThat(notification.getGroup()).isEqualTo(GROUP_PROJECT_AUDIT_CHANGE);
                assertThat(notification.getTitle()).isEqualTo("Analysis Decision: NOT_SET");
            });
        });
    }

    @Test
    void vexDecisionOverAnInheritedRowTakesLocalOwnership() {
        initializeWithPermissions(Permissions.VIEW_VULNERABILITY);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            qm.makeAnalysis(new MakeAnalysisCommand(fixture.component(), fixture.vulnerability())
                    .withState(AnalysisState.EXPLOITABLE)
                    .withDecisionAction(MakeAnalysisCommand.DecisionAction.TAKE_LOCAL)
                    .withOptions(EnumSet.of(MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));

            final JsonObject analysis = getAnalysis(fixture);
            assertThat(analysis.getString("analysisState")).isEqualTo("EXPLOITABLE");
            assertThat(analysis.getString("decisionOrigin")).isEqualTo("LOCAL");
            assertThat(recordedChanges()).hasSize(1);
        });
    }

    @Test
    void authoredChangeIsRecordedForTheFindingWithTheProjectAsLookupKey() {
        initializeWithPermissions(Permissions.VULNERABILITY_ANALYSIS);
        final var fixture = inheritedFinding();
        withCapture(() -> {
            assertThat(putAnalysis(fixture, """
                            {
                              "component": "%s",
                              "vulnerability": "%s",
                              "analysisState": "EXPLOITABLE"
                            }
                            """).getStatus()).isEqualTo(HttpStatus.SC_OK);

            assertThat(recordedChanges())
                    .containsExactly(new AssessmentChange(
                            AssessmentChange.Scope.FINDING,
                            fixture.project().getUuid(),
                            fixture.component().getUuid(),
                            fixture.vulnerability().getUuid(),
                            AssessmentChange.Reason.AUTHORED,
                            List.of(new AssessmentChange.LookupKey("Acme Example", "1.0"))));
        });
    }

    private FindingFixture findingWithoutAnalysis() {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);
        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-NEW");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);
        return new FindingFixture(project, component, vulnerability, 0);
    }

    private JsonObject getAnalysis(final FindingFixture fixture) {
        final Response response = jersey.target(V1_ANALYSIS)
                .queryParam("project", fixture.project().getUuid())
                .queryParam("component", fixture.component().getUuid())
                .queryParam("vulnerability", fixture.vulnerability().getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get(Response.class);
        assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_OK);
        return parseJsonObject(response);
    }

    /**
     * An analysis written before assessment synchronization, so it has no origin row.
     */
    private FindingFixture findingWithoutOrigin() {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);
        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-BARE");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);
        final var analysis = new Analysis();
        analysis.setComponent(component);
        analysis.setVulnerability(vulnerability);
        analysis.setAnalysisState(AnalysisState.NOT_AFFECTED);
        qm.persist(analysis);
        return new FindingFixture(project, component, vulnerability, analysis.getId());
    }

    /**
     * A finding a vulnerability policy wrote before assessment synchronization, so it has no origin row.
     */
    private FindingFixture policyRowWithoutOrigin() {
        final var fixture = findingOwnedBy("LOCAL");
        useJdbiHandle(handle -> {
            final long policyId = handle.createQuery("""
                            INSERT INTO "VULNERABILITY_POLICY" ("NAME", "ANALYSIS", "CONDITION")
                            VALUES ('kernel-policy', '{}'::jsonb, 'true')
                            RETURNING "ID"
                            """).mapTo(long.class).one();
            handle.createUpdate("""
                            UPDATE "ANALYSIS"
                               SET "VULNERABILITY_POLICY_ID" = :policyId
                             WHERE "ID" = :analysisId
                            """)
                    .bind("policyId", policyId)
                    .bind("analysisId", fixture.analysisId())
                    .execute();
            handle.createUpdate("""
                            DELETE FROM "ASSESSMENT_ORIGIN"
                             WHERE "ANALYSIS_ID" = :analysisId
                            """).bind("analysisId", fixture.analysisId()).execute();
        });
        return fixture;
    }

    private FindingFixture inheritedFinding() {
        return findingOwnedBy("INHERITED");
    }

    /**
     * A finding at decision version 4. Only an inherited finding gets a source contribution.
     */
    private FindingFixture findingOwnedBy(final String owner) {
        final Project project = qm.createProject("Acme Example", null, "1.0", null, null, null, null, false);
        var component = new Component();
        component.setProject(project);
        component.setName("Acme Component");
        component.setVersion("1.0");
        component = qm.createComponent(component, false);
        var vulnerability = new Vulnerability();
        vulnerability.setVulnId("INT-INH");
        vulnerability.setSource(Vulnerability.Source.INTERNAL);
        vulnerability.setSeverity(Severity.HIGH);
        vulnerability = qm.createVulnerability(vulnerability);
        final long analysisId = qm.makeAnalysis(new MakeAnalysisCommand(component, vulnerability)
                .withState(AnalysisState.NOT_AFFECTED)
                .withJustification(AnalysisJustification.CODE_NOT_REACHABLE)
                .withSuppress(true)
                .withComment("local note")
                .withCommenter("Jane")
                .withOptions(EnumSet.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));
        final boolean inherited = "INHERITED".equals(owner);
        final int updated = withJdbiHandle(handle -> handle.createUpdate("""
                        UPDATE "ASSESSMENT_ORIGIN"
                           SET "OWNER" = :owner
                             , "DECISION_VERSION" = 4
                             , "LAST_REASON" = :lastReason
                         WHERE "ANALYSIS_ID" = :analysisId
                        """)
                .bind("owner", owner)
                .bind("lastReason", inherited ? AssessmentReason.SOURCE_CONFLICT.name() : null)
                .bind("analysisId", analysisId)
                .execute());
        assertThat(updated).isEqualTo(1);
        if (inherited) {
            withJdbiHandle(handle -> handle.createUpdate("""
                            INSERT INTO "ASSESSMENT_SOURCE_CONTRIBUTION" (
                              "TARGET_ANALYSIS_ID"
                            , "SOURCE_PROJECT_UUID"
                            , "SOURCE_COMPONENT_UUID"
                            , "SOURCE_VULNERABILITY_UUID"
                            , "SOURCE_ANALYSIS_ID"
                            , "SOURCE_DETAILS"
                            )
                            VALUES (:analysisId, :sourceProject, :sourceComponent, :sourceVulnerability, 42, 'copied')
                            """)
                    .bind("analysisId", analysisId)
                    .bind("sourceProject", UUID.randomUUID())
                    .bind("sourceComponent", UUID.randomUUID())
                    .bind("sourceVulnerability", UUID.randomUUID())
                    .execute());
        }
        return new FindingFixture(project, component, vulnerability, analysisId);
    }

    /**
     * An inherited finding whose contribution points to a source analysis that still exists.
     */
    private FindingFixture inheritedFromALiveSource() {
        final FindingFixture fixture = inheritedFinding();
        final Project source = qm.createProject("Acme Source", null, "2.0", null, null, null, null, false);
        var sourceComponent = new Component();
        sourceComponent.setProject(source);
        sourceComponent.setName("Acme Component");
        sourceComponent.setVersion("1.0");
        sourceComponent = qm.createComponent(sourceComponent, false);
        final long sourceAnalysisId = qm.makeAnalysis(new MakeAnalysisCommand(sourceComponent, fixture.vulnerability())
                .withState(AnalysisState.NOT_AFFECTED)
                .withOptions(EnumSet.of(
                        MakeAnalysisCommand.Option.OMIT_AUDIT_TRAIL, MakeAnalysisCommand.Option.OMIT_NOTIFICATION)));
        final UUID sourceComponentUuid = sourceComponent.getUuid();
        withJdbiHandle(handle -> handle.createUpdate("""
                        UPDATE "ASSESSMENT_SOURCE_CONTRIBUTION"
                           SET "SOURCE_PROJECT_UUID" = :sourceProject
                             , "SOURCE_COMPONENT_UUID" = :sourceComponent
                             , "SOURCE_VULNERABILITY_UUID" = :sourceVulnerability
                             , "SOURCE_ANALYSIS_ID" = :sourceAnalysis
                         WHERE "TARGET_ANALYSIS_ID" = :analysisId
                        """)
                .bind("sourceProject", source.getUuid())
                .bind("sourceComponent", sourceComponentUuid)
                .bind("sourceVulnerability", fixture.vulnerability().getUuid())
                .bind("sourceAnalysis", sourceAnalysisId)
                .bind("analysisId", fixture.analysisId())
                .execute());
        return fixture;
    }

    private Response putAnalysis(final FindingFixture fixture, final String json) {
        return jersey.target(V1_ANALYSIS)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(
                        json.formatted(
                                fixture.component().getUuid(),
                                fixture.vulnerability().getUuid()),
                        MediaType.APPLICATION_JSON));
    }

    private static void withCapture(final Runnable action) {
        MemoryConfigSource.setProperty(ConfigKeys.ASSESSMENT_SYNC_MODE, "CAPTURE");
        try {
            action.run();
        } finally {
            MemoryConfigSource.removeProperty(ConfigKeys.ASSESSMENT_SYNC_MODE);
        }
    }

    private static int contributionCount(final long analysisId) {
        return withJdbiHandle(handle -> handle.createQuery("""
                        SELECT COUNT(*)::int
                          FROM "ASSESSMENT_SOURCE_CONTRIBUTION"
                         WHERE "TARGET_ANALYSIS_ID" = :analysisId
                        """)
                .bind("analysisId", analysisId)
                .mapTo(int.class)
                .one());
    }

    private record FindingFixture(Project project, Component component, Vulnerability vulnerability, long analysisId) {}
}
