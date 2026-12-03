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
package org.dependencytrack.assessmentsync;

import org.jdbi.v3.core.Handle;

import java.util.Collection;
import java.util.UUID;

import static java.util.Objects.requireNonNull;
import static org.dependencytrack.assessmentsync.DaoSupport.requireTransaction;

/**
 * Transaction-scoped advisory guard for one target project.
 *
 * <p>The wait is bounded by the connection query timeout already installed on the handle.
 * This class does not clear that timeout or open a transaction.
 *
 * <p>In {@link AssessmentSyncMode#OFF} no worker writes analyses, so nothing is locked and writers
 * of one project do not wait for each other. Row locks and decision versions still guard concurrent writes.
 */
public final class AssessmentMutationGuard {

    private AssessmentMutationGuard() {}

    /**
     * Locks one project for the rest of the caller's transaction.
     */
    public static void lockProject(final Handle handle, final UUID projectUuid) {
        requireNonNull(projectUuid, "projectUuid must not be null");
        requireTransaction(handle);
        if (AssessmentSyncMode.current() == AssessmentSyncMode.OFF) {
            return;
        }
        lockCanonical(handle, projectUuid.toString());
    }

    /**
     * Locks every project in canonical UUID string order.
     */
    public static void lockProjects(final Handle handle, final Collection<UUID> projectUuids) {
        requireNonNull(projectUuids, "projectUuids must not be null");
        requireTransaction(handle);
        if (AssessmentSyncMode.current() == AssessmentSyncMode.OFF) {
            return;
        }
        projectUuids.stream()
                .map(projectUuid -> requireNonNull(projectUuid, "projectUuid must not be null")
                        .toString())
                .distinct()
                .sorted()
                .forEach(canonical -> lockCanonical(handle, canonical));
    }

    private static void lockCanonical(final Handle handle, final String projectUuid) {
        handle.createQuery(/* language=SQL */ """
                        SELECT pg_advisory_xact_lock(hashtextextended('assessment-sync:' || CAST(:projectUuid AS text), 0))
                        """)
                .bind("projectUuid", projectUuid)
                .mapToMap()
                .list();
    }
}
