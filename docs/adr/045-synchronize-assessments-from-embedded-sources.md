| Status   | Date       | Author(s)                              |
|:---------|:-----------|:---------------------------------------|
| Proposed | 2026-10-22 | [@Nihad74](https://github.com/Nihad74) |

## Context

A project can include another project in its bill of materials. That other project may already have vulnerability assessments for components that also exist in the first project. Those assessments stay on the source. The project that includes it does not pick them up. A later change on the source is easy to miss when someone copies the assessment by hand, with a script, or in a separate VEX file.

A parent in the portfolio is a different relationship. It does not say which included project the assessments come from.

Several pressures pull in different directions.

The project default is strong consistency. A source edit and every copy cannot share one database transaction. The source request would then wait for every target, lock more rows, and fail when any target fails. [Strong consistency] allows a weaker guarantee only when the use case needs it and the trade-off is written down. This record is that write-down.

[ADR 037](./037-portfolio-finding-lists-live-not-materialized.md) adds that the database is a security record. Suppression and analysis state must be current. A design that accepts staleness has to justify it.

New persistence code uses JDBI and raw SQL. [JDBI persistence] says not to build new features on JDO entities.

The design should stay small. A generic event bus, a new broker, or a second workflow runner would exist for a later use case that we do not have. [Simple and pragmatic] says to solve the problem in front of us.

Work that continues after the source request must survive a crash. [ADR 002](./002-workflow-orchestration.md) already runs long-lived work on the Dex workflow engine. [ADR 011](./011-notification-outbox.md) already records notifications in a transactional outbox and relays them to Dex. Dex accepting a run is not the same as finishing the business work. The notification relay deletes its outbox row after Dex accepts the run. Assessment copies, reconciliation, and refresh can still be unfinished at that moment. This feature cannot use that same point as "done."

This record stays Proposed. It does not claim maintainer acceptance. It does not claim a measured portfolio size, a latency budget, or a service level.

### Possible Solutions

#### A: Update the source and every target in one transaction

*Pro*:

* Every target would see the new decision when the source transaction commits.

*Con*:

* The source request would lock and wait for every target. One target failure would roll back the source change.

#### B: Publish an in-memory event after commit

*Pro*:

* The application change is small.

*Con*:

* A crash after commit drops the signal. Targets can miss the change for good. A durable copy needs a record that commits with the source change.

#### C: Capture changes with database triggers or change data capture

*Pro*:

* Triggers and change data capture see a write even when one application path forgets to record it.

*Con*:

* A trigger sees a row change, not the intent of the writer. It cannot tell an explicit local decision from a comment, or an authored write from a write by the synchronization worker. Ownership depends on exactly that difference.
* Change data capture needs the `REPLICATION` attribute and replication slot monitoring. [ADR 011](./011-notification-outbox.md) rejected it for these reasons.

#### D: Add a generic transactional event framework

*Pro*:

* Later features could share one outbox.

*Con*:

* There is no second concrete use case. A shared framework would be a broad refactor. The notification outbox in [ADR 011](./011-notification-outbox.md) already has a different lifecycle. This feature keeps its own recorder and relay in `apiserver`.

#### E: Run synchronization in a standalone executor

*Pro*:

* The executor could read and write the database without a workflow layer.

*Con*:

* [ADR 002](./002-workflow-orchestration.md) already runs durable work on Dex. A second executor would do that job again. Dex activities perform the work. Progress stays in application tables.

#### F: Use a message broker or event sourcing

*Pro*:

* A broker can move work between services. Event sourcing can keep a full history of every change.

*Con*:

* [ADR 001](./001-drop-kafka-dependency.md) removed the Kafka dependency. There is no current need for another broker or for a full event history. Synchronization compares the current state. A log of invalidations cannot rebuild source rows that are already gone.

#### G: Rebuild every affected assessment on every change

*Pro*:

* The rule is easy to explain.

*Con*:

* Unrelated findings would be processed again. One source project can be included in many products. One comment on one source finding would then start a full pass over every finding of every product that includes the source. Merging pending work softens a burst of edits, but a single edit still pays the full price.

#### H: Resolve the source decision when the target is read

*Pro*:

* Readers would see the latest source decision. The target would not store a copy.

*Con*:

* Dozens of existing queries read the target `ANALYSIS` row directly. They serve findings, notifications, vulnerability and component policies, metrics, and VEX and VDR exports. Each of them would need source matching, agreement, ownership, and access checks.
* [ADR 037](./037-portfolio-finding-lists-live-not-materialized.md) shows that a severity computed at read time already prevents index-backed sorting. A severity that is also resolved across projects makes this worse.

#### I: Pick one winning source when several sources exist

*Pro*:

* The target would store fewer provenance rows.

*Con*:

* One winner would hide a later disagreement and would drop the other authors. Version one stores every current contributor.

#### J: Record changes in an application outbox and reconcile stored copies through Dex

Each writer records a change row in the same transaction as its domain change. A relay hands the rows to Dex. Dex activities find the affected targets and reconcile a stored copy on each target analysis. Every source must agree.

*Pro*:

* A committed change cannot be lost. The source request never waits for a target.
* The writer knows its intent. It can tell an explicit local decision from a comment, and an authored write from a write by the worker.
* Existing readers of the target `ANALYSIS` row keep working. Filters, policies, metrics, notifications, and exports see the copy without changes.
* Only the affected findings are processed. A daily verification pass repairs anything that a writer missed.

*Con*:

* Every writer that can change a source, a target, or the relationship needs a hook. A missed hook stays silent until verification runs.
* A target copy lags behind its source. This includes un-suppression.
* The feature adds new tables, a relay, Dex workflows, and a persistent index of included projects.

## Decision

We will choose option J. We will copy authored vulnerability assessments from an included source project onto matching findings that the target project already has.

Capture is a Java hook inside the business transaction. The hook writes the domain change and an outbox row together. Database triggers are not used. Change data capture is not used.

The outbox lives in the application schema. A small relay in `apiserver` then hands due work to the existing Dex engine from [ADR 002](./002-workflow-orchestration.md). Dex accepting a run is not completion. The outbox row stays until the affected targets have been listed. Target work stays in application tables until reconciliation and the required refresh have finished. A failed Dex run does not throw that work away. This differs on purpose from the notification outbox in [ADR 011](./011-notification-outbox.md), which deletes a row after the relay has handed it to Dex.

The business transaction cannot create a Dex run itself. The Dex engine can run on its own data source, so one transaction cannot cover both. The outbox closes that gap.

```mermaid
flowchart TD
    writers["Manual, VEX, policy, and inventory writers"] --> trx["Business transaction in apiserver"]
    trx --> domain["Authored assessment and ownership"]
    trx --> outbox["Assessment outbox in the application schema"]
    outbox --> relay["Relay"]
    relay --> dex["Dex workflow"]
    dex --> work["Target work in application tables"]
    work --> relay
    dex --> reconcile["Reconciliation batches"]
    reconcile --> analysis["Target ANALYSIS row and source copies"]
    reconcile --> notify["Existing notification outbox"]
    dex --> refresh["Existing policy and metrics refresh"]
```

```mermaid
sequenceDiagram
    participant Writer as Java writer
    participant DB as Application database
    participant Relay as Relay
    participant Dex as Dex
    participant Activity as Activity
    Writer->>DB: Begin the business transaction
    Writer->>DB: Save the assessment and an outbox row
    Writer->>DB: Commit
    Relay->>DB: Lock a due outbox batch
    Relay->>Dex: Create runs
    Note over Relay,Dex: Dex commits in its own transaction. Acceptance is not completion.
    Relay->>DB: Save the next check and commit
    Dex->>Activity: Expand the next targets
    Activity->>DB: Save target work and the expansion cursor
    Dex->>Activity: Reconcile one target batch
    Activity->>DB: Save the copy, progress, notification, and refresh revision
```

The source transaction does not call Dex. It does not walk the portfolio. It does not wait for target projects. One reconciliation transaction does not cover every target.

Weaker consistency is an explicit exception to [strong consistency][Strong consistency]. Ordinary readers use the stored target `ANALYSIS` row. They do not resolve the source decision at read time.

Un-suppression is the direction that matters for safety. When a source changes from not affected to exploitable, the target stays suppressed until reconciliation runs. The normal delay is the time needed to drain the backlog. Operators can see the age of the oldest outbox row and the age of the oldest unfinished target work. A writer that misses its hook leaves the target stale until the next verification run, which is daily by default. This record does not promise a numeric delay.

### Deployment modes

One cluster-wide setting selects the mode. Every node reads the same value.

* `OFF` is the default. No change is recorded, dispatched, or applied. Inherited analyses that already exist stay as they are.
* `CAPTURE` records changes in the outbox but does not dispatch them. The daily maintenance run labels the owner of existing analyses and builds the index of included projects. This prepares a database before any copy is made.
* `ACTIVE` records, dispatches, and reconciles changes. The daily maintenance run verifies every target and repairs drift through the same reconciliation.
* `WITHDRAW` is the rollback. Nothing new is recorded or reconciled. The daily maintenance run resets inherited analyses to neutral and removes every copied source trail. The relay only dispatches the policy and metrics refresh that follows.

Ownership and the decision version are written by every authored change in every mode. Only the outbox, the relay, and the worker depend on the mode. An unknown mode value stops the application at startup.

### Index of included projects

Expansion must find the targets of a source change without walking every dependency graph. The application schema therefore keeps an index. It stores each target project, each marker component with its resolved source project, and the components below each marker. Component, BOM, and clone writers rebuild the index of the project they change. A full pass and the daily maintenance run rebuild it too. Vulnerability analysis rebuilds it for a project that has no index yet.

The graph walk has no depth limit. It stops at components it has already visited, so a cycle ends the walk.

### Concurrency

Writers of one project are serialized. Each authored write, BOM import, policy run, component and project write, metrics update, and reconciliation batch takes a transaction-scoped advisory lock on every project it changes. Several projects are locked in a fixed order to avoid deadlocks. Without this lock, a reconciliation batch could overwrite a decision that a user writes at the same moment. In `OFF` mode no worker writes analyses, so the lock is not taken. Writers then behave as they did before this feature. Row locks and the decision version still guard two writers of the same analysis, also while the nodes of a cluster change mode one after another.

A client can also pass the decision version it has seen. The version starts at 1 with the first decision and goes up by one when the decision or the owner changes. A write with a stale version is rejected. The worker compares the version it read before it writes.

### Which project is a source

A target component marks an included source when all of these are true:

* It can be reached from the target project through the stored dependency graph.
* Its classifier is one of application, container, operating system, firmware, device, or platform. Libraries, frameworks, files, data, device drivers, machine learning models, and cryptographic assets never mark a source. A new classifier is not a marker until a later change adds it.
* Its name and version are equal, case-sensitive, to exactly one other project that is active and is not a collection project. An ambiguous match gives no source.

The portfolio parent is not consulted. The components inside the scope are the components strictly below the marker in the dependency graph. A component that is also reached from outside that subtree is still in scope. This is a chosen reuse policy. Package identity alone does not prove that a decision applies in every product context.

The marker component itself is not in scope. Only the components below it can inherit. A target component matches a source component by the target's own identity. When the target has a versioned package URL, the source component must have the same canonical package URL. Only a target without one falls back to a concrete, version-specific CPE. A target with neither does not inherit. Different hashes on the two components are a conflict, even when the package URLs are equal.

The source analysis must be for the same vulnerability record as the target finding. Aliases are not followed. A source decision on a GitHub advisory therefore does not reach a target finding that is reported under the CVE. A target finding that is no longer active does not inherit, and an inherited value on it is withdrawn.

Creating, renaming, cloning, or deleting a project changes which markers resolve. These writers record a change, and the affected targets are indexed again. A new version of the source is a different project. When a product moves to that version, the inherited values from the old version are withdrawn.

When portfolio access control is on, a source is eligible only when every team with access to the target also has access to the source. Access through a parent project counts. Without this rule, a target could take suppressions from a project that none of its teams can see, and show the decided values of that project to its viewers. Changes to team access, to project parents, and to the access control setting are recorded and start reconciliation of the affected targets. When portfolio access control is off, every resolved source is eligible.

In version one, the authors that can be copied are a manual decision, a VEX import, and a vulnerability policy. An inherited row is not an author. It does not feed another project.

When more than one eligible source matches, the target inherits only when the whole structured decision agrees. That decision is the state, justification, response, suppression, severity, and any CVSS or OWASP override. The written explanations may differ. Each explanation stays with its source. When the structured decisions disagree, inherited machine values are withdrawn. No source is chosen as the winner. A source whose project has more than one component with the matching identity, or whose component contradicts the target's identity, makes the match unusable. The target then inherits from no source, even when another source matches cleanly, because the unusable source might hold a different decision.

A source analysis takes part in the agreement only when it is authored and holds a decision. Authored means a local decision, a vulnerability policy, or a row from before this feature. A row whose structured decision is neutral does not take part, so a comment alone cannot block agreement. A suppressed row in the `NOT_SET` state holds a decision and takes part. An `IN_TRIAGE` row takes part, because it says that the source has not finished its review.

### Ownership

An explicit local decision on the target protects the whole assessment. Ownership is stored for each analysis as local, policy, inherited, or neutral. It is never derived from the values. Existing target analyses are recorded as local, or as policy when a vulnerability policy wrote them. This includes a row whose state is `NOT_SET`. The daily maintenance run in `CAPTURE` mode writes these labels. Until then, the worker treats a row without a label as authored and leaves it alone.

Changing the written explanation on the target is also an explicit local decision, even though explanations do not take part in the agreement between sources. A comment that does not change the decision keeps the current owner.

A write that makes an analysis local also removes its link to a vulnerability policy. A policy resets the analyses linked to it when it stops matching or is deleted. Without this step, removing a policy would erase a decision that a user made after the policy applied. This is a deliberate change from the behavior before this feature.

Taking or releasing local ownership is recorded in the target's audit trail as an `Ownership` entry with the author and time. When a release resets a decision that is still the copied one, it does not record the reset fields, because the releasing user did not author them. A release of a decision changed locally records the reset fields, as any other local change does. Changes by the worker add no audit trail entry. The audit trail of the target only holds what people and policies on the target did.

The worker stores why it last left a row as it is, for example a missing identity, a conflict between sources, or a local owner. Version one keeps this reason for diagnosis only. The API does not return it.

Release happens one finding at a time. Version one has no bulk release. Before an operator turns the feature on, they should count the protected rows that hold only comments in the products concerned. A bulk release can follow if that count is large.

In the diagram below, neutral means the target has no local decision.

```mermaid
stateDiagram-v2
    [*] --> Neutral: worker creates the row when sources agree, or a comment comes first
    [*] --> Local: explicit decision on a new finding
    [*] --> Policy: local policy applies to a new finding
    Neutral --> Inherited: eligible sources agree
    Inherited --> Inherited: shared decision or contributors change
    Inherited --> Neutral: sources missing, conflicting, finding inactive, or withdraw mode
    Inherited --> Local: explicit target decision
    Neutral --> Local: explicit target decision
    Local --> Neutral: explicit release
    Neutral --> Policy: local policy applies
    Inherited --> Policy: local policy applies
    Local --> Policy: local policy sets a different decision
    Policy --> Local: explicit target decision
    Policy --> Neutral: policy no longer matches or is removed
```

A policy never moves a row straight to inherited. Inside one analysis transaction, a policy can reset a row to neutral and inheritance can then apply to it.

Source explanations, comments, authors, and identifying provenance require current access to the source and current access to the target.

When the target takes local ownership without changing the inherited decision, the copied source explanations and comments stay with the row as provenance. Changing the decision, or releasing it, removes them, because the source no longer explains the stored decision.

A local vulnerability policy wins over inheritance. It also claims an inherited or neutral row whose values already match. It does not change the existing precedence between manual decisions and policies, with the one exception described above for removed policies. For a new finding, the existing analysis transaction first applies local policies, then eligible inheritance, and then builds the notification subjects. The first alert therefore sees an inherited suppression. Later changes refresh policy results and metrics through the existing asynchronous model.

A change to one source finding requests reconciliation of the target findings below a matching marker that have the same vulnerability. When a target has more such findings than one reconciliation batch holds, it gets a full pass instead. A change to the dependency graph, the project, or access requests a full pass over the target. Both kinds of request reconcile the current state. They do not replay intermediate decisions.

The worker reports inherited state and suppression changes through the existing notification outbox from [ADR 011](./011-notification-outbox.md), as project audit changes. It writes them in the same transaction as the copy. These notifications name no person, because no person made the change.

### REST API

REST API v2 has no analysis endpoints yet, so the existing v1 analysis endpoint is extended.

The request gets two optional fields. The first is the decision action:

* `AUTO` is the default. Changing a decision field or the explanation takes local ownership. A comment alone keeps the owner.
* `COMMENT_ONLY` adds a comment and nothing else.
* `TAKE_LOCAL` takes local ownership, even when no value changes.
* `RELEASE_LOCAL` resets the decision of a local row and makes it neutral, so that it can inherit again.

The second field carries the decision version the caller has seen. A stale version returns `409 Conflict`. Releasing a row that is not local, or that does not exist, also returns `409`. A comment action without a comment, and a comment or release action with decision fields, returns `400 Bad Request`.

The response gets three fields: the owner, the decision version, and the source assessments that the caller may see. The local explanation field is empty while a row is inherited. The copied explanations appear with their sources.

A client that sends neither new field keeps working. On an inherited row, such a client takes local ownership when it changes a decision field, and its comment is stored too. On a policy row, a changed decision makes the row local, which adds an `Ownership` entry and removes the link to the policy.

A VEX import uses the `AUTO` action. Importing a decision that equals the inherited one keeps the row inherited. An imported decision that differs takes local ownership.

Synchronization does not create findings. It can create the analysis row of an existing finding when the sources agree. It does not add an external broker, a generic event bus, new JDO entities, or changes to the Dex engine. New tables use raw SQL and JDBI, as [JDBI persistence] requires. The feature stays inside `apiserver`. It does not add a generic messaging module, which [simple and pragmatic][Simple and pragmatic] rules out until a second concrete use case exists.

The feature ships in `OFF` mode. Copies are made only after an operator selects `ACTIVE`.

In scope: a continuous copy of authored assessments onto findings the target already has, a durable outbox and target work in the application schema, an index of included projects, Dex execution with progress stored until refresh finishes, agreement across sources, protected local rows, an audit trail of ownership changes, and the four deployment modes.

Out of scope: new findings, database triggers, change data capture, an external broker, a generic event bus, new JDO entities, Dex engine changes, a project-mapping screen, a new vulnerability scanner, a bulk release of protected rows, matching through vulnerability aliases, exposing the worker's reason in the API, and a numeric latency guarantee. Version one does not let an inherited row feed another project. It does not pick a winning source. It does not resolve the source decision at read time.

## Consequences

A product team no longer copies the assessments of an included project by hand, by script, or through a separate VEX file. A later change on the source reaches every product that includes it, including a change back to exploitable.

Every existing reader keeps working. Finding lists, policies, metrics, notifications, and VEX and VDR exports read the stored target row and need no change.

People can see where a decision came from. Each inherited row shows its sources, and the audit trail records when someone took or released local ownership.

Many existing writers need a hook inside their own transaction. Examples are a manual assessment, a VEX import, a vulnerability policy, a bill of materials or component change, project creation, renaming, cloning, and deletion, team access, and project parents. A missed hook stays silent until verification runs.

Verification and repair are required. The same reconciliation used for a normal update must be able to compare the current source and target and repair drift.

An inherited copy can lag behind the source. A reader of the target sees the last reconciled `ANALYSIS` row.

Un-suppression lags in the same way. The age of the oldest outbox row and the age of the oldest unfinished target work make that delay visible.

Once the mode is not `OFF`, writers of the same project wait for each other. This includes BOM imports, vulnerability analysis, policy runs, metrics updates, and API writes. Writers of different projects do not wait for each other. A large BOM import can delay a user's assessment of the same project until the import commits. Installations that keep the feature off see no new waiting.

The application schema gets eight new tables: the outbox, target work, pending findings, ownership, the index of included projects and its members, and the copied source trail and its comments. The index is rebuilt when a project's components change, which adds work to BOM imports. Target work is keyed by the project identifier and has no foreign key to the project. Deleting a project removes its target work in the same transaction, in every mode. Work that an expansion records after the deletion is removed when it is reconciled.

The graph walk has no depth limit. A very deep or very wide dependency graph makes indexing slower.

Access control changes are new sync triggers. A team that loses access to the source removes eligibility for its targets after reconciliation.

Targets keep their existing analyses as local decisions. A product whose findings already carry comments inherits nothing for those findings until someone releases them.

The v1 analysis endpoint changes behavior on inherited rows and on policy rows. Clients that do not send the new fields do not get new errors. Editing a policy row now adds an `Ownership` entry, and a later removal of that policy no longer resets the edit.

A source decision on a vulnerability alias does not reach the target. Teams that assess under a different identifier than their products report must align the identifiers, or wait for alias matching in a later version.

Local ownership and source confidentiality add work on the read path. The API must hide source text and provenance when the caller cannot access the source. It must leave a protected local row unchanged.

Operators cannot yet see in the API why a row did not inherit. The reason is stored and appears in debug logs.

Rollback uses the `WITHDRAW` mode. It resets every inherited row to neutral and removes copied source trails, including source text kept as provenance on local rows. Ownership labels stay. The new tables stay while those copies exist. Dropping the tables is not the rollback in that situation.

Operators start in `OFF` mode. `CAPTURE` prepares the labels and the index, and `ACTIVE` turns the copy on. Each step is a separate operational choice.

[Simple and pragmatic]: ../../DEVELOPING.md#simple-and-pragmatic-over-speculative-future-proofing
[Strong consistency]: ../../DEVELOPING.md#strong-consistency-by-default
[JDBI persistence]: ../../DEVELOPING.md#persistence-prefer-jdbi-and-raw-sql
