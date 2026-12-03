# Manual test plan: assessment synchronization

Covers the backend on `feat/assessment-synchronization` and the frontend on `assessment-sync-ownership-ui`.
Specs: [ADR 045](docs/adr/045-synchronize-assessments-from-embedded-sources.md) and
[operations note](docs/assessment-sync-operations.md).

Total time: about 5 hours. Each phase has its own estimate, and phases 0–3 must run first and in order.
Later phases can be done in any order, except phase 10 (withdrawal), which is last because it removes inherited rows.

| Phase | What | Time |
|---|---|---|
| 0 | Environment and seed data | 40 min |
| 1 | Mode `OFF`: baseline and old clients | 15 min |
| 2 | Mode `CAPTURE`: backfill | 15 min |
| 3 | Mode `ACTIVE`: single-source inheritance | 20 min |
| 4 | Ownership in the UI | 35 min |
| 5 | Several sources: agreement, conflict, scope | 25 min |
| 6 | Other writers (VEX, policy, BOM, project, component) | 40 min |
| 7 | Access control and source confidentiality | 30 min |
| 8 | VEX/VDR export | 10 min |
| 9 | Notifications, metrics, logs | 15 min |
| 10 | Verification, withdrawal, rollback | 30 min |
| 11 | Regressions outside the feature | 15 min |

Record each result by ticking the box. When a check fails, write down the test ID, what you saw, and the
`ASSESSMENT_*` rows involved (see [Database views](#database-views)).

---

## Phase 0: Environment and seed data (40 min)

### 0.1 Backend

1. In `apiserver/src/main/resources/application-dev.properties`, add:
   ```properties
    dt.assessment-sync.mode=OFF
    # Every 2 minutes instead of daily at 03:00 UTC, so backfill, verification and withdrawal run during the test.
    dt.assessment-sync.maintenance.cron=*/2 * * * *
    dt.logging.level."org.dependencytrack.assessmentsync"=DEBUG
    dt.logging.level."org.dependencytrack.resources.v1.AnalysisResource"=DEBUG
   ```

    Do not commit these lines.
2. Start: `make apiserver-dev`. This worktree listens on API 8180, metrics 9100, and Postgres 5433.
3. Check: `curl -s http://localhost:9100/metrics | grep dt_assessment_sync_mode` shows `mode="OFF"` with value 1.

**Changing the mode** (used in every later phase): edit `dt.assessment-sync.mode` in the same file and restart the
API server. The mode is read from configuration, so it does not change without a restart.

### 0.2 Frontend

Test against a production build served by `vite preview`, not the dev server. The dev server bundles dependencies on
first use and then reloads the page ("optimized dependencies changed"). Such a reload discards unsaved drafts, which
several tests depend on (T4.1, T4.5, T4.7), and gives false failures.

1. Leave `"API_BASE_URL": ""` in `~/git/frontend-assessment-sync/public/static/config.json`. The preview server proxies `/api` to the

   API server on port 8180. This also avoids CORS errors.
2. Build and serve:
   ```shell
    cd ~/git/frontend-assessment-sync && npm ci
    npm run build
    npm run preview
   ```
3. Type `http://localhost:5174` into the browser yourself instead of clicking the terminal link. Log in as `admin`,

   change the password if asked.

After a frontend code change, run `npm run build` again and reload the page. The preview server has no live updates.

If you'd rather use the dev server: run
`npm run serve` once, and
click through the project list, a project, its findings and the finding drawer before testing. The reloads stop once
every page's dependencies have been bundled into `node_modules/.vite`. `npm ci` empties that cache again.

#### Ports

| Port | What |
|---|---|
| 8180 | API server for this worktree. Its start page is titled "Dependency-Track API Server". |
| 8181 | Snapshot frontend container started by dev mode. It runs the published image, not your branch; don't test there. |
| 5174 | Your frontend branch. Test here. |
| 9100 | Management server: `/metrics`. |
| 5433 | PostgreSQL for this worktree, for the SQL checks (user and password `dtrack`). |

#### If the browser shows the API server page instead of the frontend

On WSL, Cursor forwards ports from WSL to Windows. When a port is already taken on Windows, it picks the next free one,
so a Windows port number can point at a different WSL port. In this session, Windows `localhost:8082` was Cursor's
forward of the API server, which hid Vite on WSL port 8082.

1. Check the address bar shows the port you started the frontend on.
2. Open Cursor's Ports tab (next to the terminal). It lists which local port maps to each remote port. Open the local

   port mapped to remote 5174.
3. To see who owns a Windows port, run this from WSL:
   ```shell
    /mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe -NoProfile -Command "Get-NetTCPConnection -State Listen -LocalPort 5173 | ForEach-Object { '{0}:{1} {2}' -f \$_.LocalAddress, \$_.LocalPort, (Get-Process -Id \$_.OwningProcess).ProcessName }"
   ```

    `wslrelay` means WSL's own forwarding (correct). `Cursor` means Cursor's forward; check the Ports tab.
4. Vite listens only on `127.0.0.1` by default. `--host 0.0.0.0` makes it reachable through WSL's forwarding.

### 0.3 API key and shell variables

1. Administration → Access Management → Teams → Administrators → create an API key.
2. In a shell:
   ```shell
    export DT=http://localhost:8180 KEY=<api-key>
    api() { curl -sS --fail-with-body -H "X-Api-Key: $KEY" -H 'Content-Type: application/json' "$@"; }
   ```
3. Check: `curl -sS -o /dev/null -w '%{http_code}\n' -H "X-Api-Key: $KEY" "$DT/api/v1/team"` prints `200`.

   `401` or `403` means the key is wrong or its team lacks permissions.

All later helpers and variables live only in this terminal. Use the same terminal for the rest of the session, or
repeat 0.3 and 0.7 in a new one. `jq` must be installed (`sudo apt install jq`).

### 0.4 Vulnerabilities

Check Administration → Analyzers → Internal is enabled. Then create three internal vulnerabilities
(Vulnerabilities → Create Vulnerability), each with one affected component of identity type PURL and version type exact:

| Vuln ID | Severity | Affected PURL |
|---|---|---|
| `INT-SYNC-JACKSON` | Critical | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2.2` |
| `INT-SYNC-TEXT` | High | `pkg:maven/org.apache.commons/commons-text@1.9` |
| `INT-SYNC-YAML` | Medium | `pkg:maven/org.yaml/snakeyaml@1.33` |

The severity does not affect synchronization; any value works. Distinct values make each finding easy to spot in
lists and in the metrics checks (T9.2). Set a severity rather than leaving it unassigned, so the findings show up in the
severity counts. This is the vulnerability's own severity, not the severity override in an analysis. A severity
override set on a source analysis is part of the structured decision and is synchronized like the state.

### 0.5 BOM files

Save these under `/tmp/sync/`.

`source-base-os.json` (source project `base-os` 1.0):

```json
{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "metadata": { "component": { "bom-ref": "root", "type": "operating-system", "name": "base-os", "version": "1.0" } },
  "components": [
    { "bom-ref": "jackson", "type": "library", "group": "com.fasterxml.jackson.core", "name": "jackson-databind", "version": "2.13.2.2", "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2.2" },
    { "bom-ref": "text", "type": "library", "group": "org.apache.commons", "name": "commons-text", "version": "1.9", "purl": "pkg:maven/org.apache.commons/commons-text@1.9" },
    { "bom-ref": "yaml", "type": "library", "group": "org.yaml", "name": "snakeyaml", "version": "1.33", "purl": "pkg:maven/org.yaml/snakeyaml@1.33" }
  ],
  "dependencies": [
    { "ref": "root", "dependsOn": ["jackson", "text", "yaml"] },
    { "ref": "jackson", "dependsOn": [] }, { "ref": "text", "dependsOn": [] }, { "ref": "yaml", "dependsOn": [] }
  ]
}
```

`source-runtime.json` (source project `runtime` 2.0):

```json
{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "metadata": { "component": { "bom-ref": "root", "type": "platform", "name": "runtime", "version": "2.0" } },
  "components": [
    { "bom-ref": "jackson", "type": "library", "group": "com.fasterxml.jackson.core", "name": "jackson-databind", "version": "2.13.2.2", "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2.2" }
  ],
  "dependencies": [ { "ref": "root", "dependsOn": ["jackson"] }, { "ref": "jackson", "dependsOn": [] } ]
}
```

`target-product-a.json` (target project `product-a` 1.0). `base-os` and `runtime` are the markers.
`jackson-databind` sits below both markers, `commons-text` only below `base-os`, and `snakeyaml` directly below
the product root, outside every marker.

```json
{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "metadata": { "component": { "bom-ref": "product", "type": "application", "name": "product-a", "version": "1.0" } },
  "components": [
    { "bom-ref": "os", "type": "operating-system", "name": "base-os", "version": "1.0" },
    { "bom-ref": "rt", "type": "platform", "name": "runtime", "version": "2.0" },
    { "bom-ref": "jackson", "type": "library", "group": "com.fasterxml.jackson.core", "name": "jackson-databind", "version": "2.13.2.2", "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2.2" },
    { "bom-ref": "text", "type": "library", "group": "org.apache.commons", "name": "commons-text", "version": "1.9", "purl": "pkg:maven/org.apache.commons/commons-text@1.9" },
    { "bom-ref": "yaml", "type": "library", "group": "org.yaml", "name": "snakeyaml", "version": "1.33", "purl": "pkg:maven/org.yaml/snakeyaml@1.33" }
  ],
  "dependencies": [
    { "ref": "product", "dependsOn": ["os", "rt", "yaml"] },
    { "ref": "os", "dependsOn": ["jackson", "text"] },
    { "ref": "rt", "dependsOn": ["jackson"] },
    { "ref": "jackson", "dependsOn": [] }, { "ref": "text", "dependsOn": [] }, { "ref": "yaml", "dependsOn": [] }
  ]
}
```

`target-product-b.json` (target project `product-b` 1.0), used for access control in phase 7. Only `base-os` is a
marker. `runtime` must not appear anywhere: not as a component, not in the product's `dependsOn`, and not as a
dependency entry. If any of the three is left, `runtime` is still a reachable marker.

```json
{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "metadata": { "component": { "bom-ref": "product", "type": "application", "name": "product-b", "version": "1.0" } },
  "components": [
    { "bom-ref": "os", "type": "operating-system", "name": "base-os", "version": "1.0" },
    { "bom-ref": "jackson", "type": "library", "group": "com.fasterxml.jackson.core", "name": "jackson-databind", "version": "2.13.2.2", "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2.2" },
    { "bom-ref": "text", "type": "library", "group": "org.apache.commons", "name": "commons-text", "version": "1.9", "purl": "pkg:maven/org.apache.commons/commons-text@1.9" },
    { "bom-ref": "yaml", "type": "library", "group": "org.yaml", "name": "snakeyaml", "version": "1.33", "purl": "pkg:maven/org.yaml/snakeyaml@1.33" }
  ],
  "dependencies": [
    { "ref": "product", "dependsOn": ["os", "yaml"] },
    { "ref": "os", "dependsOn": ["jackson", "text"] },
    { "ref": "jackson", "dependsOn": [] }, { "ref": "text", "dependsOn": [] }, { "ref": "yaml", "dependsOn": [] }
  ]
}
```

### 0.6 Upload

Upload the sources first, so the markers resolve when the targets are indexed.

```shell
up() { api -X PUT "$DT/api/v1/bom" -d "{\"projectName\":\"$1\",\"projectVersion\":\"$2\",\"autoCreate\":true,\"bom\":\"$(base64 -w0 "$3")\"}"; echo; }
up base-os 1.0 /tmp/sync/source-base-os.json
up runtime 2.0 /tmp/sync/source-runtime.json
up product-a 1.0 /tmp/sync/target-product-a.json
up product-b 1.0 /tmp/sync/target-product-b.json
```

Wait until every project shows its findings: `base-os` 3, `runtime` 1, `product-a` 3, `product-b` 3.

### 0.7 IDs for API checks

```shell
puuid() { api "$DT/api/v1/project/lookup?name=$1&version=$2" | jq -r .uuid; }
finding() { api "$DT/api/v1/finding/project/$1" | jq -r --arg v "$2" '.[] | select(.vulnerability.vulnId==$v) | "\(.component.uuid) \(.vulnerability.uuid)"'; }
analysis() { api "$DT/api/v1/analysis?project=$1&component=$2&vulnerability=$3" | jq '{analysisState, analysisJustification, isSuppressed, decisionOrigin, decisionVersion, comments: [.analysisComments[].comment], sources: [.sourceAssessments[] | "\(.project.name) \(.project.version)"]}'; }

OS=$(puuid base-os 1.0); RT=$(puuid runtime 2.0); PA=$(puuid product-a 1.0); PB=$(puuid product-b 1.0)
read OS_TEXT_C TEXT_V <<< "$(finding $OS INT-SYNC-TEXT)";    read PA_TEXT_C _ <<< "$(finding $PA INT-SYNC-TEXT)"
read OS_JACK_C JACK_V <<< "$(finding $OS INT-SYNC-JACKSON)"; read PA_JACK_C _ <<< "$(finding $PA INT-SYNC-JACKSON)"
read RT_JACK_C _ <<< "$(finding $RT INT-SYNC-JACKSON)"
read OS_YAML_C YAML_V <<< "$(finding $OS INT-SYNC-YAML)";    read PA_YAML_C _ <<< "$(finding $PA INT-SYNC-YAML)"
read PB_TEXT_C _ <<< "$(finding $PB INT-SYNC-TEXT)"
```

- [ ] **T0.1** All variables are set (`echo $PA_TEXT_C $TEXT_V` prints two UUIDs).

If T0.1 prints nothing, stop at the first check that fails:

1. Shell state: `echo "KEY=${KEY:0:8}… PA=$PA"; command -v jq; type api` shows a key prefix, a UUID, a `jq` path and

   `api is a function`. Otherwise repeat 0.3 and 0.7 in this terminal.
2. Project exists: `curl -sS -o /dev/null -w '%{http_code}\n' -H "X-Api-Key: $KEY" "$DT/api/v1/project/lookup?name=product-a&version=1.0"`

   prints `200`. `404` means the upload in 0.6 did not create it.
3. Findings exist: `api "$DT/api/v1/finding/project/$PA" | jq -r '.[].vulnerability.vulnId'` lists the three

   `INT-SYNC-*` IDs. Repeat with `$OS`. If empty: check the Findings tab, that the internal analyzer is enabled, and that
    each vulnerability's affected PURL matches the BOM exactly with version type Exact. Then re-analyze the project.

### Database views

The dev-mode database listens on port 5432 (user, password and database `dtrack`). `psql` does not need to be
installed locally; run it inside the dev-mode container, which is found by its label because its name changes:

```shell
docker exec -it "$(docker ps -q --filter label=org.dependencytrack.dev-services --filter ancestor=postgres:14-alpine)" psql -U dtrack -d dtrack
```

With a local client (`sudo apt install postgresql-client`): `psql -h localhost -p 5432 -U dtrack dtrack`.

Use these to see what the UI cannot:

```sql
-- Ownership of every analysis
SELECT p."NAME", c."NAME" AS component, v."VULNID", a."STATE", a."SUPPRESSED", o."OWNER", o."DECISION_VERSION", o."LAST_REASON"
  FROM "ANALYSIS" a JOIN "PROJECT" p ON p."ID" = a."PROJECT_ID" JOIN "COMPONENT" c ON c."ID" = a."COMPONENT_ID"
  JOIN "VULNERABILITY" v ON v."ID" = a."VULNERABILITY_ID" LEFT JOIN "ASSESSMENT_ORIGIN" o ON o."ANALYSIS_ID" = a."ID"
 ORDER BY 1, 2, 3;
-- Pending capture and target work
SELECT "ID", "SCOPE", "REASON", "PROJECT_UUID", "DISPATCH_ATTEMPTS" FROM "ASSESSMENT_SYNC_OUTBOX" ORDER BY "ID";
SELECT "TARGET_UUID", "REQUESTED_REVISION", "COMPLETED_REVISION", "REFRESH_REQUESTED", "REFRESH_COMPLETED", "DISPATCH_ATTEMPTS" FROM "ASSESSMENT_SYNC_WORK";
-- Which markers resolved to a source
SELECT p."NAME" AS target, e."MARKER_NAME", e."MARKER_VERSION", e."SOURCE_PROJECT_UUID" FROM "ASSESSMENT_EMBEDDING" e JOIN "PROJECT" p ON p."ID" = e."TARGET_PROJECT_ID";
```

---

## Phase 1: Mode `OFF` (15 min)

Mode: `OFF`.

- [x] **T1.1 Feature off, nothing propagates.** On `base-os`, open finding `INT-SYNC-TEXT`, set state Not Affected,
  justification Code Not Reachable, suppressed, details "OS team: not reachable", Save.
  **Expect:** the source shows ownership "Local" and no Sources tab (a source embeds no other project, so it never
  has source assessments). `product-a` → `INT-SYNC-TEXT` stays Not Set and not suppressed, also without a Sources
  tab. `ASSESSMENT_SYNC_OUTBOX` stays empty. The first Sources tab appears in T3.1.
- [x] **T1.2 Drawer in `OFF`.** On `product-a` → `INT-SYNC-YAML`, set state Exploitable and Save.
  **Expect:** saves; ownership "Local"; "Release local ownership" is offered; no Sources tab.
- [x] **T1.3 Old client still works.** Send a v1 request without the new fields:
  ```shell
  api -X PUT "$DT/api/v1/analysis" -d "{\"project\":\"$PA\",\"component\":\"$PA_JACK_C\",\"vulnerability\":\"$JACK_V\",\"analysisState\":\"IN_TRIAGE\",\"comment\":\"old client\"}" | jq '{analysisState, decisionOrigin, decisionVersion}'
  ```
  **Expect:** 200, state `IN_TRIAGE`, origin `LOCAL`, version 1. A second identical call adds the comment and
  keeps the version at 1.
- [x] **T1.4 Simulate a legacy row.** In SQL, delete the origin of the `product-a` / `INT-SYNC-YAML` analysis.
  `psql` prints `DELETE 1`; `DELETE 0` means T1.2 did not save. Then reload the drawer.
  ```sql
  DELETE FROM "ASSESSMENT_ORIGIN"
   WHERE "ANALYSIS_ID" = (SELECT a."ID" FROM "ANALYSIS" a
                            JOIN "PROJECT" p ON p."ID" = a."PROJECT_ID"
                            JOIN "VULNERABILITY" v ON v."ID" = a."VULNERABILITY_ID"
                           WHERE p."NAME" = 'product-a' AND p."VERSION" = '1.0' AND v."VULNID" = 'INT-SYNC-YAML');
  ```
  **Expect:** the state stays Exploitable (only the ownership record was removed; the decision is untouched).
  Ownership "Unknown (legacy or unavailable)"; "Take local ownership" is offered; "Release local ownership" is not.
  The API returns `"decisionOrigin": null` and `"decisionVersion": 0`.

---

## Phase 2: Mode `CAPTURE` and backfill (15 min)

Set mode `CAPTURE`, restart.

- [ ] **T2.1 Capture without applying.** On `base-os` → `INT-SYNC-TEXT`, add the comment "captured".
  **Expect:** one `FINDING` row in `ASSESSMENT_SYNC_OUTBOX` with reason `AUTHORED`. `product-a` stays Not Set.
  No `ASSESSMENT_SYNC_WORK` row is dispatched (logs show no reconcile batch).
- [ ] **T2.2 Backfill.** Wait for the next maintenance run (up to 2 min; the log shows the maintenance batch).
  **Expect:** the legacy `product-a` / `INT-SYNC-YAML` row from T1.4 is now `LOCAL` and the drawer shows "Local".
  `ASSESSMENT_EMBEDDING` has `product-a` → `base-os 1.0` and `runtime 2.0` with source UUIDs set, and `product-b` →
  `base-os 1.0`. The details text of every row is unchanged.
- [ ] **T2.3 Outbox survives the scan.** **Expect:** the outbox row from T2.1 is still there after the backfill.

---

## Phase 3: Mode `ACTIVE`, single source (20 min)

Set mode `ACTIVE`, restart. Commons-text is below `base-os` only, so it has exactly one source.

- [ ] **T3.1 Inheritance applies.** Wait a few seconds for the outbox and work to drain (both tables empty or completed).
  Open `product-a` → `INT-SYNC-TEXT`.
  **Expect:** Not Affected, Code Not Reachable, suppressed. Ownership "Inherited". A Sources tab lists
  `base-os (1.0)` / `commons-text (1.9)`, the details "OS team: not reachable", and the source's history
  ("captured" comment). The local Details field and the History tab do **not** contain the source text.
- [ ] **T3.2 Source links.** In the Sources tab, the project and component links open the `base-os` project and its
  commons-text component.
- [ ] **T3.3 Source change propagates.** Note the `product-a` version first:
  `api "$DT/api/v1/analysis?project=$PA&component=$PA_TEXT_C&vulnerability=$TEXT_V" | jq '{analysisState, isSuppressed, decisionOrigin, decisionVersion}'`.
  The UI does not show the version; use this API call or the ownership query in [Database views](#database-views).
  On `base-os` → `INT-SYNC-TEXT`, change state to Exploitable and un-suppress.
  **Expect:** within seconds, `product-a` shows Exploitable, not suppressed, still "Inherited", and the same call
  shows `decisionVersion` 1 higher.
  `dt_assessment_sync_backlog_oldest_event_age_seconds` returns to 0.
- [ ] **T3.4 Source comment propagates as source history only.** On the source, `base-os` → `INT-SYNC-TEXT`, open
  the History tab and add the comment "OS review 2".
  **Expect:** it appears in `product-a`'s Sources tab, not in its History tab. The decision version on
  `product-a` does not change.
- [ ] **T3.5 Outside a marker nothing inherits.** In `product-a`, snakeyaml hangs directly off the product root, not
  below `base-os` or `runtime`. Only components strictly below a marker can inherit (ADR 045), so the `base-os`
  decision for snakeyaml must not reach `product-a`.
  1. On `product-a` → `INT-SYNC-YAML`, click "Release local ownership" and confirm. It is `LOCAL` from T1.2 and T2.2,
     and a local row would not inherit anyway, which would hide the scope rule.
  2. On `base-os` → `INT-SYNC-YAML`, set Not Affected and suppressed.
  3. **Expect:** after a few seconds, `product-a` → `INT-SYNC-YAML` stays "Neutral", Not Set, no Sources tab.
  4. **Expect:** snakeyaml is not a member of any marker:

     ```sql
     SELECT e."MARKER_NAME", c."NAME" AS member
       FROM "ASSESSMENT_EMBEDDING_MEMBER" m
       JOIN "ASSESSMENT_EMBEDDING" e ON e."TARGET_PROJECT_ID" = m."TARGET_PROJECT_ID" AND e."MARKER_COMPONENT_ID" = m."MARKER_COMPONENT_ID"
       JOIN "COMPONENT" c ON c."ID" = m."COMPONENT_ID"
       JOIN "PROJECT" p ON p."ID" = m."TARGET_PROJECT_ID"
      WHERE p."NAME" = 'product-a'
      ORDER BY 1, 2;
     ```

     Rows: `base-os` with commons-text and jackson-databind, `runtime` with jackson-databind. No snakeyaml.
- [ ] **T3.6 Neutral source does not vote.** On `base-os` → `INT-SYNC-TEXT`, release local ownership.
  **Expect:** the source becomes "Neutral"; `product-a` withdraws: Not Set, not suppressed, "Neutral", Sources tab gone.
  Restore: set the source back to Not Affected, suppressed. `product-a` inherits again.

---

## Phase 4: Ownership in the UI (35 min)

All on `product-a` → `INT-SYNC-TEXT`, which is "Inherited" after T3.6.

The UI does not show the decision version. Wherever a test checks it, run
`api "$DT/api/v1/analysis?project=$PA&component=$PA_TEXT_C&vulnerability=$TEXT_V" | jq '{analysisState, isSuppressed, decisionOrigin, decisionVersion}'`
before and after the action.

- [ ] **T4.1 Take ownership without changing.** Type "draft" into Details but do not save. Click
  "Take local ownership".
  **Expect:** toast "Updated"; ownership "Local"; version + 1; the decision is unchanged; Details still shows the
  unsaved "draft"; Sources tab is still there (provenance kept); History shows `Ownership: INHERITED → LOCAL`.
- [ ] **T4.2 Inheritance stops on a local row.** Change the source decision (`base-os`) to Exploitable.
  **Expect:** `product-a` keeps Not Affected and "Local".
- [ ] **T4.3 Changing a local decision drops the kept trail.** On `product-a`, set state In Triage, Save.
  **Expect:** "Local", version + 1, Sources tab disappears.
- [ ] **T4.4 Release.** Click "Release local ownership". Cancel the confirmation first.
  **Expect:** nothing changes on Cancel. Confirm the second time: ownership "Neutral", state Not Set, comments kept,
  History adds `Ownership: LOCAL → NEUTRAL` and the reset of the In Triage decision from T4.3, because that decision was
  set locally. Releasing an unchanged takeover (T4.1, then Release) adds only the `Ownership` line.
  Within seconds, sync applies the current source decision (Exploitable from T4.2) and the row is "Inherited" again.
- [ ] **T4.5 Comment on an inherited row.** Add a comment.
  **Expect:** stays "Inherited", version unchanged, comment appears in History. If Details had an unsaved edit before
  the comment, it is still in the form.
- [ ] **T4.6 Save on an inherited row with a change.** Change justification and Save.
  **Expect:** "Local", version + 1, the new value is stored, Sources tab gone, History shows `Ownership: INHERITED → LOCAL`.
- [ ] **T4.7 Stale version (409).** Release the row and wait until it is "Inherited". Open the same finding in two
  browser tabs, both on `http://localhost:5174`, and let both finish loading **before** changing anything. Do not
  reload tab 2 at any point. In tab 1, click "Take local ownership". In tab 2, change the state and Save.
  If the row is already `LOCAL`, use two Saves instead: tab 1 saves one state, tab 2 then saves another.
  In tab 2's DevTools → Network, the `PUT` payload must contain `expectedDecisionVersion` with the version tab 2
  loaded.
  **Expect:** tab 2 shows the conflict warning; Save and Add comment are disabled; the draft is kept.
  Click "Reload for review": the current server decision (Local) is shown next to the draft. Click
  "Keep draft and use reviewed version", then Save. **Expect:** saved, no second warning.
- [ ] **T4.8 Stale version via API.**
  ```shell
  api -o /dev/null -w '%{http_code}\n' -X PUT "$DT/api/v1/analysis" -d "{\"project\":\"$PA\",\"component\":\"$PA_TEXT_C\",\"vulnerability\":\"$TEXT_V\",\"decisionAction\":\"TAKE_LOCAL\",\"analysisState\":\"EXPLOITABLE\",\"expectedDecisionVersion\":0}"
  ```
  **Expect:** `409` (curl `-f` prints an error); `analysis $PA $PA_TEXT_C $TEXT_V` shows nothing changed.
- [ ] **T4.9 Refresh fails after a write.** Open the drawer and let it load. In Chrome or Edge DevTools, press
  Ctrl+Shift+P, run "Show Network request blocking", tick "Enable network request blocking", and add the pattern
  `*/api/v1/analysis?*` (Firefox: Network → Request blocking icon, pattern `api/v1/analysis?`). The pattern blocks
  only the reloading GET; the PUT has no `?` and still goes through. Add a comment.
  In Edge, the panel opens in the hidden Quick View area; it is quicker to go to Network, right-click the
  `analysis?project=…` GET and choose "Block request URL". Esc toggles Quick View, or use ⋯ → More tools →
  Network request blocking.
  **Expect:** the warning "The change was saved, but the current assessment could not be loaded…"; writes blocked.
  Untick "Enable network request blocking", click "Reload assessment". **Expect:** the comment is there exactly once;
  writes are enabled.
- [ ] **T4.10 Release rules via API.** Uses `product-a` → `INT-SYNC-YAML` ("Neutral" since T3.5) and
  `product-a` → `INT-SYNC-TEXT` ("Local"). Note both rows' `decisionOrigin` and `decisionVersion` first.

  ```shell
  read PA_YAML_C YAML_V <<< "$(api "$DT/api/v1/finding/project/$PA" | jq -r '.[] | select(.vulnerability.vulnId=="INT-SYNC-YAML") | "\(.component.uuid) \(.vulnerability.uuid)"')"
  api "$DT/api/v1/analysis?project=$PA&component=$PA_YAML_C&vulnerability=$YAML_V" | jq '{decisionOrigin, decisionVersion}'
  api "$DT/api/v1/analysis?project=$PA&component=$PA_TEXT_C&vulnerability=$TEXT_V" | jq '{decisionOrigin, decisionVersion}'
  code() { curl -sS -o /dev/null -w '%{http_code}\n' -X PUT -H "X-Api-Key: $KEY" -H 'Content-Type: application/json' "$DT/api/v1/analysis" -d "$1"; }

  # (a) Release a row that is not LOCAL: expect 409
  code "{\"project\":\"$PA\",\"component\":\"$PA_YAML_C\",\"vulnerability\":\"$YAML_V\",\"decisionAction\":\"RELEASE_LOCAL\"}"
  # (b) Release with a decision field, on the LOCAL row so a 409 can't hide the 400: expect 400
  code "{\"project\":\"$PA\",\"component\":\"$PA_TEXT_C\",\"vulnerability\":\"$TEXT_V\",\"decisionAction\":\"RELEASE_LOCAL\",\"analysisState\":\"NOT_AFFECTED\"}"
  # (c) Comment only, without a comment: expect 400
  code "{\"project\":\"$PA\",\"component\":\"$PA_TEXT_C\",\"vulnerability\":\"$TEXT_V\",\"decisionAction\":\"COMMENT_ONLY\"}"
  ```

  **Expect:** `409`, `400`, `400`. Re-run the two `analysis` calls: owner and version are unchanged on both rows.
  Repeat (a) on an "Inherited" row (e.g. `INT-SYNC-TEXT` after T4.4); expect `409` there too.
- [ ] **T4.11 `COMMENT_ONLY` on a finding with no analysis.** Use `product-b` → `INT-SYNC-YAML`: snakeyaml is outside
  every marker and no earlier test writes to it. Not `product-b` → `INT-SYNC-TEXT`, which inherits from `base-os`
  in phase 3. Check first that the analysis GET returns `404`. Add a comment in History.
  **Expect:** a `NEUTRAL` row at version 0, state Not Set, with the comment.
- [ ] **T4.12 Global vulnerability audit uses the same drawer.** Open Vulnerability Audit, find `INT-SYNC-TEXT` on
  `product-a`. **Expect:** ownership, Take/Release, and Sources behave as on the project page.

---

## Phase 5: Several sources (25 min)

Jackson-databind on `product-a` is below both `base-os` and `runtime`.

- [ ] **T5.1 Agreement.** On `base-os` → `INT-SYNC-JACKSON`, set Not Affected, Code Not Present, suppressed, details
  "OS view". On `runtime` → `INT-SYNC-JACKSON`, set the same structured decision with details "Runtime view".
  "Same" includes Suppressed: if only one source is suppressed, the sources conflict and `product-a` withdraws (T5.2).
  First release `product-a` → `INT-SYNC-JACKSON` if it is `LOCAL` from T1.3.
  **Expect:** `product-a` inherits; Sources lists both projects, each with its own details.
- [ ] **T5.2 Conflict withdraws.** Change `runtime`'s justification to Requires Configuration.
  **Expect:** `product-a` withdraws to Not Set, not suppressed, "Neutral"; no Sources tab; no hint about how many
  sources disagree.
- [ ] **T5.3 Agreement again.** Set `runtime` back. **Expect:** `product-a` inherits again.
- [ ] **T5.4 In Triage votes.** Set `runtime` to In Triage. **Expect:** conflict, `product-a` withdraws.
  Set it back.
- [ ] **T5.5 Neutral source abstains.** Release `runtime`'s decision (it becomes Neutral).
  **Expect:** `product-a` inherits from `base-os` alone; Sources lists only `base-os`.
- [ ] **T5.6 Classifier allow-list.** Re-upload `product-a` with `rt` changed to `"type": "library"`.
  **Expect:** `runtime` no longer appears in `ASSESSMENT_EMBEDDING` for `product-a`; jackson inherits from `base-os`
  only. Restore with the original BOM.
- [ ] **T5.7 Case-sensitive name match.** Re-upload `product-a` with the marker named `Base-OS`.
  **Expect:** no source for that marker; commons-text withdraws. Restore.
- [ ] **T5.8 Ambiguous component in a source.** Add a second component with the same jackson PURL to
  `source-runtime.json` (different `bom-ref`) and re-upload `runtime`.
  **Expect:** `product-a` jackson withdraws, even though `base-os` matches cleanly. Restore. If the import merges
  the two components into one, this case can't be built from a BOM; skip it. Observed on this branch: the import
  merges them (`runtime` keeps one jackson component), so T5.8 is covered only by unit tests.

---

## Phase 6: Other writers (40 min)

Each writer must cause a reconcile without any manual step.

- [ ] **T6.1 VEX import on the source.** Export a VEX from `base-os` (project page or
  `GET /api/v1/vex/cyclonedx/project/$OS`), change the analysis of `INT-SYNC-TEXT` to `in_triage`, and apply it to
  `base-os` with "Apply VEX". **Expect:** source "Local"; `product-a` follows within seconds.
- [ ] **T6.2 VEX import on the target over an inherited row.** Apply a VEX to `product-a` that changes
  `INT-SYNC-TEXT`. **Expect:** `product-a` row becomes "Local".
- [ ] **T6.3 Vulnerability policy on the source.** Policy Management → Vulnerability Policies → Create Policy. There
  is no project picker; scope the policy in its condition. General: mode Apply. Condition:
  `vuln.id == "INT-SYNC-TEXT" && project.name == "base-os"`. Analysis: Not Affected, Code not reachable, Suppress.
  Save, then Reanalyze `base-os`.
  **Expect:** source shows "Policy" with the policy explanation; every target whose `INT-SYNC-TEXT` row is not
  `LOCAL` inherits the policy decision (`product-b`; `product-a` only if its row was released).
- [ ] **T6.4 Policy on the target wins over inheritance.** Create a second policy with a different decision and
  condition `vuln.id == "INT-SYNC-TEXT" && project.name == "product-b"`, and re-analyze `product-b`. **Expect:** `product-a` row is "Policy" with the policy's values; Sources tab gone.
  No "Release" button is shown. Remove the policy and re-analyze: the row returns to "Neutral", then "Inherited".
- [ ] **T6.5 Source BOM drops the component.** Re-upload `base-os` without commons-text.
  **Expect:** `product-a` → `INT-SYNC-TEXT` withdraws. Restore the BOM and re-assess the source finding.
- [ ] **T6.6 Target created before the source.** Delete `runtime`, upload a new target `product-c` that embeds
  `runtime 2.0`, then create `runtime 2.0` again with a decision on jackson.
  **Expect:** `product-c` inherits once `runtime` exists, without re-uploading `product-c`.
- [ ] **T6.7 Rename the source project.** Rename `base-os` to `base-os-renamed`.
  **Expect:** `product-a` withdraws everything inherited from it. Rename back: it inherits again.
- [ ] **T6.8 New source version.** Clone `base-os` to version 1.1 (with findings and analyses), then re-upload
  `product-a` with its marker at version 1.1.
  **Expect:** `product-a` withdraws values from 1.0 and inherits from 1.1. Inherited rows of a cloned *target* are
  not copied (clone `product-a` and check the clone has no `INHERITED` origins before it reconciles).
- [ ] **T6.9 Deactivate or delete the source.** Mark `base-os` inactive.
  **Expect:** `product-a` withdraws. Reactivate: inherits again. Then delete a disposable source and check its
  targets withdraw.
- [ ] **T6.10 Component edit on the target.** In `product-a`, change the marker component `base-os` version to 9.9
  through the component edit dialog. **Expect:** inherited rows withdraw. Change it back: they return. Editing only a
  component description triggers nothing (no new outbox row).
- [ ] **T6.11 Parent changes.** Give `product-a` a parent project, and remove it again.
  **Expect:** an `ACCESS_CHANGED` outbox row for `product-a`; no visible change while ACL is off.

---

## Phase 7: Access control and source confidentiality (30 min)

1. Create teams `team-a` and `team-b`, each with one user and the `VIEW_PORTFOLIO`, `VIEW_VULNERABILITY` and

   `VULNERABILITY_ANALYSIS` permissions. Without `VIEW_VULNERABILITY` the Audit Vulnerabilities tab is hidden.
2. Enable portfolio access control (Administration → Access Management → Portfolio Access Control).
3. Map `team-a` to `base-os`, `runtime`, `product-a`. Map `team-b` to `product-b` only.

- [ ] **T7.1 Toggling ACL queues full passes.** After step 2, **Expect:** a work row for every target with a marker
  and a short backlog spike in `dt_assessment_sync_backlog_work`.
- [ ] **T7.2 Eligible only if every target team can see the source.** **Expect:** `product-b` (team-b cannot see
  `base-os`) withdraws its inherited rows. `product-a` keeps inheriting.
- [ ] **T7.3 Granting access restores.** Map `team-b` to `base-os`. **Expect:** `product-b` inherits again.
  Remove the mapping: it withdraws again.
- [ ] **T7.4 Source text hidden from a reader without source access.** As admin, while `product-a` →
  `INT-SYNC-TEXT` is "Inherited", click "Take local ownership" (the source trail is kept as provenance). Create
  `team-c` with the same permissions and map it to `product-a` only. Log in as the team-c user and open the finding.
  **Expect:** the decision is visible; there is no Sources tab; the GET response (DevTools → Network) has an empty
  `sourceAssessments` and no field that names or counts sources. As the team-a user, the Sources tab is still there.
  Side effect, also expected: `product-a`'s other inherited rows withdraw, because team-c cannot see the sources.
- [ ] **T7.5 API key follows its team.** Create an API key on `team-c` and call `analysis` with it.
  **Expect:** same visibility as T7.4. Delete `team-c` afterwards.
- [ ] **T7.6 Team deletion.** Delete `team-b`. **Expect:** `ACCESS_CHANGED` rows for the projects it could access.
- [ ] **T7.7 Disable ACL again.** **Expect:** full passes; `product-b` inherits again.

---

## Phase 8: VEX/VDR export (10 min)

- [ ] **T8.1 Export carries the inherited decision.** Export VEX for `product-a`.
  **Expect:** `INT-SYNC-TEXT` has the inherited state and justification, and a
  `dependency-track:assessment-source` property naming `base-os`.
- [ ] **T8.2 Details only when all sources agree on text.** With jackson inherited from both sources with different
  details (T5.1), **Expect:** no detail text for jackson, but both sources named. With equal details, the shared text
  is exported.
- [ ] **T8.3 Export as a user without source access** (team-c from T7.4, before deleting it). **Expect:** no source text and no
  source property for sources the caller cannot see.
- [ ] **T8.4 VDR export** of `product-a`. **Expect:** same rules as VEX.

---

## Phase 9: Notifications, metrics, logs (15 min)

- [ ] **T9.1 Audit change notification.** Create an alert with the Console publisher, group Project Audit Change,
  scope portfolio. Change the source decision on `base-os` → `INT-SYNC-TEXT`.
  **Expect:** the API server console prints an audit change notification for `product-a` ("Analysis Decision: …").
  A comment-only source change prints none for the target.
- [ ] **T9.2 Policies and metrics refresh.** After an inherited suppression, the `product-a` dashboard counts the
  finding as suppressed without a manual metrics refresh.
- [ ] **T9.3 Gauges.** `curl -s http://localhost:9100/metrics | grep dt_assessment_sync`.
  **Expect:** mode gauge 1 for `ACTIVE`; backlog gauges 0 when idle; `dt_assessment_sync_inherited` equals the number
  of `INHERITED` origins; `rollback_incomplete` 0 in `ACTIVE`.
- [ ] **T9.4 Logs.** With DEBUG on, a source change logs capture, outbox dispatch, the target batch, and the voting
  reasons. **Expect:** UUIDs and enums only; no details text, comments, or project names in the sync logs.

---

## Phase 10: Verification, withdrawal, rollback (30 min)

- [ ] **T10.1 Verification repairs drift.** In SQL, set `"STATE" = 'EXPLOITABLE'` on the `product-a` /
  `INT-SYNC-TEXT` analysis while it is `INHERITED` (this bypasses every hook). Wait for the next maintenance run.
  **Expect:** `dt_assessment_sync_drift_total{operation="VERIFY"}` increases, a full pass runs, and the row is back to
  the source decision. Verification does not turn `LOCAL` or legacy rows into `INHERITED`.
- [ ] **T10.2 Resilience.** Make 5 source changes in quick succession, stop the API server before the work drains,
  start it again. **Expect:** the outbox and work rows drain after restart; the final target state matches the
  last source state.
- [ ] **T10.3 Mode `CAPTURE` pauses.** Set `CAPTURE`, restart, change a source decision.
  **Expect:** the target does not change, work stays pending, no busy loop in the logs. Back to `ACTIVE`: it applies.
- [ ] **T10.4 Withdrawal.** Take a `LOCAL` row with a kept trail first (T4.1 pattern). Set `WITHDRAW`, restart, wait
  for the maintenance run.
  **Expect:** every `INHERITED` row is reset to Not Set, not suppressed, "Neutral"; local comments remain;
  `LOCAL`, `POLICY` rows keep their values; every Sources tab is gone, including on the kept-trail `LOCAL` row.
  Policies and metrics refresh (dashboard counts change). New source changes do not inherit.
- [ ] **T10.5 Rollback gauges.** **Expect:** `dt_assessment_sync_inherited` 0, and `rollback_incomplete` 0 once the
  sweep has finished.
- [ ] **T10.6 Back to `OFF`.** Set `OFF`, restart. **Expect:** writes work; the drawer still shows ownership;
  `rollback_incomplete` stays 0.

---

## Phase 11: Regressions outside the feature (15 min)

- [ ] **T11.1 Policy violation audit unchanged.** Open a policy violation's analysis drawer.
  **Expect:** no ownership line, no Take/Release buttons, no Sources tab; saving works as before.
- [ ] **T11.2 Projects without markers.** On a project that embeds nothing, assess a finding and upload a BOM.
  **Expect:** no `ASSESSMENT_SYNC_WORK` row is created for it.
- [ ] **T11.3 Finding list.** The project findings list shows inherited suppressions as suppressed, and filtering by
  analysis state includes inherited rows.
- [ ] **T11.4 Another locale.** Switch the UI to German. **Expect:** the new labels are translated, no raw
  `message.assessment_*` keys.
- [ ] **T11.5 Bulk audit, if available.** Any existing bulk analysis action still works on mixed `LOCAL`, `INHERITED`
  and `NEUTRAL` rows and makes edited rows `LOCAL`.

---

## Findings from the 9 Nov 2026 run (phases 0–6)

Passed: T0.1–T6.11. Skipped: T5.8 (the BOM import merges duplicate components).

1. **Mode gauge is stuck at `OFF`.** `/metrics` reports `dt_assessment_sync_mode{mode="OFF"} 1` while the log says
   `Starting assessment sync relay mode=ACTIVE` (seen in `CAPTURE` too). T9.3 will fail.
2. **VEX import always takes local ownership.** `CycloneDXVexImporter` sends `TAKE_LOCAL` for every entry, also
   unchanged ones. Re-applying an exported VEX turns every listed inherited or neutral row into `LOCAL` and stops
   inheritance (seen on `product-a` / `INT-SYNC-YAML`: Neutral v1 → Local v2, decision unchanged). ADR 045 does not
   say whether unchanged entries should take ownership.
3. **Drawer label for a finding with no analysis** is "Unknown (legacy or unavailable)", not "Neutral".
4. **Test-plan corrections made during the run:** T4.11 uses `product-b` / `INT-SYNC-YAML`; T5.1 needs Suppressed to
   match on both sources; T6.3/T6.4 scope policies in the CEL condition (`project.name == "…"`), not a project picker.
5. **Automation limits, not bugs:** the parent picker in project details does not open under browser automation, and
   Upload BOM cannot attach a file; both were done through the same API calls the UI makes.

### 12 Nov 2026 run (phases 7–8)

Passed: T7.1–T7.7, T8.3, T8.4 (VDR matches VEX). T8.1 passes for sources with details, T8.2 omits the differing
text as expected.

6. **Export names sources only when they share non-blank text.** `ExportedExplanation.of` returns nothing when any
   readable source has blank details or the details differ, so `dependency-track:assessment-source` is dropped too.
   Seen on `product-b` / `INT-SYNC-TEXT` (policy source, no details) and `product-a` / `INT-SYNC-JACKSON` (two sources,
   "OS View" vs "Runtime view"). T8.1/T8.2 expected names in both cases; ADR 045 does not specify export content, so
   decide which is intended.
7. **A kept trail is a snapshot.** After "Take local ownership", later source detail changes do not reach the kept
   trail (`product-c` jackson kept blank details after `runtime` gained "Runtime view"). Consistent with LOCAL rows
   not reconciling.
8. **Plan corrections:** phase 7 teams also need `VIEW_VULNERABILITY`, otherwise the Audit Vulnerabilities tab is
   hidden. T7.4/T8.3 used `product-c` / `INT-SYNC-JACKSON`, because a reader without source access only meets a source
   on a kept trail of a LOCAL row; an inherited row requires every target team to see the source.

### 12 Nov 2026 run (phase 9)

Passed: T9.1 (source change notifies the source and both affected targets; a comment-only source change notifies
none), T9.2 (metrics suppressed counts match without a manual refresh), T9.4 for the sync loggers' own messages.

9. **`rollback_incomplete` is 1 in `ACTIVE`.** Same cause as finding 1: both gauges call `AssessmentSyncMode.current()`
   and report `OFF`. Hypothesis, unverified: gauges run on the management server thread, where
   `ConfigProvider.getConfig()` resolves through a different context class loader without the dev profile.
10. **MDC context reaches sync log lines.** During a VEX import, `AssessmentChangeRecorder` lines carry
    `[projectName=…, vexUploadToken=…, projectVersion=…]`; REST writes carry `[principal=…, requestUri=…]`. Not
    written by the sync code, but it puts project names in sync logs, which T9.4 forbids.
11. **Console publisher omits the project** on audit-change notifications, so mapping a notification to a target
    needs the sync log timing.

### 12 Nov 2026 run (phase 10)

Passed: T10.1–T10.6.

- T10.1: a direct SQL write on an inherited row (`EXPLOITABLE`, unsuppressed) was repaired by the next `VERIFY`
  run (`drift=1`, `dt_assessment_sync_drift_total{operation="VERIFY"}` 1); `LOCAL` rows stayed `LOCAL`.
- T10.2: 5 source writes, then `SIGKILL` before dispatch left 5 outbox rows; after restart they drained in about
  20 s and targets matched the last source state. A scripted kill was needed, because dispatch takes under a second.
- T10.3: in `CAPTURE` the change stayed in the outbox, no workflow ran, the relay only logged one skip per second;
  back in `ACTIVE` it applied within seconds.
- T10.4: `WITHDRAW` maintenance ran right after startup: inherited rows reset to Not Set and Neutral with local
  comments kept, `LOCAL` values kept, every source trail removed (including the kept trail on a `LOCAL` row),
  metrics refreshed, and new source changes recorded nothing.
- T10.5/T10.6: `inherited` 0, `rollback_incomplete` 0; in `OFF`, writes work and still return `decisionOrigin`.

12. **Switching `WITHDRAW` → `ACTIVE` restores inheritance only at the next `VERIFY` run** (here 1.5 min later,
    `drift=3`). With the default daily cron (`0 3 * * *` UTC), inherited decisions can take up to a day to return
    unless a source or target change triggers a pass. Kept trails on `LOCAL` rows do not return. Worth a line in
    `docs/assessment-sync-operations.md`.

### 12 Nov 2026 run (phase 11, mode `ACTIVE`)

Passed: T11.1 (policy violation drawer has no ownership, Take/Release or Sources; saving stores the violation
analysis), T11.2 (a project without markers gets no work row or embedding after upload and assessment), T11.3
(inherited suppressed rows are hidden by default and shown with their state when suppressed findings are shown),
T11.4 (German UI falls back to English for the 18 untranslated `assessment_*` keys, no raw keys). T11.5 not
applicable: the frontend has no bulk audit action.

---

## Cleanup (5 min)

1. Remove the lines added to `application-dev.properties`.
2. `make apiserver-dev-remove-containers` for a clean database next time.
