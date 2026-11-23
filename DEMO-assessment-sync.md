# Demo script: assessment synchronization

A compact walkthrough of [`MANUAL-TEST-PLAN-assessment-sync.md`](MANUAL-TEST-PLAN-assessment-sync.md) for a live demo.
Test IDs in brackets point to the full test for each step.

Demo time: about 25 minutes, plus 5 minutes for questions. Prep: about 30 minutes, the day before.

| # | Scene | Time |
|---|---|---|
| 1 | The setup: sources, targets, markers | 2 min |
| 2 | Inheritance | 4 min |
| 3 | Source changes propagate | 2 min |
| 4 | Scope: only below a marker | 1 min |
| 5 | Local ownership: take and release | 4 min |
| 6 | Several sources: agreement and conflict | 4 min |
| 7 | VEX export | 2 min |
| 8 | Policy as a source | 2 min |
| 9 | Access control (optional) | 3 min |
| 10 | Operations: modes, metrics, withdrawal | 1 min |

---

## Prep (about 30 min, the day before)

1. **Clean database (optional).** `make apiserver-dev-remove-containers AGENT=1`. This deletes all data.
2. **Backend in `ACTIVE`.** In `apiserver/src/main/resources/application-dev.properties` set
   `dt.assessment-sync.mode=ACTIVE`, then `make apiserver-dev AGENT=1`. No need to go through `OFF` and `CAPTURE`.
3. **Frontend as a production build**, not the dev server (its reloads discard drafts mid-demo):

   ```shell
   cd ~/git/frontend && npm run build
   VUE_APP_SERVER_URL=http://localhost:8080 npx vite preview --port 5173 --strictPort --host 0.0.0.0
   ```

4. **Seed data with the script** (about 1 minute): `python3 demo-setup-assessment-sync.py`. It asks for the admin
   password; on a fresh database it changes the default `admin` password to the one you enter. It does three things:
   1. Creates the three internal vulnerabilities (test plan 0.4), uploads the BOMs in the order `base-os`, `runtime`,
      `product-a`, `product-b` (test plan 0.5 and 0.6), and waits for the findings: 3, 1, 3, 3.
   2. Pre-assesses so the live scenes stay short:
      - `base-os` → `INT-SYNC-YAML`: Not Affected, Code Not Reachable, Suppressed (scene 4).
      - `runtime` → `INT-SYNC-JACKSON`: Not Affected, Code Not Present, Suppressed, details "Runtime view" (scene 6).
   3. For scene 9: creates `team-b` with `VIEW_PORTFOLIO`, `VIEW_VULNERABILITY`, `VULNERABILITY_ANALYSIS` and user
      `user-b` (same password as admin), not mapped to any project. Portfolio access control stays off.
5. **Browser tabs, in order:** `base-os` findings, `product-a` findings, `product-b` findings, `runtime` findings,
   `http://localhost:9000/metrics`.
6. **Rehearse once,** then reset by repeating steps 1–5. The scenes change data, so a second run on the same database
   starts from a different state.

### Known quirks to avoid on stage

- The Projects list shows an **empty Classifier cell for `runtime`**. It is `PLATFORM`; the list has no label for it.
  This is an upstream frontend bug, unrelated to the feature.
- After a change, **wait 2–3 seconds and reopen the drawer** on the other project. Sync is asynchronous.
- Two sources agree only if **Suppressed** matches as well.

---

## Scene 1: The setup (2 min)

**Say:** a product embeds an OS image and a runtime. The OS team already assessed the OS's vulnerabilities; the product
team shouldn't have to repeat that.

1. Projects list: `base-os` (operating system), `runtime` (platform), `product-a` (application).
2. `product-a` → Dependency Graph: `base-os` and `runtime` are components of `product-a`. These are the **markers**:
   matched by name and version to the source projects.
3. Point out the layout: `jackson-databind` sits below both markers, `commons-text` below `base-os` only, and
   `snakeyaml` directly below the product.
4. Mention the rule: only assembled units (OS, platform, container, application, device, firmware) are markers.
   Libraries never are [T5.6].

## Scene 2: Inheritance (4 min) [T3.1, T3.2]

1. `base-os` → `INT-SYNC-TEXT`: Not Affected, Code Not Reachable, Suppressed, details "OS team: not reachable". Save.
   Ownership shows **Local**.
2. `product-a` → `INT-SYNC-TEXT`. **Show:**
   - same decision, suppressed, ownership **Inherited**;
   - **Sources** tab: `base-os (1.0)` / `commons-text (1.9)`, the OS team's details and history, with working links;
   - the product's own Details and History stay clean; source text never mixes into local history.
3. `product-a` findings list: the finding is hidden as suppressed. Toggle "show suppressed" to see it.

## Scene 3: Source changes propagate (2 min) [T3.3, T3.4]

1. `base-os` → `INT-SYNC-TEXT`: change to Exploitable, untick Suppressed, Save.
2. `product-a`: Exploitable, not suppressed, still **Inherited**.
3. `base-os`: add the comment "OS review 2". `product-a`: it appears under Sources, not in History.
4. Set `base-os` back to Not Affected, Suppressed. `product-a` follows.

## Scene 4: Scope (1 min) [T3.5]

1. `product-a` → `INT-SYNC-YAML`: **Neutral**, Not Set, no Sources tab, although `base-os` marked it Not Affected
   in prep.
2. **Say:** `snakeyaml` hangs off the product directly, not below a marker, so the OS team's decision doesn't apply.

## Scene 5: Local ownership (4 min) [T4.1–T4.4]

All on `product-a` → `INT-SYNC-TEXT`.

1. Click **Take local ownership**. Ownership **Local**, decision unchanged, the Sources tab stays as provenance.
2. `base-os`: change to Exploitable. `product-a` keeps Not Affected: a local decision is never overwritten.
3. `product-a`: click **Release local ownership**, confirm. It becomes **Neutral**, then within seconds **Inherited**
   with the current source decision (Exploitable).
4. Set `base-os` back to Not Affected, Suppressed, for the next scenes.
5. **Optional (2 min) [T4.7]:** open the finding in two tabs. Take ownership in tab 1, then save a change in tab 2.
   Tab 2 shows the conflict warning, keeps the draft, and offers "Reload for review".

## Scene 6: Several sources (4 min) [T5.1–T5.5]

1. `base-os` → `INT-SYNC-JACKSON`: Not Affected, Code Not Present, **tick Suppressed**, details "OS view". Save.
   `runtime` is suppressed from prep; without the tick the sources conflict and `product-a` stays Neutral.
2. `product-a` → `INT-SYNC-JACKSON`: **Inherited**; Sources lists `base-os` and `runtime`, each with its own details.
3. `runtime`: change the justification to Requires Configuration.
4. `product-a`: withdraws to **Neutral**, Not Set. No hint of who disagreed or how many sources there are.
5. Set `runtime` back. `product-a` inherits again.
6. **Say:** In Triage counts as a vote and causes a conflict. A Neutral source abstains.

## Scene 7: VEX export (2 min) [T8.1]

1. `product-a` → Export VEX.
2. **Show** `INT-SYNC-TEXT`: inherited state and justification, the details "OS team: not reachable", and the property
   `dependency-track:assessment-source` naming `base-os@1.0 commons-text@1.9`.
3. **Show** `INT-SYNC-JACKSON`: both sources are named, but no details, because "OS view" and "Runtime view" differ
   [T8.2].
4. **Say:** re-importing this VEX leaves unchanged entries alone: they keep their ownership, and the source text stays
   source text instead of becoming local details.

## Scene 8: Policy as a source (2 min) [T6.3]

1. Policy Management → Vulnerability Policies → Create Policy. Mode Apply. Condition:
   `vuln.id == "INT-SYNC-TEXT" && project.name == "base-os"`. Analysis: Not Affected, Code Not Reachable, Suppress.
   Save, then Reanalyze `base-os`.
2. `base-os` → `INT-SYNC-TEXT`: ownership **Policy**. `product-b` → `INT-SYNC-TEXT`: **Inherited** from the policy
   decision. `product-a` only follows if its row isn't Local.
3. **Say:** a policy on the target itself wins over inheritance and hides the Release button [T6.4].

## Scene 9: Access control (3 min, optional) [T7.2, T7.3]

1. Administration → Access Management → Portfolio Access Control: enable. Map `team-b` to `product-b` only.
2. `product-b` → `INT-SYNC-TEXT`: withdraws to **Neutral**. Someone on `team-b` can't see `base-os`, so its
   decision must not leak into a project they can read.
3. Map `team-b` to `base-os` as well. `product-b` inherits again.
4. **Say:** a reader without source access who meets a kept trail sees the decision, but no source names or text,
   in the UI, the API and the VEX export [T7.4, T8.3].
5. Disable portfolio access control again.

## Scene 10: Operations (1 min)

1. **Say:** four modes, set in configuration and applied on restart: `OFF`, `CAPTURE` (records changes, applies
   nothing), `ACTIVE`, `WITHDRAW` (resets every inherited row to Neutral, keeps local and policy decisions).
2. Metrics tab: `dt_assessment_sync_mode{mode="ACTIVE"}` is 1; `dt_assessment_sync_backlog_*` are 0 when idle;
   `dt_assessment_sync_inherited` counts inherited rows.
3. A daily verification run repairs drift, such as direct database edits [T10.1].

---

## Behaviour worth knowing, if asked

1. A kept trail after "Take local ownership" is a snapshot; later source changes don't update it.
2. After `WITHDRAW` → `ACTIVE`, unchanged projects inherit again only at the next verification run (daily by default).
   `docs/assessment-sync-operations.md` describes this.
3. A target needs every one of its teams to see a source before it inherits from it.
