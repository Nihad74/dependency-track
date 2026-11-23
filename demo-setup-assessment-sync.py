#!/usr/bin/env python3
"""Seeds the data for DEMO-assessment-sync.md (prep steps 4-6).

Creates the three internal vulnerabilities, uploads the four BOMs, waits for the findings,
pre-assesses the two findings the demo relies on, and creates team-b with one user.

Usage: python3 demo-setup-assessment-sync.py
Env:   DT_URL (default http://localhost:8080), DT_ADMIN_PASSWORD (prompted if unset).

On a fresh database the admin password is still "admin" and must be changed first;
the script does that, setting it to the password you enter. Safe to re-run: existing
vulnerabilities, team, user and memberships are kept.
"""

import base64
import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DT = os.environ.get("DT_URL", "http://localhost:8080").rstrip("/")

VULNS = [
    ("INT-SYNC-JACKSON", "CRITICAL", "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2.2", "2.13.2.2"),
    ("INT-SYNC-TEXT", "HIGH", "pkg:maven/org.apache.commons/commons-text@1.9", "1.9"),
    ("INT-SYNC-YAML", "MEDIUM", "pkg:maven/org.yaml/snakeyaml@1.33", "1.33"),
]

JACKSON = {"type": "library", "group": "com.fasterxml.jackson.core", "name": "jackson-databind",
           "version": "2.13.2.2", "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.2.2"}
TEXT = {"type": "library", "group": "org.apache.commons", "name": "commons-text",
        "version": "1.9", "purl": "pkg:maven/org.apache.commons/commons-text@1.9"}
YAML = {"type": "library", "group": "org.yaml", "name": "snakeyaml",
        "version": "1.33", "purl": "pkg:maven/org.yaml/snakeyaml@1.33"}


def bom(root, components, dependencies):
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"bom-ref": root[0], "type": root[1], "name": root[2], "version": root[3]}},
        "components": [dict(c[1], **{"bom-ref": c[0]}) for c in components],
        "dependencies": [{"ref": ref, "dependsOn": deps} for ref, deps in dependencies],
    }


# Sources first, so the markers resolve when the targets are indexed.
BOMS = [
    ("base-os", "1.0", 3, bom(("root", "operating-system", "base-os", "1.0"),
                              [("jackson", JACKSON), ("text", TEXT), ("yaml", YAML)],
                              [("root", ["jackson", "text", "yaml"]), ("jackson", []), ("text", []), ("yaml", [])])),
    ("runtime", "2.0", 1, bom(("root", "platform", "runtime", "2.0"),
                              [("jackson", JACKSON)],
                              [("root", ["jackson"]), ("jackson", [])])),
    ("product-a", "1.0", 3, bom(("product", "application", "product-a", "1.0"),
                                [("os", {"type": "operating-system", "name": "base-os", "version": "1.0"}),
                                 ("rt", {"type": "platform", "name": "runtime", "version": "2.0"}),
                                 ("jackson", JACKSON), ("text", TEXT), ("yaml", YAML)],
                                [("product", ["os", "rt", "yaml"]), ("os", ["jackson", "text"]), ("rt", ["jackson"]),
                                 ("jackson", []), ("text", []), ("yaml", [])])),
    ("product-b", "1.0", 3, bom(("product", "application", "product-b", "1.0"),
                                [("os", {"type": "operating-system", "name": "base-os", "version": "1.0"}),
                                 ("jackson", JACKSON), ("text", TEXT), ("yaml", YAML)],
                                [("product", ["os", "yaml"]), ("os", ["jackson", "text"]),
                                 ("jackson", []), ("text", []), ("yaml", [])])),
]

PRE_ASSESSMENTS = [
    ("base-os", "1.0", "INT-SYNC-YAML", {"analysisState": "NOT_AFFECTED",
                                         "analysisJustification": "CODE_NOT_REACHABLE", "isSuppressed": True}),
    ("runtime", "2.0", "INT-SYNC-JACKSON", {"analysisState": "NOT_AFFECTED",
                                            "analysisJustification": "CODE_NOT_PRESENT", "isSuppressed": True,
                                            "analysisDetails": "Runtime view"}),
]

TEAM = "team-b"
TEAM_USER = "user-b"
TEAM_PERMISSIONS = ["VIEW_PORTFOLIO", "VIEW_VULNERABILITY", "VULNERABILITY_ANALYSIS"]

token = None


def request(method, path, body=None, form=None, expect=(200, 201, 204, 304)):
    headers = {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(DT + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read().decode()
    if status not in expect:
        sys.exit(f"{method} {path} failed with {status}: {text[:300]}")
    return status, text


def login(password):
    global token
    status, text = request("POST", "/api/v1/user/login",
                           form={"username": "admin", "password": password}, expect=(200, 401))
    if status == 200:
        token = text
        return
    # Fresh database: the default password must be changed before the first login.
    status, text = request("POST", "/api/v1/user/forceChangePassword",
                           form={"username": "admin", "password": "admin",
                                 "newPassword": password, "confirmPassword": password},
                           expect=(200, 401, 406))
    if status != 200:
        sys.exit(f"Login failed: wrong admin password, and the default password change was refused ({status}).")
    print("Changed the default admin password.")
    token = request("POST", "/api/v1/user/login", form={"username": "admin", "password": password})[1]


def project_uuid(name, version):
    query = urllib.parse.urlencode({"name": name, "version": version})
    return json.loads(request("GET", f"/api/v1/project/lookup?{query}")[1])["uuid"]


def findings(project):
    return json.loads(request("GET", f"/api/v1/finding/project/{project}")[1])


def create_vulnerabilities():
    for vuln_id, severity, purl, version in VULNS:
        status, _ = request("PUT", "/api/v1/vulnerability", body={
            "vulnId": vuln_id, "title": vuln_id, "severity": severity,
            "affectedComponents": [{"identityType": "PURL", "identity": purl,
                                    "versionType": "EXACT", "version": version}],
        }, expect=(201, 409))
        print(f"Vulnerability {vuln_id}: {'created' if status == 201 else 'already exists'}")


def upload_boms():
    for name, version, _, content in BOMS:
        encoded = base64.b64encode(json.dumps(content).encode()).decode()
        request("PUT", "/api/v1/bom", body={"projectName": name, "projectVersion": version,
                                            "autoCreate": True, "bom": encoded})
        print(f"Uploaded BOM for {name} {version}")


def wait_for_findings(timeout_seconds=180):
    pending = {(name, version): expected for name, version, expected, _ in BOMS}
    deadline = time.monotonic() + timeout_seconds
    while pending and time.monotonic() < deadline:
        for (name, version), expected in list(pending.items()):
            status, text = request("GET", "/api/v1/project/lookup?" + urllib.parse.urlencode(
                {"name": name, "version": version}), expect=(200, 404))
            if status == 200 and len(findings(json.loads(text)["uuid"])) >= expected:
                print(f"Findings ready for {name} {version}: {expected}")
                del pending[(name, version)]
        if pending:
            time.sleep(3)
    if pending:
        missing = ", ".join(f"{n} {v}" for n, v in pending)
        sys.exit(f"No findings after {timeout_seconds} s for: {missing}. Check that the internal analyzer is enabled "
                 "(Administration > Analyzers > Internal), then re-run this script.")


def pre_assess():
    for name, version, vuln_id, decision in PRE_ASSESSMENTS:
        project = project_uuid(name, version)
        finding = next(f for f in findings(project) if f["vulnerability"]["vulnId"] == vuln_id)
        request("PUT", "/api/v1/analysis", body=dict(decision, project=project,
                                                     component=finding["component"]["uuid"],
                                                     vulnerability=finding["vulnerability"]["uuid"]))
        print(f"Assessed {name} {version} / {vuln_id}: {decision['analysisState']}")


def create_team_and_user(password):
    teams = json.loads(request("GET", "/api/v1/team")[1])
    team = next((t for t in teams if t["name"] == TEAM), None)
    if team is None:
        team = json.loads(request("PUT", "/api/v1/team", body={"name": TEAM})[1])
    for permission in TEAM_PERMISSIONS:
        request("POST", f"/api/v1/permission/{permission}/team/{team['uuid']}")
    status, _ = request("PUT", "/api/v1/user/managed", body={
        "username": TEAM_USER, "fullname": "User B", "email": "user-b@example.com",
        "newPassword": password, "confirmPassword": password,
        "forcePasswordChange": False, "nonExpiryPassword": True, "suspended": False,
    }, expect=(201, 409))
    request("POST", f"/api/v1/user/{TEAM_USER}/membership", body={"uuid": team["uuid"]})
    print(f"Team {TEAM} with {', '.join(TEAM_PERMISSIONS)}; user {TEAM_USER} "
          f"{'created' if status == 201 else 'already exists'} (same password as admin). Not mapped to any project.")


def main():
    password = os.environ.get("DT_ADMIN_PASSWORD") or getpass.getpass("Admin password (new one on a fresh DB): ")
    try:
        urllib.request.urlopen(DT + "/api/version", timeout=5)
    except urllib.error.HTTPError:
        pass
    except (urllib.error.URLError, OSError):
        sys.exit(f"API server not reachable at {DT}. Start it with: make apiserver-dev AGENT=1")
    login(password)
    create_vulnerabilities()
    upload_boms()
    wait_for_findings()
    pre_assess()
    create_team_and_user(password)
    print("Done. Portfolio access control stays off; scene 9 enables it.")


if __name__ == "__main__":
    main()
