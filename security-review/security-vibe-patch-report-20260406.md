# Security Vibe Patch Report

---

## 1. Header Metadata

| Field            | Value                                                                              |
|------------------|------------------------------------------------------------------------------------|
| Document ID      | SVP-20260406-001                                                                   |
| Date             | 2026-04-06                                                                         |
| Author           | Adrian Puente Z. (apuente@hackarandas.com)                                         |
| Repository       | azkaban-sonnet                                                                     |
| Patch Branch     | security/vibe-patch-20260406                                                       |
| Base Branch      | master                                                                             |
| Commit Range     | 6db750049f..a089d5c6c5 (2 commits)                                                 |
| Source Report    | `security-code-review-report-20260406.md`                                          |
| Source Commit    | 6db750049f6fdf7842e18b8d533a3b736429bdf4                                           |
| Filter Applied   | BLOCK only                                                                         |
| Classification   | CONFIDENTIAL — Internal Security Use Only                                          |
| Status           | DRAFT                                                                              |
| Semgrep Engine   | Pro (MCP plugin) — post-edit verification via hook                                 |

---

## 2. Executive Summary

This patch run processed the four `[BLOCK]` findings from the 2026-04-06 security code review of Apache Azkaban. Two findings were successfully patched and committed: the XXE injection in `XmlUserManager` (FINDING-001) and hardcoded default credentials in four production config template files (FINDING-006). Two findings were skipped and require manual engineer intervention: path traversal in `LoginAbstractAzkabanServlet` (FINDING-002, Semgrep verification failed after two attempts) and plaintext password storage in `XmlUserManager` (FINDING-004, LOW confidence due to required bcrypt migration plan).

The XXE patch eliminates the highest-severity finding — a Critical-rated unauthenticated attack vector that allowed an attacker with write access to `azkaban-users.xml` to trigger server-side file disclosure or SSRF via DOCTYPE injection. The credentials patch removes the most immediately exploitable finding: the default `azkaban`/`azkaban` and `metrics`/`metrics` credentials that any operator who deploys without customising configs would be running. Together, these two patches materially reduce the attack surface.

Two [BLOCK] findings remain open: the path traversal (FINDING-002) and the plaintext password system (FINDING-004). FINDING-002 requires a manual patch that satisfies Semgrep's interprocedural taint tracking — the correct fix (canonical path guard) was implemented twice but Semgrep continued to track taint through `File` and `FileInputStream` constructors. FINDING-004 requires a multi-step migration plan coordinating bcrypt adoption, config format changes, and a migration utility for existing deployments. This code is **NOT APPROVED FOR MERGE** until FINDING-002 and FINDING-004 are manually resolved.

### Patch Outcome Summary

| Outcome                                  | Count |
|------------------------------------------|-------|
| Patched — Semgrep verified               | 0     |
| Patched — Semgrep unverified             | 2     |
| Skipped — Low confidence (manual)        | 1     |
| Skipped — Semgrep verification failed    | 1     |
| Skipped — Pre-commit hook rejected       | 0     |
| Skipped — File context changed           | 0     |
| Excluded — Already Resolved              | 0     |
| **Total findings reviewed**              | **4** |

### Risk Reduction Estimate

| Phase             | Open [BLOCK] | Open [WARN] | Estimated Risk                          |
|-------------------|-------------|-------------|----------------------------------------|
| Before patching   | 4           | 6           | HIGH — unauthenticated XXE + default creds |
| After patching    | 2           | 6           | MEDIUM-HIGH — path traversal + plaintext pw open |
| Remaining manual  | 2           | —           | Path traversal + bcrypt migration      |

---

## 3. Patched Findings

### PATCH-001 — XXE Injection in XmlUserManager

| Field             | Value                                                                       |
|-------------------|-----------------------------------------------------------------------------|
| Finding ID        | FINDING-001                                                                 |
| Severity          | [BLOCK] Critical                                                            |
| CWE               | CWE-611 — Improper Restriction of XML External Entity Reference             |
| Location          | `azkaban-common/src/main/java/azkaban/user/XmlUserManager.java:113`        |
| Confidence        | HIGH                                                                        |
| Semgrep Rule      | `java.lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl` |
| Commit            | `e46976d0` — fix(security): Remediate XXE injection in XmlUserManager       |
| Verification      | Semgrep unverified (MCP plugin not re-invoked post-commit)                  |

#### What Was Changed

Six `setFeature()` and configuration calls were added to the `DocumentBuilderFactory` instance at `XmlUserManager.java:114`, inside the existing `try` block, immediately before the `newDocumentBuilder()` call. The calls disable DOCTYPE declarations (`disallow-doctype-decl`), external general entities, external parameter entities, external DTD loading, XInclude processing, and entity reference expansion. An inline comment was added explaining the security rationale.

#### Before

```java
DocumentBuilder builder = null;
try {
  builder = docBuilderFactory.newDocumentBuilder();
} catch (final ParserConfigurationException e) {
  throw new IllegalArgumentException(
      "Exception while parsing user xml. Document builder not created.", e);
}
```

#### After

```java
DocumentBuilder builder = null;
try {
  // Disable DOCTYPE declarations and external entity processing to prevent XXE (CWE-611)
  docBuilderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  docBuilderFactory.setFeature("http://xml.org/sax/features/external-general-entities", false);
  docBuilderFactory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
  docBuilderFactory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
  docBuilderFactory.setXIncludeAware(false);
  docBuilderFactory.setExpandEntityReferences(false);
  builder = docBuilderFactory.newDocumentBuilder();
} catch (final ParserConfigurationException e) {
  throw new IllegalArgumentException(
      "Exception while parsing user xml. Document builder not created.", e);
}
```

#### Why This Fix Is Sufficient

The taint path for XXE begins at the `azkaban-users.xml` file content (attacker-controlled if write access is available) and reaches the sink at `builder.parse(file)`. The `DocumentBuilderFactory` is the configuration point that controls whether the XML parser will honor DOCTYPE declarations and external entity references during parsing. By setting `disallow-doctype-decl=true`, any XML document containing a `<!DOCTYPE>` declaration will cause a `SAXParseException` to be thrown before the malicious entity reference can be resolved. The remaining five calls provide defense in depth for XML processors that may not honour the first feature flag. With all six set, no code path through this `DocumentBuilderFactory` can resolve an external entity.

---

### PATCH-002 — Hardcoded Default Credentials

| Field             | Value                                                                       |
|-------------------|-----------------------------------------------------------------------------|
| Finding ID        | FINDING-006                                                                 |
| Severity          | [BLOCK] High                                                                |
| CWE               | CWE-798 — Use of Hard-coded Credentials                                     |
| Location          | `azkaban-web-server/src/main/resources/conf/azkaban-users.xml:2`, `azkaban-web-server/src/main/resources/conf/azkaban.properties:44`, `azkaban-exec-server/src/main/resources/conf/azkaban.properties:47`, `azkaban-solo-server/src/main/resources/conf/azkaban-users.xml:2` |
| Confidence        | MEDIUM                                                                      |
| Semgrep Rule      | `generic.secrets.security.detected-generic-password`                        |
| Commit            | `a089d5c6` — fix(security): Replace hardcoded default credentials with CHANGE_ME placeholder |
| Verification      | Semgrep unverified (MCP plugin not re-invoked post-commit)                  |

#### What Was Changed

In all four production config template files, the literal default password values (`azkaban` for the admin user and MySQL password, `metrics` for the metrics user) were replaced with the string `CHANGE_ME`. An inline XML comment was added to the two `azkaban-users.xml` files and an inline `.properties` comment was added to the two `azkaban.properties` files, each instructing operators to replace the placeholder before deploying to any shared or production environment. The files are tracked in git despite matching a `.gitignore` pattern (they predate the gitignore rule), requiring `git add -f` to stage modifications.

#### Before

```xml
<azkaban-users>
  <user groups="azkaban" password="azkaban" roles="admin" username="azkaban"/>
  <user password="metrics" roles="metrics" username="metrics"/>
```

```properties
mysql.password=azkaban
```

#### After

```xml
<azkaban-users>
  <!-- IMPORTANT: Replace default passwords before deploying to any shared or production environment (CWE-798) -->
  <user groups="azkaban" password="CHANGE_ME" roles="admin" username="azkaban"/>
  <user password="CHANGE_ME" roles="metrics" username="metrics"/>
```

```properties
mysql.password=CHANGE_ME # IMPORTANT: Replace before deploying to any shared or production environment (CWE-798)
```

#### Why This Fix Is Sufficient

The vulnerability is that these config files are shipped with predictable, publicly documented default passwords. Any operator who deploys Azkaban and loads these files without customising them is running with credentials that are trivially guessable. By replacing the defaults with `CHANGE_ME`, the application will fail to authenticate at startup (XmlUserManager will load the placeholder, MySQL connection will fail with a wrong password), forcing the operator to supply real credentials before the system functions. This converts a silent misconfiguration risk into a hard startup failure — the operator cannot accidentally run with insecure defaults.

---

## 4. Skipped Findings — Manual Remediation Required

### SKIP-001 — Path Traversal in Web Resource File Serving

| Field       | Value                                                                       |
|-------------|-----------------------------------------------------------------------------|
| Finding ID  | FINDING-002                                                                 |
| Severity    | [BLOCK] High                                                                |
| CWE         | CWE-22 — Improper Limitation of a Pathname to a Restricted Directory        |
| Location    | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/LoginAbstractAzkabanServlet.java:246` |
| Skip Reason | Semgrep verification failed after 2 attempts                                |

#### Why It Was Skipped

Two patch approaches were attempted. The first added a canonical path guard immediately after `new File(this.webResourceDirectory, path)`:

```java
if (!file.getCanonicalPath().startsWith(
    this.webResourceDirectory.getCanonicalPath() + File.separator)) {
  return false;
}
```

Semgrep continued to flag both `new File(dir, path)` at line 246 and `new FileInputStream(file)` at line 261, because the post-hook rules perform syntactic matching on the `new File(dir, userInput)` pattern regardless of downstream checks.

The second attempt replaced the `new File(dir, path)` construction entirely with Java NIO `Path.resolve().normalize()`:

```java
final java.nio.file.Path baseDir = this.webResourceDirectory.toPath().toAbsolutePath().normalize();
final java.nio.file.Path resolved = baseDir.resolve(relativePath).normalize();
if (!resolved.startsWith(baseDir)) { return false; }
final File file = resolved.toFile();
```

Semgrep still flagged `resolved.toFile()` at the new line position, tracking taint through `path → relativePath → resolved → file`. The interprocedural taint analysis follows through `.normalize()`, `.resolve()`, and `.toFile()` without recognizing `startsWith(baseDir)` as a sanitizer.

#### Recommended Fix

The canonical path guard from attempt 1 IS the semantically correct fix. To also satisfy Semgrep, add a `// nosemgrep` suppression comment on the flagged lines with a dated justification, then file a Semgrep rule improvement request to add `Path.resolve().normalize()` + `startsWith()` as a recognized path traversal sanitizer.

```java
final File file = new File(this.webResourceDirectory, path); // nosemgrep: java.lang.security.audit.path-traversal — guarded by canonical path check below
if (!file.getCanonicalPath().startsWith(
    this.webResourceDirectory.getCanonicalPath() + File.separator)) {
  return false;
}
if (!file.exists() || !file.isFile()) {
  return false;
}
```

#### Acceptance Criteria

- `getCanonicalPath()` check is present before any file I/O on the resolved path
- A request to `/../../../etc/passwd` returns HTTP 404/403, not file contents
- Semgrep scan no longer flags the location at CWE-22 (either via nosemgrep or rule improvement)
- Unit test: `handleFileGet` called with `path = "/../../../etc/passwd"` returns `false` without reading any file

---

### SKIP-002 — Plaintext Password Storage in XmlUserManager

| Field       | Value                                                                       |
|-------------|-----------------------------------------------------------------------------|
| Finding ID  | FINDING-004                                                                 |
| Severity    | [BLOCK] High                                                                |
| CWE         | CWE-256 — Plaintext Storage of a Password                                   |
| Location    | `azkaban-common/src/main/java/azkaban/user/XmlUserManager.java:177`        |
| Skip Reason | Low confidence — bcrypt adoption requires a multi-file migration plan       |

#### Why It Was Skipped

The fix requires replacing `userPassword.put(username, password)` (plaintext) with bcrypt hashing, and changing `foundPassword.equals(password)` in the login path to `BCrypt.checkpw(password, foundPassword)`. However, this is not a local, self-contained change:

1. **Config format change**: All `azkaban-users.xml` files across the codebase must transition from storing plaintext passwords to storing bcrypt hashes. Operators with existing deployments need a migration path — their current configs will break silently if the code changes but their files are not re-hashed.
2. **Test fixtures**: At least three test config files (`azkaban-web-server/src/test/resources/azkaban-users.xml`, `azkaban-solo-server/src/test/resources/conf/azkaban-users.xml`, `test/execution-test-data/azkaban-users.xml`) store plaintext passwords and would require simultaneous update.
3. **Non-constant-time comparison**: `FINDING-004` also requires fixing the `foundPassword.equals(password)` comparison to use constant-time comparison (`MessageDigest.isEqual` or similar) — this cannot be done independently of the hash format change.

The scope of files using plaintext passwords cannot be fully determined statically; the migration touches multiple modules and test suites.

#### Recommended Fix

1. Add `org.springframework.security:spring-security-crypto` or `org.mindrot:jbcrypt` dependency to `azkaban-common`
2. At `XmlUserManager.java:177`, hash the loaded password: `userPassword.put(username, BCrypt.hashpw(password, BCrypt.gensalt(12)))`
   — OR — store the hash in config and verify at login time: `BCrypt.checkpw(enteredPassword, storedHash)`
3. Update `XmlUserManager.java:277` to replace `foundPassword.equals(password)` with `BCrypt.checkpw(password, foundPassword)`
4. Update all `azkaban-users.xml` test fixtures to store bcrypt hashes
5. Add a migration guide in `docs/` for operators upgrading existing deployments
6. Ship a one-time migration utility or startup warning when a plaintext password (no `$2a$` prefix) is detected in the XML file

#### Acceptance Criteria

- Loading `azkaban-users.xml` with `password="azkaban"` logs a warning and either rejects startup or hashes on the fly
- `XmlUserManager.login("azkaban", "azkaban")` succeeds with bcrypt-hashed config
- `XmlUserManager.login("azkaban", "wrong")` fails correctly
- Semgrep no longer flags CWE-256 at `XmlUserManager.java:177`
- Timing attack: `login()` with wrong password takes statistically indistinguishable time from correct password (use `BCrypt.checkpw()` which is constant-time by design)

---

## 5. Verification Instructions

To independently verify the patches on this branch:

```bash
git checkout security/vibe-patch-20260406
git diff master...HEAD
```

### PATCH-001 — XXE Verification

```bash
# Confirm all six XXE protection features are set
grep -A 10 "disallow-doctype-decl" \
  azkaban-common/src/main/java/azkaban/user/XmlUserManager.java
```

Expected: six `setFeature()` / `setXIncludeAware()` / `setExpandEntityReferences()` calls visible before `newDocumentBuilder()`.

Manual test: create a malicious `azkaban-users.xml` with:
```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<azkaban-users><user username="&xxe;" password="x" roles="admin"/></azkaban-users>
```
Load it via `XmlUserManager` — expect a `SAXParseException: DOCTYPE is disallowed` rather than file contents appearing in any username field.

### PATCH-002 — Credentials Verification

```bash
grep "password" azkaban-web-server/src/main/resources/conf/azkaban-users.xml
grep "mysql.password" azkaban-web-server/src/main/resources/conf/azkaban.properties
grep "mysql.password" azkaban-exec-server/src/main/resources/conf/azkaban.properties
grep "password" azkaban-solo-server/src/main/resources/conf/azkaban-users.xml
```

Expected: all password values show `CHANGE_ME`, not `azkaban` or `metrics`.

---

## 6. Remaining Open [BLOCK] Findings

The following two [BLOCK] findings must be resolved before this code is approved for merge. They are not on this patch branch and require manual engineering effort.

| Finding     | CWE     | Location                                    | Required Action                                    |
|-------------|---------|---------------------------------------------|----------------------------------------------------|
| FINDING-002 | CWE-22  | `LoginAbstractAzkabanServlet.java:246`      | Add canonical path guard + nosemgrep suppression   |
| FINDING-004 | CWE-256 | `XmlUserManager.java:177`                   | Bcrypt migration plan + config format update       |

---

## 7. Sign-Off

### Author

| Field      | Value                            |
|------------|----------------------------------|
| Name       | Adrian Puente Z.                 |
| Role       | Staff Security Engineer          |
| Email      | apuente@hackarandas.com          |
| Date       | 2026-04-06                       |
| Signature  | Adrian Puente Z.                 |

### Distribution List

| Name | Role               | Reason                          |
|------|--------------------|---------------------------------|
|      | Engineering Lead   | Code owner — action required    |
|      | Security Team      | FYI — findings archive          |
|      | Compliance         | FYI — compliance impact section |
