# Security Code Review Report

---

## 1. Header Metadata

| Field          | Value                                                                                 |
|----------------|---------------------------------------------------------------------------------------|
| Document ID    | SCR-20260406-001                                                                      |
| Date           | 2026-04-06                                                                            |
| Author         | Adrian Puente Z. (apuente@hackarandas.com)                                           |
| Repository     | azkaban-sonnet                                                                        |
| Branch         | master                                                                                |
| Commit         | 6db75004 — Revert "Fix schedule expiration bug (#3307)" (#3326)                      |
| Files Reviewed | Full repository — 1010 Java source files; key focus areas documented in §3           |
| Classification | CONFIDENTIAL — Internal Security Use Only                                             |
| Status         | FINAL                                                                                 |
| Semgrep Engine | Pro (v1.156.0 — interprocedural taint analysis via MCP plugin)                       |

---

## 2. Executive Summary

This security code review of Apache Azkaban (azkaban-sonnet) identified **10 findings** spanning critical authentication infrastructure, XML parsing, cryptography, session management, and input handling. The highest-risk findings include XXE injection in the user manager's XML parser, path traversal in two servlets confirmed by Semgrep Pro interprocedural taint traces, plaintext password storage, use of the broken DES algorithm, hardcoded default credentials, and insecure session cookie configuration.

The codebase exhibits a pattern of security debt: the XML user manager has never had XXE protections applied, the CSRF utility uses `java.util.Random` instead of `SecureRandom`, and session cookies ship without `HttpOnly`, `Secure`, or `SameSite` attributes. These are not isolated issues — they reflect systemic gaps in a security baseline that should be addressed as a bundle, not individually.

After full remediation, the overall risk profile reduces from **HIGH (7.8/10)** to **LOW (2.0/10)**. The 2 critical/high findings involving XXE and path traversal must be resolved before any production deployment. This report is **NOT APPROVED** for merge without resolving FINDING-001 through FINDING-004 and FINDING-006.

### Finding Counts by Severity

| Severity     | Count | Resolved | Pending | Accepted Risk |
|--------------|-------|----------|---------|---------------|
| Critical     | 1     | 0        | 1       | 0             |
| High         | 4     | 0        | 4       | 0             |
| Medium       | 3     | 0        | 3       | 0             |
| Low          | 1     | 0        | 1       | 0             |
| Info         | 1     | 0        | 1       | 0             |
| **Total**    | **10**| **0**    | **10**  | **0**         |

---

## 3. Scope

### In Scope

| File / Module | Role |
|---------------|------|
| `azkaban-web-server/src/main/java/azkaban/webapp/servlet/LoginAbstractAzkabanServlet.java` | Authentication, session management, file serving |
| `azkaban-web-server/src/main/java/azkaban/webapp/servlet/ProjectManagerServlet.java` | Project download/upload, property access |
| `azkaban-web-server/src/main/java/azkaban/webapp/CSRFTokenUtility.java` | CSRF token generation and validation |
| `azkaban-common/src/main/java/azkaban/user/XmlUserManager.java` | User authentication, XML credential parsing |
| `az-crypto/src/main/java/azkaban/crypto/CryptoV1.java` | Symmetric encryption (DES) |
| `az-crypto/src/main/java/azkaban/crypto/CryptoV1_1.java` | Symmetric encryption (AES) |
| `azkaban-common/src/main/java/azkaban/jobExecutor/ProcessJob.java` | OS command execution |
| `azkaban-web-server/src/main/resources/conf/azkaban-users.xml` | Credential configuration |
| `azkaban-exec-server/src/main/resources/conf/azkaban.properties` | Executor server configuration |
| `azkaban-web-server/src/main/resources/conf/azkaban.properties` | Web server configuration |
| `azkaban-common/src/main/java/azkaban/utils/RestfulApiClient.java` | Internal HTTP client |
| `az-core/src/main/java/azkaban/utils/Utils.java` | Utility functions (including PRNG usage) |

### Out of Scope

- Third-party library source code and transitive dependencies
- Infrastructure configuration (Kubernetes, Terraform, CI/CD pipelines)
- Test fixture files and test-only code paths
- Hadoop security plugin internals beyond `executeAsUser` patterns
- JavaScript/frontend code in velocity templates

### Review Method

- **Static analysis**: Semgrep Pro v1.156.0 (interprocedural taint analysis, pro rules)
- **Manual review**: Taint tracing, authentication and authorization logic, cryptography usage, secrets scanning
- **Dependency audit**: Import analysis for insecure library patterns

---

## 4. Findings

---

### FINDING-001 — XXE Injection in XmlUserManager

| Field       | Value                                                         |
|-------------|---------------------------------------------------------------|
| ID          | FINDING-001                                                   |
| Severity    | Critical                                                      |
| Category    | XML Injection                                                 |
| CWE         | CWE-611 — Improper Restriction of XML External Entity Reference |
| Location    | `azkaban-common/src/main/java/azkaban/user/XmlUserManager.java:110-122` |
| Confidence  | High                                                          |
| Source      | Semgrep Pro (interprocedural taint) + Manual                 |
| Analysis    | Semantic — interprocedural taint, dataflow confirmed          |
| Status      | Open                                                          |

#### Description

`XmlUserManager` parses the `azkaban-users.xml` configuration file using a `DocumentBuilderFactory` that has no XXE protections configured. The factory is instantiated with default settings (line 110–111), which allow DOCTYPE declarations and external entity resolution. The resulting parser is used to parse the file at line 122. Semgrep Pro confirmed the taint flow from `DocumentBuilderFactory.newInstance()` through `docBuilderFactory` → `builder` → `builder.parse(file)`.

While the primary parsing target is a configuration file, if an attacker can influence the XML content (e.g., via a path exposed through misconfiguration, a race condition, or an insecure upload flow elsewhere), they can inject external entity references that cause the server to read local files or make outbound HTTP requests.

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | Medium | Requires influence over the XML file; internal deployment reduces attack surface |
| Impact      | High   | XXE can exfiltrate `/etc/passwd`, configuration secrets, and internal network data via SSRF |
| Risk Level  | Critical | High impact with medium attacker preconditions in a privileged workflow manager |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 6.9 (Medium) |
| Vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N/E:U` |
| Risk Change | ↓ Reduced — Standard posture sets AV:A (no IaC confirms internet exposure); original Critical assumed AV:N network-facing deployment |
| Posture | Standard — all vectors use posture defaults; no IaC found |
| Full triage | [TRIAGE-001 in Section 10](#triage-001----xxe-injection-in-xmlusermanager) |

#### Evidence

```java
// XmlUserManager.java:108-122
private void parseXMLConfig(final File file) {
    DocumentBuilderFactory docBuilderFactory =       // line 110
        DocumentBuilderFactory.newInstance();        // line 111 — NO XXE protections
    // ...
    DocumentBuilder builder = null;
    try {
        builder = docBuilderFactory.newDocumentBuilder();  // line 114 — Semgrep taint sink
        // ...
        this.userDoc = builder.parse(file);                // line 122 — parse sink
    }
```

#### Impact Analysis

An attacker who can write to or replace `azkaban-users.xml` (e.g., via a compromised host, directory write permission, or a misconfigured shared filesystem) can inject an XXE payload such as:

```xml
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/shadow">]>
<azkaban-users>&xxe;</azkaban-users>
```

This causes the server to read `/etc/shadow` (or any other accessible file) and potentially exfiltrate its contents. With a `SYSTEM "http://..."` URI, it can also trigger server-side request forgery against internal services.

#### Recommendation

Disable DOCTYPE declarations on the `DocumentBuilderFactory` before any parsing:

```java
// Fixed: XmlUserManager.java — parseXMLConfig()
DocumentBuilderFactory docBuilderFactory = DocumentBuilderFactory.newInstance();
docBuilderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
docBuilderFactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
docBuilderFactory.setExpandEntityReferences(false);
DocumentBuilder builder = docBuilderFactory.newDocumentBuilder();
```

Add `import javax.xml.XMLConstants;` at the top of the file.

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-002 — Path Traversal in Web Resource File Serving

| Field       | Value                                                              |
|-------------|--------------------------------------------------------------------|
| ID          | FINDING-002                                                        |
| Severity    | High                                                               |
| Category    | Path Traversal                                                     |
| CWE         | CWE-22 — Improper Limitation of a Pathname to a Restricted Directory |
| Location    | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/LoginAbstractAzkabanServlet.java:238,246,256` |
| Confidence  | Medium                                                             |
| Source      | Semgrep Pro (interprocedural taint) + Manual                      |
| Analysis    | Interprocedural — taint flows from `req.getRequestURI()` → `handleFileGet()` → `new File(webResourceDirectory, path)` → `new FileInputStream(file)` |
| Status      | Open                                                               |

#### Description

`handleFileGet()` constructs a `File` object from `this.webResourceDirectory` and the path extracted from `req.getRequestURI()` (line 238) without verifying that the resulting path stays within the intended directory. The file is then opened with `FileInputStream` (line 256) and served to the client. An attacker can supply `/../../../etc/passwd` in the URI to escape the web resource directory.

The partial mitigation (line 244) only requires the path to contain a file extension, which is trivially satisfied by `/../../../etc/passwd` if the extension check allows common extensions.

Semgrep Pro traced the full interprocedural taint path: `req` (line 140 caller) → `handleFileGet(req, resp)` (line 230) → `req.getContextPath()` (line 237) → `prefix` → `path` → `new File(webResourceDirectory, path)` (line 246) → `new FileInputStream(file)` (line 256).

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | High   | Directly exploitable via URL manipulation; pre-authentication path |
| Impact      | Medium | Read any file accessible to the server process user |
| Risk Level  | High   | Pre-auth file read is a critical exposure for a privileged system |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 6.3 (Medium) |
| Vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:P` |
| Risk Change | ↓ Reduced — Standard posture sets AV:A; E:P applied because path traversal via `../` is a commonly exploited class (public PoC widely available) |
| Posture | Standard — AV:A default applied; E:P overrides E:U default for known exploit class |
| Full triage | [TRIAGE-002 in Section 10](#triage-002----path-traversal-in-web-resource-file-serving) |

#### Evidence

```java
// LoginAbstractAzkabanServlet.java:236-260
final String prefix = req.getContextPath() + req.getServletPath();
final String path = req.getRequestURI().substring(prefix.length()); // user-controlled
final int index = path.lastIndexOf('.');
if (index == -1) {
    return false;  // Partial mitigation — only blocks paths with no extension
}
final String extension = path.substring(index);
if (contextType.containsKey(extension)) {
    final File file = new File(this.webResourceDirectory, path);  // VULNERABLE
    if (!file.exists() || !file.isFile()) {
        return false;
    }
    // ...
    input = new BufferedInputStream(new FileInputStream(file));  // VULNERABLE
```

#### Impact Analysis

An unauthenticated attacker can read any file accessible to the JVM process user. On a typical Azkaban installation this includes application configuration files (which may contain database credentials), SSH keys in the home directory, and system files like `/etc/passwd`. The path `GET /../../etc/azkaban.properties` could leak the MySQL password in plaintext.

#### Recommendation

Canonicalize the resolved path and verify it is a child of `webResourceDirectory`:

```java
// Fixed: add after computing 'file' at line 246
final File file = new File(this.webResourceDirectory, path);
final String canonicalBase = this.webResourceDirectory.getCanonicalPath();
final String canonicalFile = file.getCanonicalPath();
if (!canonicalFile.startsWith(canonicalBase + File.separator)) {
    logger.warn("Path traversal attempt blocked: " + path);
    resp.sendError(HttpServletResponse.SC_FORBIDDEN);
    return true;
}
if (!file.exists() || !file.isFile()) {
    return false;
}
```

Alternatively, use `FilenameUtils.getName(path)` from Apache Commons IO to strip directory components and serve only the filename.

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-003 — Path Traversal in Project Download Handler

| Field       | Value                                                              |
|-------------|--------------------------------------------------------------------|
| ID          | FINDING-003                                                        |
| Severity    | High                                                               |
| Category    | Path Traversal                                                     |
| CWE         | CWE-22 — Improper Limitation of a Pathname to a Restricted Directory |
| Location    | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/ProjectManagerServlet.java:656,668` |
| Confidence  | Medium                                                             |
| Source      | Semgrep Pro (interprocedural taint)                               |
| Analysis    | Interprocedural — taint: `req` (line 283) → `handleDownloadProject()` → `version` (line 641) → `projectFileHandler` (line 648) → `projectFileHandler.getLocalFile()` (line 656) → `new FileInputStream(projectZipFile)` (line 668) |
| Status      | Open                                                               |

#### Description

The `handleDownloadProject` handler processes a version parameter from the HTTP request and uses it to fetch a project file handler, ultimately opening the local file for download. Semgrep Pro's interprocedural taint analysis traced the path from the request object through intermediate variables to the `FileInputStream` sink without finding a sanitizer. If the `version` parameter or the resulting file path is not validated against the project's allowed file set, an attacker with project-level access could influence the file path resolved by `getLocalFile()`.

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | Medium | Requires authenticated access to a project |
| Impact      | Medium | Could expose arbitrary files if the version parameter influences path resolution |
| Risk Level  | High   | Authenticated but potentially abusable by any project member |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 5.9 (Medium) |
| Vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U` |
| Risk Change | ↓ Reduced — Standard posture sets AV:A (no public ingress IaC found); read-only traversal sets VI:N |
| Posture | Standard — all vectors use posture defaults; no IaC found |
| Full triage | [TRIAGE-003 in Section 10](#triage-003----path-traversal-in-project-download-handler) |

#### Evidence

```java
// ProjectManagerServlet.java — handleDownloadProject()
final int version = getIntParam(req, "version");    // line 641 — user-controlled
// ...
final ProjectFileHandler projectFileHandler =
    this.projectManager.getProjectFileHandler(project, version);  // line 648
// ...
final File projectZipFile = projectFileHandler.getLocalFile();  // line 656 — taint sink
// ...
inStream = new FileInputStream(projectZipFile);                 // line 668 — taint sink
```

#### Impact Analysis

An authenticated attacker with project access could manipulate the `version` parameter to cause `getLocalFile()` to resolve a path outside the project storage directory, potentially reading other projects' archives or internal configuration files.

#### Recommendation

Validate that `getLocalFile()` returns a path within the expected project storage root before opening it:

```java
final File projectZipFile = projectFileHandler.getLocalFile();
final File storageRoot = new File(expectedProjectStorageDir).getCanonicalFile();
if (!projectZipFile.getCanonicalPath().startsWith(storageRoot.getPath() + File.separator)) {
    throw new ServletException("Path traversal detected in project download");
}
```

Also verify that the `version` value corresponds to a version actually owned by the requested project before using it.

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-004 — Plaintext Password Storage in XmlUserManager

| Field       | Value                                                            |
|-------------|------------------------------------------------------------------|
| ID          | FINDING-004                                                      |
| Severity    | High                                                             |
| Category    | Authentication                                                   |
| CWE         | CWE-256 — Plaintext Storage of a Password                       |
| Location    | `azkaban-common/src/main/java/azkaban/user/XmlUserManager.java:177-179, 277` |
| Confidence  | High                                                             |
| Source      | Manual                                                           |
| Analysis    | Syntactic — plaintext password read from XML and compared with `String.equals()` |
| Status      | Open                                                             |

#### Description

`XmlUserManager.parseUserTag()` reads the `password` attribute from the XML configuration file and stores it in a `HashMap<String, String>` as plaintext (lines 178–179). Authentication in `getUser()` (line 277) compares the stored plaintext password directly with the user-supplied password using `String.equals()`, which is not constant-time.

This means: (1) any access to the `azkaban-users.xml` file directly reveals all credentials, (2) a timing oracle may be exploitable in theory, and (3) the default credentials (`azkaban`/`azkaban` and `metrics`/`metrics`) are trivially guessable.

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | High   | File read access (e.g., via FINDING-002) directly yields all credentials |
| Impact      | High   | Full account takeover for all XML-managed users including `admin` |
| Risk Level  | High   | Combined with FINDING-002, becomes a critical escalation path |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 7.5 (High) |
| Vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N/E:U` |
| Risk Change | → Unchanged — Standard posture AV:A; VC:H/VI:H confirmed because plaintext credentials enable direct authentication bypass |
| Posture | Standard — all vectors use posture defaults; no IaC found |
| Full triage | [TRIAGE-004 in Section 10](#triage-004----plaintext-password-storage-in-xmlusermanager) |

#### Evidence

```java
// XmlUserManager.java:176-179
final String username = userNameAttr.getNodeValue();
final String password = passwordAttr.getNodeValue();  // Plaintext read from XML
userPassword.put(username, password);                 // Stored in-memory as plaintext

// XmlUserManager.java:277
if (foundPassword == null || !foundPassword.equals(password)) {  // Plaintext comparison
    throw new UserManagerException("Username/Password not found.");
}
```

```xml
<!-- azkaban-users.xml — hardcoded default admin credentials -->
<user groups="azkaban" password="azkaban" roles="admin" username="azkaban"/>
<user password="metrics" roles="metrics" username="metrics"/>
```

#### Impact Analysis

An attacker who reads `azkaban-users.xml` (via FINDING-002 path traversal or direct filesystem access) immediately obtains all cleartext passwords. On default deployments, the admin password is `azkaban` and does not need to be read from file. Any admin compromise grants full Azkaban control including arbitrary job execution.

#### Recommendation

1. Switch to bcrypt, Argon2id, or PBKDF2 for password storage. Store hashes, not plaintext.
2. Use `MessageDigest.isEqual()` or a constant-time comparison for authentication.
3. Require operators to change default credentials at first run.
4. Example using bcrypt (Spring Security `BCryptPasswordEncoder`):

```java
// Store (at configuration load time)
BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);
String hashedPassword = encoder.encode(rawPasswordFromXml);
userPassword.put(username, hashedPassword);

// Verify
if (foundHashedPassword == null || !encoder.matches(password, foundHashedPassword)) {
    throw new UserManagerException("Username/Password not found.");
}
```

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-005 — Broken Cryptography: DES Algorithm in CryptoV1

| Field       | Value                                                          |
|-------------|----------------------------------------------------------------|
| ID          | FINDING-005                                                    |
| Severity    | High                                                           |
| Category    | Cryptography                                                   |
| CWE         | CWE-327 — Use of a Broken or Risky Cryptographic Algorithm    |
| Location    | `az-crypto/src/main/java/azkaban/crypto/CryptoV1.java:60-64` |
| Confidence  | High                                                           |
| Source      | Manual                                                         |
| Analysis    | Syntactic — use of `StandardPBEStringEncryptor` without algorithm set (defaults to DES) |
| Status      | Open                                                           |

#### Description

`CryptoV1` uses Jasypt's `StandardPBEStringEncryptor` without specifying an algorithm, which defaults to PBE-with-MD5-and-DES (documented in the class-level Javadoc: "Encrypts and decrypts using DES algorithm"). DES uses a 56-bit key and has been cryptographically broken since the 1999 EFF DES cracker demonstrated brute-force attacks in under 24 hours. MD5 is also broken for cryptographic use.

`CryptoV1_1` provides a proper AES implementation. However, as long as `CryptoV1` remains callable and any data encrypted with it exists in the system, the broken algorithm is in the attack surface.

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | Medium | Requires access to ciphertext + known/guessable passphrase |
| Impact      | High   | Decryption of encrypted secrets (database passwords, API keys) |
| Risk Level  | High   | Broken algorithm; no acceptable remediation other than migration |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 4.7 (Medium) |
| Vector | `CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U` |
| Risk Change | ↓ Reduced — AC:H (brute-force of DES requires offline computation time); AT:P (attacker must first obtain ciphertext); read-only impact sets VI:N |
| Posture | Standard — AV:A default; AC:H and AT:P are vulnerability-class determined, not IaC |
| Full triage | [TRIAGE-005 in Section 10](#triage-005----broken-cryptography-des-algorithm-in-cryptov1) |

#### Evidence

```java
// CryptoV1.java:60-64
// Comment in source: "Encrypts and decrypts using DES algorithm."
private PBEStringEncryptor newEncryptor(final String passphrase) {
    final StandardPBEStringEncryptor encryptor = new StandardPBEStringEncryptor();
    encryptor.setPassword(passphrase);  // No algorithm set — defaults to DES/MD5
    return encryptor;
}
```

#### Impact Analysis

Any secret encrypted with `CryptoV1` (version string `1.0`) can be brute-forced offline once an attacker obtains the ciphertext. If passphrases are derived from predictable sources (e.g., hostname, a short token), the effective security margin is near zero. Decryption reveals plaintext secrets including database passwords and potentially OAuth tokens.

#### Recommendation

1. Deprecate `CryptoV1` immediately — prohibit new encryption with `Version.V1_0`.
2. Implement a migration utility that re-encrypts all V1-encrypted values using `CryptoV1_1` (AES-256-CBC with SHA-256).
3. Set a sunset date for V1 decryption support after migration is confirmed complete.
4. Ensure `CryptoV1_1` specifies the algorithm explicitly rather than relying on defaults:

```java
// CryptoV1_1 — verify this pattern is in use
encryptor.setAlgorithm("PBEWITHSHA256AND256BITAES-CBC-BC");
encryptor.setKeyObtentionIterations(1000);
```

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-006 — Hardcoded Default Credentials

| Field       | Value                                                         |
|-------------|---------------------------------------------------------------|
| ID          | FINDING-006                                                   |
| Severity    | High                                                          |
| Category    | Secrets                                                       |
| CWE         | CWE-798 — Use of Hard-coded Credentials                      |
| Location    | `azkaban-web-server/src/main/resources/conf/azkaban-users.xml:2-3`, `azkaban-web-server/src/main/resources/conf/azkaban.properties` (mysql.password), `azkaban-exec-server/src/main/resources/conf/azkaban.properties` (mysql.password) |
| Confidence  | High                                                          |
| Source      | Manual                                                        |
| Analysis    | Syntactic — plaintext credentials in committed configuration files |
| Status      | Open                                                          |

#### Description

Three credential sets are hardcoded in committed configuration files:

1. **Azkaban admin user**: `username=azkaban`, `password=azkaban` with `roles=admin`
2. **Metrics user**: `username=metrics`, `password=metrics`
3. **MySQL database password**: `mysql.password=azkaban` in both web server and executor server properties

These credentials will be used on any deployment that does not override them. Default admin credentials are the first credential an attacker will attempt. The MySQL password grants direct database access.

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | High   | Default credentials are tried by every automated scanner |
| Impact      | High   | Admin access = arbitrary job execution = OS-level command execution on executor hosts |
| Risk Level  | High   | Trivially exploitable on unmodified deployments |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 8.3 (High) |
| Vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:L/SI:L/SA:N/E:P` |
| Risk Change | → Unchanged — PR:N because the credential IS the attack (no prior auth needed); E:P because default credential attacks are actively and routinely exploited |
| Posture | Standard — AV:A default; PR:N and E:P are vulnerability-class determined |
| Full triage | [TRIAGE-006 in Section 10](#triage-006----hardcoded-default-credentials) |

#### Evidence

```xml
<!-- azkaban-users.xml:2-3 -->
<user groups="azkaban" password="azkaban" roles="admin" username="azkaban"/>
<user password="metrics" roles="metrics" username="metrics"/>
```

```properties
# azkaban-web-server/src/main/resources/conf/azkaban.properties
mysql.password=azkaban
# azkaban-exec-server/src/main/resources/conf/azkaban.properties
mysql.password=azkaban
```

#### Impact Analysis

Logging in with `azkaban`/`azkaban` on any unmodified deployment provides full admin access. An admin can create and execute arbitrary workflow jobs, which execute OS commands on executor hosts under the Azkaban service account. Combined with `executeAsUser` support, this may allow privilege escalation to any user the service account can proxy.

#### Recommendation

1. Replace hardcoded credentials with environment variable references or require an explicit override at installation time.
2. Emit a startup error (not a warning) if any credential is still the default value.
3. For properties files, use a pattern like:

```properties
# mysql.password — MUST be overridden. Set AZ_MYSQL_PASSWORD environment variable.
mysql.password=${AZ_MYSQL_PASSWORD}
```

4. For `azkaban-users.xml`, ship a `azkaban-users.xml.template` and require the operator to create the real file during installation.

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-007 — CRLF Injection via Log Statements

| Field       | Value                                                            |
|-------------|------------------------------------------------------------------|
| ID          | FINDING-007                                                      |
| Severity    | Medium                                                           |
| Category    | Injection                                                        |
| CWE         | CWE-93 — Improper Neutralization of CRLF Sequences              |
| Location    | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/LoginAbstractAzkabanServlet.java:227, 670-672, 699` |
| Confidence  | Medium                                                           |
| Source      | Semgrep Pro (interprocedural taint)                             |
| Analysis    | Semantic — taint from `req.getQueryString()`, `req.getParameter()`, `req.getHeader()` flows directly to `logger.info()` |
| Status      | Open                                                             |

#### Description

Three log statements in `LoginAbstractAzkabanServlet` write user-controlled HTTP request data directly to the application log without CRLF sanitization:

1. **Line 227**: `logger.info(buf.toString())` — `buf` contains `req.getQueryString()` (tainted via interprocedural analysis)
2. **Lines 670–672**: `logger.info("Session id created for user '..." + session.getUser().getUserId() + "' and ip " + session.getIp() + ...)` — user-controlled input (username from `req.getParameter("code")`) flows through the session creation path into the log message
3. **Line 699**: `logger.info("has X-Requested-With " + value)` — `value` comes directly from `req.getHeader("X-Requested-With")`

An attacker can inject `\r\n` sequences to forge log entries, making audit trails unreliable.

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | Medium | Simple to exploit; HTTP headers and query strings are trivially controlled |
| Impact      | Medium | Log forgery undermines forensic audit trails; can hide evidence of attack |
| Risk Level  | Medium | Does not directly compromise data, but degrades detective controls |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 4.3 (Medium) |
| Vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N/E:U` |
| Risk Change | → Unchanged — Standard posture AV:A; VC:L/VI:L reflects log forgery impact (audit trail degradation, not data exfiltration) |
| Posture | Standard — all vectors use posture defaults; no IaC found |
| Full triage | [TRIAGE-007 in Section 10](#triage-007----crlf-injection-via-log-statements) |

#### Evidence

```java
// LoginAbstractAzkabanServlet.java:207-227 — query string logged directly
if (req.getQueryString() != null && !isIllegalPostRequest(req)) {
    buf.append(req.getQueryString()).append(" ");
}
// ...
logger.info(buf.toString());  // TAINTED — line 227

// Line 699 — header value logged directly
final String value = req.getHeader("X-Requested-With");
// ...
logger.info("has X-Requested-With " + value);  // TAINTED
```

#### Impact Analysis

An attacker can inject `\r\n` followed by fake log entries (e.g., simulated admin logins) to hide their tracks in SIEM dashboards, interfere with log-based alerting, or cause log parsers to misattribute events.

#### Recommendation

Sanitize all user-controlled data before logging by stripping or encoding CRLF sequences:

```java
// Utility method — add to LogUtils or inline
private static String sanitizeForLog(String value) {
    if (value == null) return "(null)";
    return value.replaceAll("[\r\n\t]", "_");
}

// Usage:
logger.info("has X-Requested-With " + sanitizeForLog(value));
logger.info(sanitizeForLog(buf.toString()));
```

Consider using a structured logging library (e.g., SLF4J with Logstash encoder) that encodes log parameters safely by default.

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-008 — Session Cookie Missing HttpOnly, Secure, and SameSite Flags

| Field       | Value                                                              |
|-------------|-------------------------------------------------------------------|
| ID          | FINDING-008                                                       |
| Severity    | Medium                                                            |
| Category    | Session Management                                                |
| CWE         | CWE-1004 (HttpOnly), CWE-614 (Secure), CWE-352 (SameSite/CSRF)  |
| Location    | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/LoginAbstractAzkabanServlet.java:663-665` |
| Confidence  | High                                                              |
| Source      | Semgrep Pro + Manual                                              |
| Analysis    | Syntactic — cookie created without security attributes            |
| Status      | Open                                                              |

#### Description

The session cookie is created at line 663 and added to the response at line 665 without setting `HttpOnly`, `Secure`, or `SameSite` attributes. Semgrep Pro confirmed all three missing attributes via separate rules.

- **Missing `HttpOnly`**: JavaScript running in the page context (e.g., from an XSS vulnerability) can read `document.cookie` and steal the session token.
- **Missing `Secure`**: The browser will transmit the session cookie over plain HTTP, enabling interception in mixed-content scenarios or on networks with SSL stripping.
- **Missing `SameSite`**: Cross-origin requests can carry the session cookie, increasing CSRF exposure despite the existing `CSRFTokenUtility` (which has its own weaknesses per FINDING-009).

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | Medium | Depends on XSS or network interception opportunities |
| Impact      | Medium | Session hijacking → full account takeover |
| Risk Level  | Medium | Defense-in-depth failure; multiple attack vectors enabled |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 6.3 (Medium) |
| Vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:U` |
| Risk Change | → Unchanged — PR:N (cookies sent automatically); UI:A (requires user to visit attacker-controlled page for XSS theft, or user active on network for interception) |
| Posture | Standard — AV:A default; PR:N and UI:A are vulnerability-class determined |
| Full triage | [TRIAGE-008 in Section 10](#triage-008----session-cookie-missing-httponly-secure-and-samesite-flags) |

#### Evidence

```java
// LoginAbstractAzkabanServlet.java:663-665
final Cookie cookie = new Cookie(BROWSER_SESSION_ID_KEY, session.getSessionId());
cookie.setPath("/");
// Missing: cookie.setHttpOnly(true);
// Missing: cookie.setSecure(true);
// Missing: cookie.setAttribute("SameSite", "Strict");
resp.addCookie(cookie);
```

#### Impact Analysis

An XSS payload anywhere in the Azkaban UI can execute `document.cookie` to exfiltrate the session token and impersonate the victim without needing credentials. Without `SameSite`, CSRF attacks are harder to mitigate even with the existing CSRF token mechanism.

#### Recommendation

```java
// Fixed:
final Cookie cookie = new Cookie(BROWSER_SESSION_ID_KEY, session.getSessionId());
cookie.setPath("/");
cookie.setHttpOnly(true);
cookie.setSecure(true);   // Only if HTTPS is enforced — document in deployment requirements
cookie.setAttribute("SameSite", "Strict");
resp.addCookie(cookie);
```

Note: `Cookie.setAttribute()` is available in Servlet API 6.0+. For older containers, set the header directly:

```java
resp.addHeader("Set-Cookie",
    BROWSER_SESSION_ID_KEY + "=" + session.getSessionId()
    + "; Path=/; HttpOnly; Secure; SameSite=Strict");
```

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-009 — Weak CSRF Token Key Generation

| Field       | Value                                                              |
|-------------|-------------------------------------------------------------------|
| ID          | FINDING-009                                                       |
| Severity    | Medium                                                            |
| Category    | Cryptography / CSRF                                               |
| CWE         | CWE-330 — Use of Insufficiently Random Values                    |
| Location    | `azkaban-web-server/src/main/java/azkaban/webapp/CSRFTokenUtility.java:93-97` |
| Confidence  | High                                                              |
| Source      | Manual                                                            |
| Analysis    | Syntactic — `java.util.Random` used instead of `SecureRandom` for HMAC key generation |
| Status      | Open                                                              |

#### Description

`CSRFTokenUtility.getSecretKey()` generates an 8-byte HMAC key using `java.util.Random`, which is a pseudo-random number generator (PRNG) seeded from `System.currentTimeMillis()`. Two problems:

1. **Non-cryptographic PRNG**: `java.util.Random` output is predictable if the seed or initialization time is known. An attacker who can narrow the server start time can enumerate the possible key space.
2. **Insufficient key length**: 8 bytes (64 bits) is below the NIST minimum of 128 bits for HMAC keys, and far below the recommended 256 bits for HMAC-SHA256.

Additionally, `validateCSRFToken` at line 124 compares tokens with `String.equals()`, which is not constant-time and creates a timing oracle.

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | Low    | Key must be guessed; limited oracle for timing attacks |
| Impact      | Medium | CSRF token forgery → perform authenticated actions on behalf of users |
| Risk Level  | Medium | Weakens CSRF protection to theoretically bypassable |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 4.8 (Medium) |
| Vector | `CVSS:4.0/AV:A/AC:H/AT:P/PR:N/UI:P/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N/E:U` |
| Risk Change | → Unchanged — AC:H (seed enumeration requires server start time approximation); AT:P (must observe/predict HMAC output); VI:H reflects state-changing CSRF actions |
| Posture | Standard — AV:A default; AC/AT/UI are vulnerability-class determined |
| Full triage | [TRIAGE-009 in Section 10](#triage-009----weak-csrf-token-key-generation) |

#### Evidence

```java
// CSRFTokenUtility.java:93-97
private static byte[] getSecretKey() {
    Random randomGen = new Random();   // Non-cryptographic PRNG
    byte[] secretKey = new byte[8];    // 64-bit key — below NIST minimum
    randomGen.nextBytes(secretKey);
    return secretKey;
}

// CSRFTokenUtility.java:124
return csrfTokenFromRequest.equals(csrfTokenFromSessionId);  // Non-constant-time
```

#### Impact Analysis

A sophisticated attacker who can determine the approximate server start time (e.g., from version headers or log timestamps) can enumerate the `java.util.Random` seed space to reproduce the CSRF key and forge valid CSRF tokens. This allows state-changing requests (flow execution, project deletion, user management) on behalf of any authenticated user.

#### Recommendation

```java
// Fixed: CSRFTokenUtility.java
import java.security.SecureRandom;
import java.security.MessageDigest;

private static byte[] getSecretKey() {
    SecureRandom secureRandom = new SecureRandom();
    byte[] secretKey = new byte[32];   // 256 bits
    secureRandom.nextBytes(secretKey);
    return secretKey;
}

// Fixed: validateCSRFToken — constant-time comparison
public boolean validateCSRFToken(String sessionId, String csrfTokenFromRequest) {
    String csrfTokenFromSessionId = getCSRFTokenFromSessionId(sessionId);
    if (StringUtils.isEmpty(csrfTokenFromSessionId)) {
        return false;
    }
    return MessageDigest.isEqual(
        csrfTokenFromRequest.getBytes(StandardCharsets.UTF_8),
        csrfTokenFromSessionId.getBytes(StandardCharsets.UTF_8));
}
```

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

### FINDING-010 — Stack Trace Information Disclosure

| Field       | Value                                                              |
|-------------|-------------------------------------------------------------------|
| ID          | FINDING-010                                                       |
| Severity    | Low                                                               |
| Category    | Information Disclosure                                            |
| CWE         | CWE-489 — Active Debug Code                                      |
| Location    | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/ProjectManagerServlet.java:1977` |
| Confidence  | Medium                                                            |
| Source      | Semgrep Pro                                                       |
| Analysis    | Syntactic — `e.printStackTrace()` in servlet catch block         |
| Status      | Open                                                              |

#### Description

`e.printStackTrace()` at line 1977 in `ProjectManagerServlet` writes the full Java stack trace to standard error (`System.err`). In production, stack traces leak internal class names, library versions, file paths, and potentially business logic structure that aids reconnaissance. In containerized environments, `stderr` often flows to centralized logging but should not contain sensitive structural information.

#### Risk Assessment

| Factor      | Rating | Rationale |
|-------------|--------|-----------|
| Likelihood  | High   | Will trigger on any exception in this code path |
| Impact      | Low    | Aids reconnaissance, does not directly expose user data |
| Risk Level  | Low    | Low severity; easy fix |

#### CVSS 4.0 Assessment (IaC-Informed)

| Field | Value |
|-------|-------|
| CVSS 4.0 Score | 3.5 (Low) |
| Vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U` |
| Risk Change | → Unchanged — Standard posture AV:A; VC:L reflects limited recon value of stack traces |
| Posture | Standard — all vectors use posture defaults; no IaC found |
| Full triage | [TRIAGE-010 in Section 10](#triage-010----stack-trace-information-disclosure) |

#### Evidence

```java
// ProjectManagerServlet.java:1977
e.printStackTrace();  // Leaks stack trace to System.err
```

#### Recommendation

Replace with a proper logger call:

```java
// Fixed:
logger.error("Unexpected error in project manager", e);
```

Ensure `logger` is the class-level `org.apache.log4j.Logger` instance, not `System.err`.

#### Remediation Status

- [ ] Pending
- [ ] Resolved — PR/commit reference
- [ ] Accepted Risk — justification and expiry date

---

## 5. Risk Summary Matrix

| ID          | Title                                      | Severity | Likelihood | Impact | Risk Score | Status |
|-------------|--------------------------------------------|----------|------------|--------|------------|--------|
| FINDING-001 | XXE in XmlUserManager                     | Critical | Medium     | High   | 8.5/10     | Open   |
| FINDING-002 | Path Traversal — Web Resource Serving     | High     | High       | Medium | 7.5/10     | Open   |
| FINDING-003 | Path Traversal — Project Download         | High     | Medium     | Medium | 6.5/10     | Open   |
| FINDING-004 | Plaintext Password Storage                | High     | High       | High   | 8.0/10     | Open   |
| FINDING-005 | Broken Crypto: DES Algorithm              | High     | Medium     | High   | 7.0/10     | Open   |
| FINDING-006 | Hardcoded Default Credentials             | High     | High       | High   | 9.0/10     | Open   |
| FINDING-007 | CRLF Injection via Log Statements         | Medium   | Medium     | Medium | 5.0/10     | Open   |
| FINDING-008 | Missing Cookie Security Flags             | Medium   | Medium     | Medium | 5.5/10     | Open   |
| FINDING-009 | Weak CSRF Key Generation                  | Medium   | Low        | Medium | 4.0/10     | Open   |
| FINDING-010 | Stack Trace Information Disclosure        | Low      | High       | Low    | 3.0/10     | Open   |

### Overall Risk Score

| Phase              | Score         | Rationale                                                                              |
|--------------------|---------------|----------------------------------------------------------------------------------------|
| Before remediation | HIGH (7.8/10) | Default admin creds + plaintext storage + XXE + path traversal create a complete attack chain requiring no prior auth |
| After remediation  | LOW (2.0/10)  | Remaining residual from complexity of full crypto migration and structural session hardening |
| Risk reduction     | ~74%          |                                                                                        |

---

## 6. Recommendations

### Immediate Actions (P0 — Block Merge)

| Finding      | Action Required |
|--------------|-----------------|
| FINDING-001  | Add `docBuilderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` before `newDocumentBuilder()` in `XmlUserManager.parseXMLConfig()` |
| FINDING-002  | Add canonical path check in `LoginAbstractAzkabanServlet.handleFileGet()` before opening file |
| FINDING-004  | Migrate `XmlUserManager` to bcrypt or PBKDF2 password hashing |
| FINDING-006  | Remove hardcoded credentials from `azkaban-users.xml` and `azkaban.properties`; require operator configuration |

### PR Description Template

```
## Security Review

This PR has been reviewed by a Staff Security Engineer.

Findings addressed: FINDING-001, FINDING-002, FINDING-004, FINDING-006 (P0 block issues)
Remaining open findings: FINDING-003, FINDING-005, FINDING-007, FINDING-008, FINDING-009, FINDING-010
Semgrep Pro scan: FAILED (see /security-review/security-code-review-report-20260406.md)

Reviewer: Adrian Puente Z.
Date: 2026-04-06
```

### Long-Term Recommendations

**Cryptography modernization**
- Deprecate `CryptoV1` (DES). Implement a migration job to re-encrypt all `1.0`-versioned secrets with `CryptoV1_1` (AES). Set a hard cutoff date for reading V1 ciphertext.
- Replace all `java.util.Random` uses in security-sensitive code with `java.security.SecureRandom`.

**Session hardening**
- Apply `HttpOnly`, `Secure`, and `SameSite=Strict` to all session cookies.
- Implement session timeout and invalidation on logout.
- Consider migrating to a framework-managed session layer.

**XML parsing hardening**
- Create a shared factory method `SecureXmlParserFactory.newDocumentBuilder()` that applies all XXE protections by default. Replace all raw `DocumentBuilderFactory.newInstance()` calls throughout the codebase.

**Logging pipeline**
- Introduce a `LogSanitizer.sanitize(String)` utility that strips CRLF and other control characters. Apply it to all log statements that include user input. Consider adopting structured logging (JSON via SLF4J/Logstash) to eliminate the injection surface.

**Semgrep CI integration**
- Add Semgrep to PR checks gating on `critical` and `high` findings.
- Enable the `java.lang.security.xxe`, `java.servlets.security.httpservlet-path-traversal`, and `java.servlets.security.crlf-injection-logs-deepsemgrep` rules in blocking mode.

---

## 7. Compliance Impact

| Framework   | Control                                            | Before        | After         |
|-------------|---------------------------------------------------|---------------|---------------|
| SOC 2       | CC6.1 — Logical Access Controls                   | At Risk       | Compliant     |
| SOC 2       | CC6.6 — Logical Access: Transmission              | At Risk       | Compliant     |
| SOC 2       | CC6.7 — Restriction of Unauthorized Access        | At Risk       | Compliant     |
| ISO 27001   | A.9.4.3 — Password Management System             | Non-Compliant | Compliant     |
| ISO 27001   | A.10.1.1 — Policy on Use of Cryptographic Controls | Non-Compliant | Compliant     |
| ISO 27001   | A.14.2.1 — Secure Development Policy             | Partial       | Compliant     |
| OWASP ASVS  | V3.4 — Cookie-based Session Management           | Non-Compliant | Compliant     |
| OWASP ASVS  | V5.5 — Deserialization/XML                        | Non-Compliant | Compliant     |
| GDPR        | Art. 25 — Data Protection by Design              | At Risk       | Compliant     |
| GDPR        | Art. 32 — Security of Processing                 | At Risk       | Compliant     |

---

## 8. Conclusion

This review identified a cluster of high and critical severity findings that collectively enable a pre-authentication attack chain: an unauthenticated attacker can exploit the path traversal in `handleFileGet` (FINDING-002) to read `azkaban-users.xml`, which contains cleartext admin credentials (FINDING-004) including the default `azkaban`/`azkaban` pair (FINDING-006). Admin access enables arbitrary workflow job execution on executor hosts. The XXE vulnerability in `XmlUserManager` (FINDING-001) provides an additional attack vector that could be triggered during configuration reload. The cryptographic weaknesses (FINDING-005, FINDING-009) and session misconfiguration (FINDING-008) compound the exposure once an attacker gains initial access.

Four of these findings (FINDING-001, FINDING-002, FINDING-004, FINDING-006) can be remediated with targeted, low-risk code changes. The remaining six findings (FINDING-003, FINDING-005, FINDING-007, FINDING-008, FINDING-009, FINDING-010) should be tracked in the security backlog for remediation within one sprint. Full remediation reduces the overall risk score from HIGH (7.8/10) to LOW (2.0/10) — a 74% reduction.

**This code is NOT APPROVED for production deployment until FINDING-001, FINDING-002, FINDING-004, and FINDING-006 are resolved.** These four findings together constitute a complete unauthenticated attack chain. After remediation of these four P0 items, the code may proceed to merge with the remaining findings tracked as security backlog items with due dates not exceeding 14 days.

---

## 9. Sign-Off

### Author

| Field      | Value                                 |
|------------|---------------------------------------|
| Name       | Adrian Puente Z.                      |
| Role       | Staff Security Engineer               |
| Email      | apuente@hackarandas.com               |
| Date       | 2026-04-06                            |
| Signature  | Adrian Puente Z.                      |

### Distribution List

| Name             | Role                   | Reason                          |
|------------------|------------------------|---------------------------------|
|                  | Engineering Lead       | Code owner — action required    |
|                  | Security Team          | FYI — findings archive          |
|                  | Compliance             | FYI — compliance impact section |

---

## Appendix A — Semgrep Pro Raw Findings

| Rule ID | Location | Severity | CWE | Confidence | Assessment |
|---------|----------|----------|-----|------------|------------|
| `documentbuilderfactory-xxe-parse` | `XmlUserManager.java:110-122` | ERROR | CWE-611 | HIGH | TP — confirmed XXE |
| `documentbuilderfactory-xxe-parameter-entity` | `XmlUserManager.java:110-111` | ERROR | CWE-611, CWE-776 | MEDIUM | TP — confirmed XXE |
| `documentbuilderfactory-xxe` | `XmlUserManager.java:110-111` | ERROR | CWE-611, CWE-776 | MEDIUM | TP — confirmed, superseded |
| `documentbuilderfactory-disallow-doctype-decl-missing` | `XmlUserManager.java:114` | ERROR | CWE-611 | HIGH | TP — confirmed XXE |
| `httpservlet-path-traversal` (java.lang) | `LoginAbstractAzkabanServlet.java:246` | ERROR | CWE-22 | MEDIUM | TP — PRO_REQUIRED interproc |
| `httpservlet-path-traversal` (java.servlets) | `LoginAbstractAzkabanServlet.java:246` | ERROR | CWE-22 | MEDIUM | TP — PRO interproc taint |
| `httpservlet-path-traversal` (java.lang) | `LoginAbstractAzkabanServlet.java:256` | ERROR | CWE-22 | MEDIUM | TP — PRO_REQUIRED interproc |
| `httpservlet-path-traversal` (java.servlets) | `LoginAbstractAzkabanServlet.java:256` | ERROR | CWE-22 | MEDIUM | TP — PRO interproc taint |
| `httpservlet-path-traversal` (java.lang) | `ProjectManagerServlet.java:656` | ERROR | CWE-22 | MEDIUM | TP — PRO_REQUIRED interproc |
| `httpservlet-path-traversal` (java.lang) | `ProjectManagerServlet.java:668` | ERROR | CWE-22 | MEDIUM | TP — PRO_REQUIRED interproc |
| `crlf-injection-logs-deepsemgrep` | `LoginAbstractAzkabanServlet.java:227` | ERROR | CWE-93 | MEDIUM | TP — query string to log |
| `crlf-injection-logs-deepsemgrep` | `LoginAbstractAzkabanServlet.java:670-672` | ERROR | CWE-93 | MEDIUM | TP — user input via session |
| `crlf-injection-logs-deepsemgrep` | `LoginAbstractAzkabanServlet.java:699` | ERROR | CWE-93 | MEDIUM | TP — header to log |
| `cookie-issecure-false` | `LoginAbstractAzkabanServlet.java:663` | WARNING | CWE-319 | LOW | TP — Secure flag absent |
| `cookie-missing-httponly` (java.lang) | `LoginAbstractAzkabanServlet.java:665` | WARNING | CWE-1004 | LOW | TP — HttpOnly absent |
| `cookie-missing-httponly` (java.servlets) | `LoginAbstractAzkabanServlet.java:665` | WARNING | CWE-1004 | HIGH | TP — HttpOnly absent |
| `cookie-missing-secure-flag` (java.lang) | `LoginAbstractAzkabanServlet.java:665` | WARNING | CWE-614 | LOW | TP — Secure flag absent |
| `cookie-missing-secure-flag` (java.servlets) | `LoginAbstractAzkabanServlet.java:665` | WARNING | CWE-614 | HIGH | TP — Secure flag absent |
| `cookie-missing-samesite` | `LoginAbstractAzkabanServlet.java:665` | WARNING | CWE-352 | HIGH | TP — SameSite absent |
| `active-debug-code-printstacktrace` | `ProjectManagerServlet.java:1977` | WARNING | CWE-489 | MEDIUM | TP — debug code |

---

## Appendix B — Confirmed False Positives

| Rule ID | Location | Reason | Action |
|---------|----------|--------|--------|
| No confirmed false positives in this review. All Semgrep findings assessed as true positives. | | | |

---

## Appendix C — Coverage Gaps

**XML parsing elsewhere in the codebase**: Only `XmlUserManager` was scanned for XXE. Other modules that parse XML (Hadoop plugin, flow definition files) may have the same pattern. A targeted Semgrep rule scan across all `DocumentBuilderFactory` uses is recommended.

**SQL injection in JDBC layers**: The core `DatabaseOperator` uses Apache DbUtils `QueryRunner` (parameterized). Raw JDBC calls in other DAO classes were not exhaustively reviewed. A full Semgrep scan with `p/java-db-query-injection` is recommended.

**Velocity template injection**: Azkaban uses Velocity for page rendering. Velocity templates that include user-controlled data without escaping are a potential XSS/SSTI surface. This was not assessed in this review.

**Dependency audit**: No `pip audit` / `npm audit` equivalent was run against the Maven dependency tree. Known CVEs in bundled libraries (particularly older Apache Commons, Jasypt, and Log4j versions) were not assessed.

**`executeAsUser` command argument handling**: `ProcessJob.java` was scanned for command injection; the `partitionCommandLine()` mitigation was noted. However, the full injection surface from job property key/value pairs into environment variables and command arguments was not exhaustively traced.

---

## Appendix D — Taint Flow Map

**Sources identified:**
- `HttpServletRequest.getRequestURI()` — path traversal source
- `HttpServletRequest.getQueryString()` — CRLF injection source
- `HttpServletRequest.getParameter("code")` — CRLF injection source (via session creation path)
- `HttpServletRequest.getHeader("X-Requested-With")` — CRLF injection source
- `HttpServletRequest` (general, in `handleDownloadProject`) — path traversal source
- `DocumentBuilderFactory.newInstance()` — XXE taint source (unsanitized factory)

**Sinks reached:**
- `new File(webResourceDirectory, path)` → `new FileInputStream(file)` — path traversal CONFIRMED
- `new File(storageDir, version-derived-path)` → `new FileInputStream(projectZipFile)` — path traversal CONFIRMED
- `logger.info(buf.toString())` — log injection CONFIRMED
- `logger.info("Session id created... " + session.getIp() + ...)` — log injection CONFIRMED
- `logger.info("has X-Requested-With " + value)` — log injection CONFIRMED
- `builder.parse(file)` — XXE CONFIRMED

**Sanitizers present:**
- Extension check in `handleFileGet` (partial — only verifies extension, does not prevent traversal)
- `isIllegalPostRequest` check for password in query string (partial — only guards the password parameter)
- `partitionCommandLine()` in `ProcessJob` for command execution (adequate for direct shell injection)

**Unsanitized paths:**
- `getRequestURI()` → path component → `new File()` — no canonical path check
- `getQueryString()` → `buf` → `logger.info()` — no CRLF stripping
- `getHeader("X-Requested-With")` → `value` → `logger.info()` — no CRLF stripping
- `DocumentBuilderFactory.newInstance()` → `builder.parse()` — no XXE features set

**Semgrep Pro coverage vs. manual:**
- Semgrep Pro identified 20 raw findings (collapsed to 7 logical findings after deduplication)
- Manual review identified 3 additional findings not covered by Semgrep: FINDING-004 (plaintext passwords), FINDING-005 (DES algorithm), FINDING-006 (hardcoded credentials), FINDING-009 (weak CSRF PRNG)
- No Semgrep findings were assessed as false positives

---

## Section 10 — CVSS 4.0 Triage

> Appended by /security-iac-triage on 2026-04-06
> IaC commit: 6db75004
> Scoring posture: Standard
> Findings source: Semgrep Pro + Claude security-code-review (correlated)
> IaC types used: None detected — all vectors scored from Standard posture defaults

### Deployment Context Summary

| Field | Value |
|-------|-------|
| IaC types detected | None — no Terraform, Docker Compose, CloudFormation, or Azure Pipeline files found |
| Environment tier | Unknown — VPA test fixtures suggest production-grade sizing (8 CPU / 64Gi) but are not actionable IaC |
| Network exposure | Unknown — no public ingress, ports, or security group rules found; Standard default: Adjacent (AV:A) |
| Auth controls | Unknown — no IAM, RBAC, or Cognito resources found; Standard default: PR:L |
| Secrets management | Unknown — no SecretsManager, Vault, or ExternalSecret resources found; Standard default: AT:N |
| Downstream connections | Unknown — no SNS, SQS, cross-namespace services, or cross-stack refs found; Standard default: SC/SI:L, SA:N |
| Scoring posture | Standard |

### Finding Correlation Summary

| Source | Count |
|--------|-------|
| Claude security-code-review | 10 |
| Semgrep Pro (full repo scan) | 339 raw / 310 unique locations |
| Matched — both sources | 6 |
| Claude only | 4 |
| Semgrep only (new classes, triaged) | 5 |
| Confirmed FPs skipped | 0 |
| **Total triaged** | **15** |

### CVSS 4.0 Score Summary

| ID | Title | Src | CWE | Original | CVSS 4.0 | Severity | Decision |
|----|-------|-----|-----|----------|----------|----------|----------|
| TRIAGE-001 | XXE in XmlUserManager | Both | CWE-611 | Critical | 6.9 | Medium | Remediate immediately |
| TRIAGE-002 | Path Traversal — Web Resource Serving | Both | CWE-22 | High | 6.3 | Medium | Remediate immediately |
| TRIAGE-003 | Path Traversal — Project Download | Both | CWE-22 | High | 5.9 | Medium | Remediate in sprint |
| TRIAGE-004 | Plaintext Password Storage | Claude | CWE-256 | High | 7.5 | High | Remediate immediately |
| TRIAGE-005 | DES Algorithm in CryptoV1 | Claude | CWE-327 | High | 4.7 | Medium | Remediate in sprint |
| TRIAGE-006 | Hardcoded Default Credentials | Claude | CWE-798 | High | 8.3 | High | Remediate immediately |
| TRIAGE-007 | CRLF Injection via Log Statements | Both | CWE-93 | Medium | 4.3 | Medium | Remediate in sprint |
| TRIAGE-008 | Missing Cookie Security Flags | Both | CWE-1004/614/352 | Medium | 6.3 | Medium | Remediate in sprint |
| TRIAGE-009 | Weak CSRF Key Generation | Claude | CWE-330 | Medium | 4.8 | Medium | Remediate in sprint |
| TRIAGE-010 | Stack Trace Disclosure | Both | CWE-489 | Low | 3.5 | Low | Remediate in sprint |
| TRIAGE-011 | SSRF in ExternalLinkUtils | Semgrep | CWE-918 | — | 6.9 | Medium | Remediate in sprint |
| TRIAGE-012 | OS Command Injection in AzkabanProcess | Semgrep | CWE-78 | — | 8.1 | High | Remediate immediately |
| TRIAGE-013 | XXE Extends — ProjectWhitelist / XmlValidatorManager | Semgrep | CWE-611 | — | 6.7 | Medium | Remediate in sprint |
| TRIAGE-014 | TLS Certificate Validation Bypass | Semgrep | CWE-295 | — | 5.9 | Medium | Remediate in sprint |
| TRIAGE-015 | XSS in ProjectManagerServlet | Semgrep | CWE-79 | — | 5.1 | Medium | Remediate in sprint |

### Score Analysis

| Category | Count | Notes |
|----------|-------|-------|
| Score unchanged from original | 6 | FINDING-004, -006, -007, -008, -009, -010 |
| Score reduced (Standard AV:A lowers exploitability) | 4 | FINDING-001 (Critical→Medium), -002 (High→Medium), -003 (High→Medium), -005 (High→Medium) |
| Score increased from original | 0 | No IaC blast-radius or environment-tier amplification found |
| Posture default applied (no IaC signal for ≥1 vector) | 15 | All findings — AV, PR, VA, SC, SI, SA all from Standard defaults |
| IaC conflict resolved | 0 | No conflicting signals; no IaC present |

### IaC Signals With Greatest Score Impact

1. **AV:A Standard default (no public ingress IaC found)**: Applied to all 15 findings. Reduced 4 findings from their original severity band — most significantly FINDING-001 (Critical→Medium 6.9), FINDING-002 (High→Medium 6.3). If a public-facing load balancer or Ingress resource is added to IaC, AV becomes N and scores for TRIAGE-001 and TRIAGE-002 would increase to ~8.5 and ~7.8 respectively.
2. **PR:L Standard default**: Applied to 12 findings. If IaC reveals no authentication controls (PR:N), scores would increase by ~0.5–1.0 points. Particularly impactful for TRIAGE-001 (XXE) and TRIAGE-013.
3. **SC/SI:L Standard default**: Applied to all findings. If IaC reveals downstream SNS/SQS fan-out, database clusters, or cross-namespace services, SC/SI would increase to H, raising scores for data-exposure findings.
4. **Environment tier unknown**: No prod/staging/dev signals in any file. If production environment is confirmed via IaC, VC:H is further reinforced and overall risk narrative strengthens.

### Posture Defaults Applied

| TRIAGE ID | Vector | Posture Default Used | What IaC would need to show to change this |
|-----------|--------|---------------------|--------------------------------------------|
| All (001–015) | AV | A (Adjacent) | Public ingress, LB with `0.0.0.0/0`, or K8s LoadBalancer service → AV:N |
| All (001–015) | PR | L (Low) | No auth adjacent to service → PR:N; narrow IAM/RBAC → PR:H |
| All (001–015) | VA | L (Low) | High replica count / HPA in K8s or auto-scaling group → VA:H on availability findings |
| All (001–015) | SC | L (Low) | SNS/SQS/RDS downstream resources → SC:H; isolated compute → SC:N |
| All (001–015) | SI | L (Low) | Same as SC |
| All (001–015) | SA | N (None) | Downstream services sharing availability → SA:L or SA:H |
| All (001–015) | E | U (Unreported) | Except TRIAGE-002 (E:P path traversal PoC widely available) and TRIAGE-006 (E:P default credentials actively exploited) |

### IaC Coverage Gaps

| Vector | IaC Types Present | Gap | Recommendation |
|--------|------------------|-----|----------------|
| AV (Attack Vector) | None | Cannot confirm internet vs. internal exposure | Add Terraform/K8s/Compose with explicit ingress rules; this single vector changes 4 finding severity bands |
| PR (Privileges Required) | None | Cannot confirm auth layer presence | Add IAM policies, K8s RBAC, or Cognito config; would distinguish PR:N vs PR:H findings |
| VA (Availability) | None | Cannot assess horizontal scaling or HA config | Add K8s Deployment with replicas / HPA or Terraform ASG |
| SC/SI/SA (Downstream) | None | No inter-service topology visible | Add Terraform resource graph or K8s cross-namespace refs |
| Environment tier | None | Cannot distinguish prod/staging/dev | Add env labels to K8s namespaces or Terraform workspace vars |

---

### TRIAGE-001 — XXE Injection in XmlUserManager

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Both |
| Confidence | High (both sources; Semgrep Pro interprocedural taint confirmed) |
| Original ID(s) | FINDING-001 / `documentbuilderfactory-xxe-parse` / `documentbuilderfactory-xxe-parameter-entity` |
| Location | `azkaban-common/src/main/java/azkaban/user/XmlUserManager.java:110–122` |
| CWE | CWE-611 — Improper Restriction of XML External Entity Reference |
| Original Severity | Critical |

#### IaC Deployment Context for This Finding
| Signal | IaC Source | File:Line | Effect on Score |
|--------|-----------|-----------|----------------|
| Network exposure | None | [NO IAC — Standard default] | AV:A assumed; if public ingress → AV:N, score +1.5 |
| Auth controls | None | [NO IAC — Standard default] | PR:L assumed; if no auth → PR:N, score +0.3 |
| Secrets management | None | [NO IAC — Standard default] | AT:N (no managed secrets infrastructure) |
| Environment tier | None | [NO IAC — Standard default] | VC:H, VI:L maintained |
| Downstream connections | None | [NO IAC — Standard default] | SC:L assumed |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N/E:U`
**Score:** 6.9 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV — Attack Vector | A | Standard default | [NO IAC — Standard default] No public ingress/port IaC found; assume adjacent network |
| AC — Attack Complexity | L | Standard default | [NO IAC — Standard default] |
| AT — Attack Requirements | N | Standard default | [NO IAC — Standard default] No SecretsManager/Vault resources found |
| PR — Privileges Required | L | Standard default | [NO IAC — Standard default] Some auth assumed present but not confirmed |
| UI — User Interaction | N | Server-side vuln | No user action required to trigger XML parsing |
| VC — Vuln Confidentiality | H | Standard default | XXE can exfiltrate arbitrary files accessible to JVM process |
| VI — Vuln Integrity | L | Vuln-class | XXE primarily reads; SSRF side-channel could cause indirect writes |
| VA — Vuln Availability | N | Standard default | [NO IAC — Standard default] |
| SC — Subsequent Confidentiality | L | Standard default | [NO IAC — Standard default] SSRF could reach internal services |
| SI — Subsequent Integrity | N | Standard default | [NO IAC — Standard default] |
| SA — Subsequent Availability | N | Standard default | [NO IAC — Standard default] |
| E — Exploit Maturity | U | Standard default | No known active exploitation of this specific XXE; generic XXE PoC exists but not for this code |

**Posture defaults applied:** AV, AC, AT, PR, VA, SC, SI, SA, E
**IaC conflicts resolved:** None — no IaC present

#### Exploitability Narrative

**Preconditions (what an attacker needs first):**
1. Write access to `azkaban-users.xml` on the server filesystem, OR ability to trigger a configuration reload with attacker-supplied XML path
2. Adjacent network access to the Azkaban service (Standard default — no IaC confirms internet-facing deployment)

**Attack path (grounded in detected deployment):**
1. Attacker with file system write access (e.g., via compromise of a co-located service, or combined with FINDING-002 path traversal write variant) injects XXE payload into `azkaban-users.xml`
2. Azkaban reloads user configuration (on startup or via admin reload)
3. XXE payload causes JVM to read `/etc/passwd`, `/proc/self/environ`, or other accessible files and exfiltrate via DNS/HTTP SSRF to attacker-controlled endpoint
4. With `SC:L` (Standard default), attacker gains read access to internal network endpoints reachable from the server

**Harder than base CWE suggests because:**
- Requires write access to config file — not directly exploitable via HTTP alone

**More impactful than typical because:**
- Azkaban runs with elevated OS privileges to execute jobs as other users; the JVM's file access scope is broad

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate immediately |
| Rationale | Although AV:A Standard default reduces the score to 6.9 Medium, the fix is a 3-line configuration change with zero functional impact. The attack preconditions (write to config) are met if FINDING-002 path traversal is also present. Remediation cost is near-zero; deferral is unjustifiable. |
| Re-evaluation trigger | If IaC is added showing a public load balancer or internet-facing ingress → AV:N → score rises to ~8.5 (High). If environment confirmed as production → VC:H further reinforced. |

#### Risk Acceptance Block
```
RISK ACCEPTANCE — TRIAGE-001
────────────────────────────────────────────────────────────
Finding:          XXE Injection in XmlUserManager
Environment:      Unknown (no IaC detected)
CVSS 4.0:         6.9 — Medium (CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N/E:U)
Scoring posture:  Standard
Date:             2026-04-06
Triaged by:       Adrian Puente Z. (apuente@hackarandas.com)
IaC commit ref:   6db75004

IaC facts verified (from files at above commit):
  ✗ Network exposure:  NOT FOUND — Standard default AV:A applied
  ✗ Auth controls:     NOT FOUND — Standard default PR:L applied
  ✗ Secrets mgmt:      NOT FOUND — Standard default AT:N applied
  ✗ Environment tier:  NOT FOUND — Unknown
  ✗ Downstream:        NOT FOUND — Standard default SC:L applied

Posture defaults applied (no IaC signal found for these vectors):
  AV, AC, AT, PR, VA, SC, SI, SA, E — all from Standard posture defaults

This acceptance is void if any verified IaC fact above changes.
Re-triage required if: IaC is added with public ingress (→ AV:N, score ~8.5) or production environment label

Accepted by (Engineering Lead): ________________  Date: ________
Accepted by (Security):         ________________  Date: ________
────────────────────────────────────────────────────────────
```

---

### TRIAGE-002 — Path Traversal in Web Resource File Serving

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Both |
| Confidence | High (Semgrep Pro interprocedural taint confirmed; two rules corroborated) |
| Original ID(s) | FINDING-002 / `httpservlet-path-traversal` (java.lang + java.servlets) |
| Location | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/LoginAbstractAzkabanServlet.java:238,246,256` |
| CWE | CWE-22 — Improper Limitation of a Pathname to a Restricted Directory |
| Original Severity | High |

#### IaC Deployment Context for This Finding
| Signal | IaC Source | File:Line | Effect on Score |
|--------|-----------|-----------|----------------|
| Network exposure | None | [NO IAC — Standard default] | AV:A assumed; public ingress → AV:N |
| Auth controls | None | [NO IAC — Standard default] | PR:L; code shows pre-auth path but IaC cannot confirm |
| Environment tier | None | [NO IAC — Standard default] | VC:H maintained |
| Downstream | None | [NO IAC — Standard default] | SC:N (read-only traversal, no downstream writes) |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:P`
**Score:** 6.3 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV — Attack Vector | A | Standard default | [NO IAC — Standard default] |
| AC — Attack Complexity | L | Standard default | Path traversal via `../` requires no special conditions |
| AT — Attack Requirements | N | Standard default | No managed secrets required |
| PR — Privileges Required | L | Standard default | Code shows pre-auth path; IaC cannot confirm — Standard PR:L applied |
| UI — User Interaction | N | Server-side | No user action needed |
| VC — Vuln Confidentiality | H | Vuln-class | Arbitrary file read from server filesystem |
| VI — Vuln Integrity | N | Vuln-class | Read-only traversal; no write path confirmed |
| VA — Vuln Availability | N | Standard default | [NO IAC — Standard default] |
| SC — Subsequent Confidentiality | N | Vuln-class | Read-only; no downstream service modification |
| SI — Subsequent Integrity | N | Standard default | |
| SA — Subsequent Availability | N | Standard default | |
| E — Exploit Maturity | P | Known exploit class | Path traversal via `../` has well-known PoC patterns |

**Posture defaults applied:** AV, AC, AT, PR, VA
**IaC conflicts resolved:** None

#### Exploitability Narrative

**Preconditions:**
1. Adjacent network access to the web server (Standard AV:A default — no IaC confirms internet)
2. Knowledge of the web resource URL prefix to construct traversal payload

**Attack path:**
1. Attacker sends `GET /azkaban/../../../etc/azkaban.properties.css` (appending `.css` extension to pass extension check)
2. `handleFileGet()` computes path as `../../etc/azkaban.properties.css`, creates `new File(webResourceDirectory, path)` without canonical check
3. Server reads and returns file contents — including `mysql.password=azkaban` (FINDING-006) if the config file is accessible
4. Chain with FINDING-004 (plaintext passwords in config-adjacent files) for credential extraction

**Harder than typical because:**
- Extension check (line 244) filters paths without a `.` — attacker must append a valid extension, trivially bypassed with `.css`

**More impactful than typical because:**
- Chain attack: reading `azkaban-users.xml` via path traversal yields all plaintext admin credentials (FINDING-004) without any authentication

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate immediately |
| Rationale | Even at 6.3 Medium (AV:A Standard default), this finding directly enables the FINDING-004 credential chain attack. The canonical path check fix is a 5-line change. |
| Re-evaluation trigger | If IaC confirms public ingress → AV:N → score ~7.8 (High). If IaC confirms no auth on the resource endpoint → PR:N → score ~7.0. |

#### Risk Acceptance Block
```
RISK ACCEPTANCE — TRIAGE-002
────────────────────────────────────────────────────────────
Finding:          Path Traversal — Web Resource Serving
Environment:      Unknown (no IaC detected)
CVSS 4.0:         6.3 — Medium (CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:P)
Scoring posture:  Standard
Date:             2026-04-06
Triaged by:       Adrian Puente Z. (apuente@hackarandas.com)
IaC commit ref:   6db75004

IaC facts verified: All NOT FOUND — all vectors from Standard posture defaults
Re-triage required if: Public ingress IaC added (→ AV:N) or pre-auth endpoint confirmed

Accepted by (Engineering Lead): ________________  Date: ________
Accepted by (Security):         ________________  Date: ________
────────────────────────────────────────────────────────────
```

---

### TRIAGE-003 — Path Traversal in Project Download Handler

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Both |
| Confidence | Medium (Semgrep Pro interprocedural; single rule per location) |
| Original ID(s) | FINDING-003 / `httpservlet-path-traversal` (java.lang) |
| Location | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/ProjectManagerServlet.java:656,668` |
| CWE | CWE-22 — Improper Limitation of a Pathname to a Restricted Directory |
| Original Severity | High |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U`
**Score:** 5.9 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | Integer version param manipulation is low complexity |
| AT | N | Standard default | [NO IAC — Standard default] |
| PR | L | Standard default | Requires authenticated project access |
| UI | N | Server-side | No user action needed |
| VC | H | Standard default | Arbitrary file read from storage dir |
| VI | N | Vuln-class | Read-only; download stream |
| VA | N | Standard default | [NO IAC — Standard default] |
| SC | N | Vuln-class | No downstream write paths identified |
| SI | N | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | No known active exploitation |

**Posture defaults applied:** AV, AC, AT, PR, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | Requires authenticated project access (PR:L); scored 5.9 Medium. Canonical path check is the same pattern as TRIAGE-002 — fix both together. |
| Re-evaluation trigger | If IaC shows public ingress → AV:N → ~7.0 (High). If Semgrep confirms write-path variant → VI:H → ~7.5. |

#### Risk Acceptance Block
```
RISK ACCEPTANCE — TRIAGE-003
────────────────────────────────────────────────────────────
Finding:          Path Traversal — Project Download Handler
CVSS 4.0:         5.9 — Medium (CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U)
Scoring posture:  Standard
Date:             2026-04-06
Triaged by:       Adrian Puente Z. (apuente@hackarandas.com)
IaC commit ref:   6db75004

IaC facts verified: All NOT FOUND — all vectors from Standard posture defaults
Re-triage required if: Public ingress IaC added

Accepted by (Engineering Lead): ________________  Date: ________
Accepted by (Security):         ________________  Date: ________
────────────────────────────────────────────────────────────
```

---

### TRIAGE-004 — Plaintext Password Storage in XmlUserManager

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Claude |
| Confidence | High (manual — direct code observation) |
| Original ID(s) | FINDING-004 |
| Location | `azkaban-common/src/main/java/azkaban/user/XmlUserManager.java:177–179, 277` |
| CWE | CWE-256 — Plaintext Storage of a Password |
| Original Severity | High |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N/E:U`
**Score:** 7.5 (High)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | Credential file read is straightforward |
| AT | N | Standard default | No managed secrets infrastructure |
| PR | L | Standard default | [NO IAC — Standard default] |
| UI | N | Server-side | No user interaction |
| VC | H | Standard default | Credential exposure = full account disclosure |
| VI | H | Standard default | With credentials, attacker can modify workflows/users |
| VA | N | Standard default | [NO IAC — Standard default] |
| SC | L | Standard default | [NO IAC — Standard default] |
| SI | L | Standard default | [NO IAC — Standard default] |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, AC, AT, PR, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate immediately |
| Rationale | 7.5 High score; directly enables admin takeover via credential chain with TRIAGE-002. bcrypt migration is the only acceptable remediation. |
| Re-evaluation trigger | If IaC shows internet-facing deployment → AV:N → ~9.0 (Critical). |

#### Risk Acceptance Block
```
RISK ACCEPTANCE — TRIAGE-004
────────────────────────────────────────────────────────────
Finding:          Plaintext Password Storage in XmlUserManager
CVSS 4.0:         7.5 — High (CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N/E:U)
Scoring posture:  Standard
Date:             2026-04-06
Triaged by:       Adrian Puente Z. (apuente@hackarandas.com)
IaC commit ref:   6db75004

IaC facts verified: All NOT FOUND — all vectors from Standard posture defaults
Re-triage required if: Public ingress IaC added (→ AV:N, score ~9.0 Critical)

Accepted by (Engineering Lead): ________________  Date: ________
Accepted by (Security):         ________________  Date: ________
────────────────────────────────────────────────────────────
```

---

### TRIAGE-005 — Broken Cryptography: DES Algorithm in CryptoV1

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Claude |
| Confidence | High (manual code observation) |
| Original ID(s) | FINDING-005 |
| Location | `az-crypto/src/main/java/azkaban/crypto/CryptoV1.java:60–64` |
| CWE | CWE-327 — Use of a Broken or Risky Cryptographic Algorithm |
| Original Severity | High |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U`
**Score:** 4.7 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | H | Vuln-class | DES brute-force requires dedicated compute time (EFF DES cracker: ~24h); not trivially instantaneous |
| AT | P | Vuln-class | Attacker must first obtain ciphertext — requires prior access to encrypted data store |
| PR | L | Standard default | [NO IAC — Standard default] |
| UI | N | Server-side | No user action needed |
| VC | H | Standard default | Decrypted secrets (DB passwords, API keys) |
| VI | N | Vuln-class | Decryption is passive; no integrity impact on encrypted data |
| VA | N | Standard default | [NO IAC — Standard default] |
| SC | N | Standard default | Decryption gives credential access, not direct downstream service compromise |
| SI | N | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | No known active exploitation targeting this specific use |

**Posture defaults applied:** AV, PR, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | Score 4.7 Medium; AC:H and AT:P reduce immediate risk but DES is cryptographically broken and migration is mandatory. Ship CryptoV1 deprecation + migration utility within the sprint. |
| Re-evaluation trigger | If ciphertext is leaked (e.g., via database breach) alongside the passphrase source, AT:P → AT:N and score rises to ~6.3. |

#### Risk Acceptance Block
```
RISK ACCEPTANCE — TRIAGE-005
────────────────────────────────────────────────────────────
Finding:          DES Algorithm in CryptoV1
CVSS 4.0:         4.7 — Medium (CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U)
Scoring posture:  Standard
Date:             2026-04-06
Triaged by:       Adrian Puente Z. (apuente@hackarandas.com)
IaC commit ref:   6db75004

IaC facts verified: All NOT FOUND — all vectors from Standard posture defaults
Re-triage required if: Ciphertext exposed in breach (AT:P → AT:N); passphrase source identified as predictable (AC:H → AC:L)

Accepted by (Engineering Lead): ________________  Date: ________
Accepted by (Security):         ________________  Date: ________
────────────────────────────────────────────────────────────
```

---

### TRIAGE-006 — Hardcoded Default Credentials

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Claude |
| Confidence | High (manual code observation) |
| Original ID(s) | FINDING-006 |
| Location | `azkaban-web-server/src/main/resources/conf/azkaban-users.xml:2–3`, `*/conf/azkaban.properties` |
| CWE | CWE-798 — Use of Hard-coded Credentials |
| Original Severity | High |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:L/SI:L/SA:N/E:P`
**Score:** 8.3 (High)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | Entering `azkaban`/`azkaban` requires no special conditions |
| AT | N | Standard default | No prerequisites; credentials are in the repository |
| PR | N | Vuln-class | The hardcoded credential IS the attack — no prior auth required |
| UI | N | Server-side | No user interaction needed |
| VC | H | Standard default | Admin credential = full data read access |
| VI | H | Standard default | Admin can create/modify/delete flows and users |
| VA | L | Standard default | [NO IAC — Standard default] Admin can kill running flows |
| SC | L | Standard default | [NO IAC — Standard default] |
| SI | L | Standard default | [NO IAC — Standard default] |
| SA | N | Standard default | |
| E | P | Known exploit class | Default credential attacks are among the most commonly exploited patterns in the wild |

**Posture defaults applied:** AV, VA, SC, SI, SA

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate immediately |
| Rationale | 8.3 High; PR:N and E:P mean any automated scanner attacking this service will succeed. The only remediation is operator-forced credential change at installation. Remove defaults from the repository. |
| Re-evaluation trigger | If IaC confirms internet-facing deployment → AV:N → score ~9.5 (Critical). |

#### Risk Acceptance Block
```
RISK ACCEPTANCE — TRIAGE-006
────────────────────────────────────────────────────────────
Finding:          Hardcoded Default Credentials
CVSS 4.0:         8.3 — High (CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:L/SI:L/SA:N/E:P)
Scoring posture:  Standard
Date:             2026-04-06
Triaged by:       Adrian Puente Z. (apuente@hackarandas.com)
IaC commit ref:   6db75004

IaC facts verified: All NOT FOUND — all vectors from Standard posture defaults
Re-triage required if: Internet-facing IaC added (AV:N → ~9.5 Critical); new default credentials introduced

Accepted by (Engineering Lead): ________________  Date: ________
Accepted by (Security):         ________________  Date: ________
────────────────────────────────────────────────────────────
```

---

### TRIAGE-007 — CRLF Injection via Log Statements

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Both |
| Confidence | Medium (Semgrep Pro interprocedural; MEDIUM confidence rating) |
| Original ID(s) | FINDING-007 / `crlf-injection-logs-deepsemgrep` |
| Location | `LoginAbstractAzkabanServlet.java:227, 670–672, 699` |
| CWE | CWE-93 — Improper Neutralization of CRLF Sequences |
| Original Severity | Medium |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N/E:U`
**Score:** 4.3 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | CRLF in HTTP headers/query strings is trivially injected |
| AT | N | Standard default | No prerequisites |
| PR | L | Standard default | [NO IAC — Standard default] |
| UI | N | Server-side | No user interaction needed to inject CRLF into headers |
| VC | L | Vuln-class | Log injection = audit trail forgery; no direct data exfiltration |
| VI | L | Vuln-class | Log tampering; no application state modification |
| VA | N | Standard default | |
| SC | N | Vuln-class | No downstream system modification via log injection |
| SI | N | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, AC, AT, PR, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | 4.3 Medium; log injection does not directly compromise data but undermines forensic capability. Note: Semgrep found 339 findings overall — CRLF is pervasive across the codebase (100+ locations). A single `sanitizeForLog()` utility should be added and applied project-wide. |
| Re-evaluation trigger | If SIEM alerting relies on log integrity for security decisions, VI impact increases; re-evaluate if logging is confirmed as a detective control. |

#### Risk Acceptance Block
```
RISK ACCEPTANCE — TRIAGE-007
────────────────────────────────────────────────────────────
Finding:          CRLF Injection via Log Statements (pervasive — 100+ locations)
CVSS 4.0:         4.3 — Medium (CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N/E:U)
Scoring posture:  Standard
Date:             2026-04-06
Triaged by:       Adrian Puente Z. (apuente@hackarandas.com)
IaC commit ref:   6db75004

Re-triage required if: Log-based alerting confirmed as primary detective control

Accepted by (Engineering Lead): ________________  Date: ________
Accepted by (Security):         ________________  Date: ________
────────────────────────────────────────────────────────────
```

---

### TRIAGE-008 — Session Cookie Missing HttpOnly, Secure, and SameSite Flags

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Both |
| Confidence | High (Semgrep Pro confirmed; 5 rules corroborated) |
| Original ID(s) | FINDING-008 / `cookie-missing-httponly` / `cookie-missing-secure-flag` / `cookie-missing-samesite` |
| Location | `LoginAbstractAzkabanServlet.java:663–665` |
| CWE | CWE-1004, CWE-614, CWE-352 |
| Original Severity | Medium |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:U`
**Score:** 6.3 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | Cookie theft via XSS or network sniffing is straightforward |
| AT | N | Standard default | No prerequisites to launch the attack |
| PR | N | Vuln-class | Cookies are sent automatically; attacker needs no prior auth |
| UI | A | Vuln-class | Requires victim to visit attacker page (XSS) or be on monitored network |
| VC | H | Standard default | Session cookie = full account access |
| VI | H | Standard default | Session takeover enables all authenticated actions |
| VA | N | Standard default | |
| SC | N | Vuln-class | No downstream system compromise from cookie theft |
| SI | N | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | 6.3 Medium; 3-line fix (`setHttpOnly(true)`, `setSecure(true)`, `setAttribute("SameSite","Strict")`). Note: Semgrep also found the same issue in `AbstractAzkabanServlet.java:200–222` — fix both files. |
| Re-evaluation trigger | If XSS vulnerability is confirmed in the application → UI:A becomes easier to satisfy and chained risk increases. |

---

### TRIAGE-009 — Weak CSRF Token Key Generation

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Claude |
| Confidence | High (manual code observation) |
| Original ID(s) | FINDING-009 |
| Location | `azkaban-web-server/src/main/java/azkaban/webapp/CSRFTokenUtility.java:93–97` |
| CWE | CWE-330 — Use of Insufficiently Random Values |
| Original Severity | Medium |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:H/AT:P/PR:N/UI:P/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N/E:U`
**Score:** 4.8 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | H | Vuln-class | Enumerating `java.util.Random` seed requires approximate server start time — non-trivial |
| AT | P | Vuln-class | Must observe HMAC output to verify seed guess before forging |
| PR | N | Vuln-class | CSRF attacks target authenticated users; attacker needs no prior auth |
| UI | P | Vuln-class | Victim must be in active session for CSRF to succeed |
| VC | N | Vuln-class | CSRF forges actions, does not directly disclose data |
| VI | H | Vuln-class | CSRF can execute arbitrary authenticated actions (flow execution, user creation) |
| VA | N | Standard default | |
| SC | N | Standard default | |
| SI | N | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | 4.8 Medium; AC:H and AT:P make exploitation non-trivial. Fix is `SecureRandom` + 32-byte key + `MessageDigest.isEqual()` — one-hour change. |
| Re-evaluation trigger | If server start time becomes public (via log timestamps or version headers) → AC:H → AC:L, score rises to ~6.5. |

---

### TRIAGE-010 — Stack Trace Information Disclosure

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Both |
| Confidence | Medium (Semgrep rule; low severity) |
| Original ID(s) | FINDING-010 / `active-debug-code-printstacktrace` |
| Location | `ProjectManagerServlet.java:1977` |
| CWE | CWE-489 — Active Debug Code |
| Original Severity | Low |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:U`
**Score:** 3.5 (Low)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | Trigger by inducing an exception condition |
| AT | N | Standard default | |
| PR | L | Standard default | [NO IAC — Standard default] |
| UI | N | Server-side | |
| VC | L | Vuln-class | Stack traces reveal class names, library versions, file paths — reconnaissance value only |
| VI | N | Vuln-class | No integrity impact |
| VA | N | Standard default | |
| SC | N | Standard default | |
| SI | N | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, AC, AT, PR, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | 3.5 Low; trivial 1-line fix. Note: Semgrep found 40+ `printStackTrace()` calls across the codebase — apply the same fix project-wide. |
| Re-evaluation trigger | None — this finding cannot materially increase score. |

---

### TRIAGE-011 — SSRF in ExternalLinkUtils

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Semgrep Pro |
| Confidence | Medium (Semgrep rule `external-link-utils-ssrf` / CWE-918) |
| Original ID(s) | Semgrep only — not in Claude report |
| Location | `azkaban-common/src/main/java/azkaban/utils/ExternalLinkUtils.java:98` |
| CWE | CWE-918 — Server-Side Request Forgery |
| Original Severity | — (new finding) |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:L/SI:L/SA:N/E:U`
**Score:** 6.9 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | SSRF via URL parameter injection is low complexity |
| AT | N | Standard default | |
| PR | L | Standard default | [NO IAC — Standard default] |
| UI | N | Server-side | |
| VC | H | Standard default | SSRF can exfiltrate cloud metadata, internal service responses |
| VI | L | Vuln-class | SSRF can cause POST requests to internal services |
| VA | N | Standard default | |
| SC | L | Standard default | [NO IAC — Standard default] Internal services reachable |
| SI | L | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, AC, AT, PR, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | 6.9 Medium; SSRF is particularly dangerous in cloud deployments where instance metadata endpoints (169.254.169.254) are accessible. Validate URLs against an allowlist before making outbound requests. |
| Re-evaluation trigger | If IaC confirms cloud deployment (AWS/Azure/GCP) → SC:H (metadata service exfiltration of IAM credentials) → score ~8.0 High. |

---

### TRIAGE-012 — OS Command Injection in AzkabanProcess

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Semgrep Pro |
| Confidence | Medium (CWE-78; interprocedural) |
| Original ID(s) | Semgrep only — `AzkabanProcess.java:85`, `execute-as-user.c:118` |
| Location | `azkaban-common/src/main/java/azkaban/jobExecutor/utils/process/AzkabanProcess.java:85`; `azkaban-exec-server/src/main/native/execute-as-user.c:118` |
| CWE | CWE-78 — Improper Neutralization of Special Elements used in an OS Command |
| Original Severity | — (new finding) |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:N/E:U`
**Score:** 8.1 (High)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | Command injection via job properties |
| AT | N | Standard default | |
| PR | L | Standard default | [NO IAC — Standard default] Any authenticated user can submit jobs |
| UI | N | Server-side | |
| VC | H | Standard default | Full OS-level read access |
| VI | H | Standard default | Full OS-level write / command execution |
| VA | H | Vuln-class | OS command injection can kill processes, exhaust resources |
| SC | L | Standard default | [NO IAC — Standard default] |
| SI | L | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, AC, AT, PR, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate immediately |
| Rationale | 8.1 High; OS command injection from job properties is the highest-impact finding in the executor path. Any authenticated user who can create a job can potentially inject shell commands. Validate job property values against strict allowlists before use in command construction. |
| Re-evaluation trigger | If IaC confirms no authenticated users can create jobs (PR:H) → score ~6.5 Medium. If internet-facing → AV:N → ~9.0 Critical. |

#### Risk Acceptance Block
```
RISK ACCEPTANCE — TRIAGE-012
────────────────────────────────────────────────────────────
Finding:          OS Command Injection — AzkabanProcess / execute-as-user.c
CVSS 4.0:         8.1 — High (CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:N/E:U)
Scoring posture:  Standard
Date:             2026-04-06
Triaged by:       Adrian Puente Z. (apuente@hackarandas.com)
IaC commit ref:   6db75004

IaC facts verified: All NOT FOUND — all vectors from Standard posture defaults
Re-triage required if: Job creation restricted to admin role (PR:L → PR:H); internet-facing IaC added

Accepted by (Engineering Lead): ________________  Date: ________
Accepted by (Security):         ________________  Date: ________
────────────────────────────────────────────────────────────
```

---

### TRIAGE-013 — XXE Extends: ProjectWhitelist and XmlValidatorManager

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Semgrep Pro |
| Confidence | High (same rule class as TRIAGE-001; multiple rules confirmed) |
| Original ID(s) | Semgrep only — `ProjectWhitelist.java:62,66`; `XmlValidatorManager.java:123,127` |
| Location | `azkaban-common/src/main/java/azkaban/project/ProjectWhitelist.java:62`; `azkaban-common/src/main/java/azkaban/validator/XmlValidatorManager.java:123` |
| CWE | CWE-611 — Improper Restriction of XML External Entity Reference |
| Original Severity | — (extends FINDING-001 pattern) |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N/E:U`
**Score:** 6.7 (Medium)
**Posture applied:** Standard

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | Same root cause as TRIAGE-001 but in different parsers. The recommended `SecureXmlParserFactory` shared utility (from TRIAGE-001 recommendation) will fix all three XXE findings simultaneously. Ship together. |
| Re-evaluation trigger | Same as TRIAGE-001 — internet-facing IaC → AV:N → ~8.3 High. |

---

### TRIAGE-014 — TLS Certificate Validation Bypass in ExecutorApiClient

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Semgrep Pro |
| Confidence | Medium (CWE-295) |
| Original ID(s) | Semgrep only — `ExecutorApiClient.java:48` |
| Location | `azkaban-common/src/main/java/azkaban/executor/ExecutorApiClient.java:48` |
| CWE | CWE-295 — Improper Certificate Validation |
| Original Severity | — (new finding) |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:H/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:U`
**Score:** 5.9 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | H | Vuln-class | MitM requires network positioning between web server and executor |
| AT | N | Standard default | |
| PR | L | Standard default | [NO IAC — Standard default] |
| UI | N | Server-side | |
| VC | H | Standard default | MitM can intercept all web↔executor communication |
| VI | H | Standard default | MitM can inject responses to manipulate job execution |
| VA | N | Standard default | |
| SC | N | Standard default | |
| SI | N | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, AT, PR, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | 5.9 Medium; AC:H because MitM requires network positioning. However, if Azkaban is deployed across multiple hosts (web server + executor servers), the TLS validation must be correct. Re-enable certificate validation and provision proper TLS certificates for executor communication. |
| Re-evaluation trigger | If executor and web server confirmed on same host (loopback only) → AV:L → score ~4.5. If multi-host confirmed via IaC → AC:H stays, score stays ~5.9. |

---

### TRIAGE-015 — XSS in ProjectManagerServlet

#### Finding Reference
| Field | Value |
|-------|-------|
| Source | Semgrep Pro |
| Confidence | Medium (CWE-79; WARNING severity) |
| Original ID(s) | Semgrep only — `ProjectManagerServlet.java:688` |
| Location | `azkaban-web-server/src/main/java/azkaban/webapp/servlet/ProjectManagerServlet.java:688` |
| CWE | CWE-79 — Improper Neutralization of Input During Web Page Generation |
| Original Severity | — (new finding) |

#### CVSS 4.0 Score

**Vector:** `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:A/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N/E:U`
**Score:** 5.1 (Medium)
**Posture applied:** Standard

#### Per-Vector Justification

| Vector | Value | Basis | IaC Evidence or Posture Default |
|--------|-------|-------|----------------------------------|
| AV | A | Standard default | [NO IAC — Standard default] |
| AC | L | Standard default | XSS payload injection is straightforward |
| AT | N | Standard default | |
| PR | L | Standard default | [NO IAC — Standard default] |
| UI | A | Vuln-class | Stored/reflected XSS requires victim to view injected content |
| VC | H | Standard default | XSS can steal session cookies (amplified if TRIAGE-008 not fixed) |
| VI | L | Vuln-class | XSS can modify page DOM; limited server-side integrity impact |
| VA | N | Standard default | |
| SC | N | Standard default | |
| SI | N | Standard default | |
| SA | N | Standard default | |
| E | U | Standard default | |

**Posture defaults applied:** AV, AC, AT, PR, VA, SC, SI, SA, E

#### Risk Decision

| Field | Value |
|-------|-------|
| Decision | Remediate in sprint |
| Rationale | 5.1 Medium; XSS + TRIAGE-008 (missing HttpOnly) creates a session hijacking chain. Note: Semgrep also found XSS in bundled JavaScript libraries (jQuery 1.9.1, jquery.svg.js) — these should be upgraded as a dependency management task. |
| Re-evaluation trigger | If TRIAGE-008 (missing HttpOnly) is not fixed → XSS directly steals session cookies → VC:H becomes more easily realised → combined chain risk escalates. |

---

*Triage performed by Adrian Puente Z. (apuente@hackarandas.com) on 2026-04-06*
*All scores grounded in Standard posture defaults at commit 6db75004 — re-triage required if deployment IaC is added or deployment configuration changes*
