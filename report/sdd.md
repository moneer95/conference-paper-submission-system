# ConfTrack software design document

DACS3203, Fall 2026

Moneer Skaik and Khalil Zaqout

## 1. Architecture

The desktop process has three layers. The Swing window calls services. Services call `Authorizer` and then DAOs. DAOs are the only classes that send SQL. Hiding a button is not the control: `ReviewService.submit` calls `authorizer.require(session, Permission.SUBMIT_REVIEW)` before it reads the paper.

Trust boundaries are the person, the ConfTrack process, and PostgreSQL. The keystore file sits in the process boundary and is not a table.

![Layers](diagrams/architecture.png)

![Classes](diagrams/classes.png)

| Module | Responsibility |
| --- | --- |
| `ui.MainWindow` | Forms and lists. It does not decide whether a call is allowed |
| `service` | One class per job: accounts, papers, reviews, decisions |
| `authz.Authorizer` | Loads the session, checks the role, checks chair MFA, writes a denial |
| `dao` | Parameterized SQL and encryption of one table's fields |
| `crypto` | Argon2id, TOTP, AES-GCM, HMAC |
| `validation` | Allow-lists. No database calls |

## 2. Data model

![ER](diagrams/er.png)

`conference` is one row, id = 1. `paper.status` is SUBMITTED, UNDER_REVIEW, or DECIDED. `review` is unique on `(paper_id, reviewer_id)`. `audit_log.id` is an identity column. Session primary key is the SHA-256 of the token, not the token.

### Database accounts

| Account | How it is used | Privileges |
| --- | --- | --- |
| `postgres` | `scripts/setup.sh` and the test reset only | Superuser. The application never uses this role |
| `conftrack_app` | Every GUI and service connection | The grants in `app/sql/02-schema.sql` |

`conftrack_app` can SELECT and INSERT the working tables. It can UPDATE only the columns a feature needs: lockout fields and the password hash on `app_user`, content and decision columns on `paper`, `locked` on `review`, and `last_seen`, `revoked`, `mfa_verified` on `session_record`. It cannot DELETE any row. It cannot UPDATE `audit_log`. It cannot UPDATE `conference`, so it cannot move the deadline. The database owner is `postgres`, not `conftrack_app`, because an owner would bypass these grants.

`SELECT ... FOR SHARE` on `conference` was tried and PostgreSQL refused it, because a share lock requires UPDATE. The role does not have UPDATE on that table, so the deadline is read with a plain `SELECT` of `clock_timestamp()` inside the same transaction as the insert. The paper update statement checks the deadline again in SQL.

## 3. Secure design principles

| Principle | Decision in this design |
| --- | --- |
| Least privilege | `conftrack_app` has no DELETE and no UPDATE on the audit log or on review text |
| Defence in depth | The service refuses a conflict, and the reviewer query does not select author names even if the service check were skipped |
| Fail-safe defaults | `RolePermissions.allows` returns false unless the permission is listed. A database error becomes `AppException.unavailable` and the transaction rolls back |
| Complete mediation | `Authorizer.require` runs at the start of every service method, including a second call in the same session |
| Separation of duties | An author submits. A reviewer scores. The chair assigns and decides, and must sign in again for those two writes. A chair cannot disable their own account |
| Economy of mechanism | One authorizer, one password hasher, one AES-GCM helper. Registration cannot create a chair |

## 4. Cryptography and keys

| Use | Algorithm | Where the key lives |
| --- | --- | --- |
| Passwords | Argon2id, 16-byte salt, 32-byte tag, 19 MiB, 2 iterations, parallelism 1 | Salt and hash columns. No pepper in source |
| Chair MFA | RFC 6238 TOTP, HMAC-SHA1, 30s, 6 digits, plus or minus one step | 20-byte secret encrypted with AES-GCM, AAD `user-totp:<uuid>` |
| Field encryption | AES-256-GCM, 12-byte random IV, 128-bit tag, version byte 0x01 | PKCS12 alias `conftrack-aes` in `secrets/conftrack.p12` |
| Email lookup and audit MAC | HMAC-SHA256 | PKCS12 alias `conftrack-hmac`. The stored entry is an AES key; the code uses its encoded bytes as an HMAC key so the file stays a standard PKCS12 secret-key entry |
| Session | 32 random bytes, SHA-256 in the database | The raw token stays in the `Session` object only |

AAD is `field:uuid`, so ciphertext copied from one paper into another row does not decrypt. Email lookup uses the HMAC of `email:` plus the address, so the table can be searched without storing the email in clear text.

Rotation: `scripts/setup.sh` creates a new keystore only when the file is absent. Replacing the file makes old ciphertext unreadable. That is the rotation procedure for a course database: take a backup, create a new keystore, and re-encrypt. There is no second key slot. Leaving a hard-coded fallback key would be worse.

## 5. Logging

`AuditDao.append` writes: previous MAC, row MAC, database time, the same time as text, actor id, event type, outcome, target type, target id, and a detail of at most 400 characters. Detail is a reason code (`password`, `conflict`, `deadline`), not a password, a TOTP code, or a PDF.

Events include REGISTER, LOGIN_SUCCESS, LOGIN_FAILURE, REAUTH_FAILURE, PERMISSION_DENIED, SESSION_EXPIRED, PAPER_SUBMITTED, PAPER_UPDATED, REVIEWERS_ASSIGNED, REVIEW_SUBMITTED, DECISION_RECORDED, LETTER_READ, PASSWORD_CHANGED, TOTP_ENROLL_STARTED, TOTP_CONFIRMED, ACCOUNT_UNLOCKED, ACCOUNT_DISABLED, LOGOUT, AUDIT_VERIFIED.

The MAC is HMAC-SHA256 over length-prefixed fields, including `at_text` so a timestamp round-trip cannot break verification. `pg_advisory_xact_lock(32032026)` keeps the chain ordered inside a transaction. The application role cannot UPDATE the log. A superuser who also has the keystore file can recompute a MAC. That residual is stated in T10. A superuser without the keystore cannot produce a valid MAC.

Denied actions that must remain recorded return the error after the transaction commits. Throwing inside `Tx.in` would roll the audit row back. That is why login failure returns null and the caller throws afterwards.

## 6. Threat model

### 6.1 Scope

ConfTrack on one desktop, one PostgreSQL database, and the keystore file on that machine. Out of scope: a stolen laptop disk that is imaged after the keystore password is also stolen, and a person who is both the database superuser and the holder of the keystore.

### 6.2 Diagram

![DFD](diagrams/dfd.png)

### 6.3 STRIDE per element

| Element | S | T | R | I | D | E |
| --- | --- | --- | --- | --- | --- | --- |
| E1 Person | Someone else uses a found password (T8) | | | | | |
| P1 GUI | | | | Author names painted by mistake (T1) | | A hidden button is not a control (T7) |
| P2 Services | Fake chair sign-in (T8, SR-03) | Late submit if the JVM clock is used (T4) | Chair denies a decision; the audit row remains (T10) | Reviewer learns authors (T1) | Lockout is temporary so it is not a lasting denial | Reviewer assigned to their own paper (T3) |
| P3 DAOs | SQL in a title (T5) | | | Query joins `paper_author` for a reviewer (T1) | | |
| DS1 PostgreSQL | | Audit row edited (T10) | | Ciphertext stolen (T9) | | App role used as superuser (SR-09) |
| DS2 Keystore | | | | Key file copied (T9) | | |
| DF1 input | | Command in a file name (T6) | | Identity in the PDF (T1, T12) | | |
| DF4 SQL | `' OR '1'='1` (T5) | | | | | |

### 6.4 DREAD

Scores are High = 3, Medium = 2, Low = 1. Total 5 to 15. High means 10 or above.

| ID | Threat | D | R | E | A | Dmg | Total | CWE |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | Reviewer sees an author name | 2 | 2 | 2 | 2 | 3 | 11 | CWE-200 |
| T2 | Author sees a reviewer name | 2 | 2 | 2 | 2 | 3 | 11 | CWE-200 |
| T3 | Reviewer is assigned their own paper | 3 | 2 | 2 | 3 | 2 | 12 | CWE-284 |
| T4 | Paper accepted after the deadline | 2 | 1 | 3 | 2 | 2 | 10 | CWE-841 |
| T5 | SQL injection in a title or email | 3 | 3 | 2 | 3 | 2 | 13 | CWE-89 |
| T6 | Command injection through a file name | 3 | 1 | 2 | 3 | 1 | 10 | CWE-78 |
| T7 | Reviewer or author records a decision | 3 | 2 | 2 | 3 | 2 | 12 | CWE-285 |
| T8 | Guessed or common password, or stolen session | 3 | 2 | 3 | 2 | 2 | 12 | CWE-521, CWE-916 |
| T9 | Database backup read without the key | 3 | 2 | 2 | 2 | 2 | 11 | CWE-311 |
| T10 | Audit row changed | 2 | 2 | 1 | 2 | 3 | 10 | CWE-353 |
| T11 | Idle session reused | 2 | 2 | 2 | 2 | 2 | 10 | CWE-613 |
| T12 | Upload that is not a PDF, or a PDF that names the author | 2 | 2 | 2 | 2 | 2 | 10 | CWE-434 |

### 6.5 Threat records

**T1.** A reviewer download or list includes the author. Countermeasure: `PaperDao.listForReviewer` joins `assignment` only and decrypts title and abstract. `Views.ReviewerPaper` has no author field. The original file name is not given to the reviewer; the save dialog uses `submission.pdf`. Owner: Moneer. Test: `T1_reviewerViewOmitsAuthorAndT2_letterOmitsReviewer`. SR-14.

**T2.** A letter or comment names the reviewer. Countermeasure: `ReviewDao.commentsForAuthor` selects id, score, and comment. Labels are Reviewer 1, Reviewer 2, in submit order. `DecisionService.decide` builds the letter from the paper id, title, track, and decision. Owner: Khalil. Same test. SR-14, SR-20.

**T3.** The chair assigns an author. Countermeasure: `DecisionService.assign` loads each reviewer, requires the REVIEWER role, and calls `papers.isAuthor` before any insert. A failure in the list inserts nothing. Owner: Khalil. Test: `T3_ownPaperRefusedAndFR_submitReviewDecision`. SR-15. This is the project's "reviewing your own paper" threat.

**T4.** A laptop clock set backwards accepts a late PDF. Countermeasure: `PaperDao` reads `clock_timestamp()` and the update statement repeats the comparison. Owner: Moneer. Test: `T4_deadlineAndT6_filenameAndT12_pdf`, which moves the deadline with the superuser and expects a refusal. SR-16.

**T5.** A title of `'; DROP TABLE paper; --` or an email of `' OR '1'='1` changes the query. Countermeasure: placeholders, and the email allow-list rejects the quote form before a query. Owner: Moneer. Test: `T5_sqlInTitleDoesNotDropTheTable`. SR-07.

**T6.** The file name is passed to a shell. Countermeasure: `Inputs.pdfFileName` rejects `;`, `/`, and `\`. `src/main` has no `ProcessBuilder`. The name is encrypted and is not a filesystem path. Owner: Moneer. Test: `ArchitectureTest` and `T4_...`. SR-19.

**T7.** A reviewer calls `decide`. Countermeasure: `RolePermissions` does not give RECORD_DECISION to a reviewer, and `Authorizer` writes PERMISSION_DENIED. Assign and decide also call `reauthenticate`. Owner: Khalil. Test: `T7_unauthorizedDecisionAndReauth`. SR-04, SR-05.

**T8.** A common password or a missing second factor. Countermeasure: Argon2id, the denylist, lockout, and chair TOTP. An unknown email still runs Argon2 so the response time is not a user list. Owner: Khalil. Tests: `TotpTest`, `PolicyTest`, `T8_lockoutAfterThreshold`. SR-01, SR-02, SR-03.

**T9.** A copy of the database is read. Countermeasure: AES-GCM with the key outside the database. Owner: Moneer. Test: `T9_ciphertextHidesPlaintext`. SR-10.

**T10.** An audit detail is edited. Countermeasure: HMAC chain, and the app role has no UPDATE on `audit_log`. Owner: Khalil. Test: `T10_auditTamperDetected` expects SQLState 42501 for the app role, then a superuser edit, then `verify` returning false. SR-09, SR-11. Residual, accepted by both students: a person who is the database superuser and who also has the keystore can rebuild the chain.

**T11.** A session left signed in. Countermeasure: `SessionDao.touch` requires `last_seen` within 10 minutes of `clock_timestamp()`. Owner: Khalil. Test: `T11_idleSessionEnds`. SR-06.

**T12.** A renamed text file or an 8 MB-plus file, or a PDF that contains the author email. Countermeasure: size, magic bytes, trailer, and the identity scan in UTF-8, UTF-16LE, and UTF-16BE. Owner: Moneer. Test: `T4_deadlineAndT6_filenameAndT12_pdf`. SR-17.

### 6.6 Register

| ID | Status | Notes |
| --- | --- | --- |
| T1–T9, T11, T12 | Mitigated | Countermeasures in section 6.5; executable tests follow in later commits |
| T10 | Mitigated for the application role. Accepted for a superuser who also holds the keystore | Owner: both students |

The three threats named in the project brief are T1 (de-anonymization), T4 (late submission), and T3 (reviewing your own paper). T2 is the other direction of de-anonymization.

## 7. Double-blind rule

The chair sees author names. Reviewers do not. Authors see "Reviewer N". Co-authors must already have accounts so the conflict check has an id to compare. A reviewer comment that contains that reviewer's own name or email is rejected, because the author will read the comment.
