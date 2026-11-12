# What we did

ConfTrack, DACS3203 Fall 2026. Moneer Skaik, 60314058, and Khalil Zakout, 60314057.

This note is for the interview. It describes only behaviour that is in the code under `docs/conference-submission/app`.

## What the program does

An author signs in and submits a PDF. The chair assigns reviewers and later records ACCEPT or REJECT. A reviewer sees the title, the abstract, and the PDF, and does not see the author. The author sees the letter and comments labelled Reviewer 1 and Reviewer 2. A review cannot be changed, and it cannot be added after the decision.

The conference row says the deadline is 15 December 2026, 23:59 +03. The check uses PostgreSQL `clock_timestamp()`, not the clock on the laptop.

## How it maps to the brief

The grading table's implementation cell is written as working features (10), security baseline (10), and project-specific features (10). The other point cells did not come out of the Pages file as digits, so this note follows the sentences that were extracted.

| Assessed item | Where it is |
| --- | --- |
| Functional, abuse, and security use cases, SMART, stable IDs | `report/requirements.md`, UC-01 to UC-10, AC and SUC on the same cards |
| Data classification and Qatar Law No. 13 of 2016 | requirements, classification table |
| ASVS 5.0 mapping | requirements, ASVS table. ZAP and HSTS are marked not applicable because this is the Swing track |
| Architecture, class diagram, ER diagram, database privileges | `report/sdd.md` and `report/diagrams/` |
| Six secure design principles, one decision each | SDD section 3 |
| Cryptography and logging | SDD sections 4 and 5 |
| DFD, STRIDE, DREAD, a record for every High threat, a register | SDD section 6. T1, T3, and T4 are the three threats named in the project paragraph |
| Working submit, review, and decision | `Walkthrough` and the GUI, which call the same services |
| Argon2id, denylist, lockout | `PasswordHasher`, `PasswordPolicy`, `UserDao.recordFailure` |
| Chair TOTP with `javax.crypto.Mac` | `Totp`, used by `AccountService.login` |
| Deny-by-default authorization, re-authentication, idle lock | `Authorizer`, `RolePermissions`, `SessionDao.touch` |
| PreparedStatement, allow-lists, least-privilege role | DAOs, `Inputs`, `sql/02-schema.sql` |
| AES-256-GCM, keystore outside Git and outside the database | `AesGcm`, `KeyRing`, `secrets/conftrack.p12` |
| Audit log without secrets, HMAC chain | `AuditDao` |
| Generic errors, transactions | `AppException`, `Tx` |
| Double-blind, no self-review, database deadline, PDF checks, reviews lock | `PaperDao.listForReviewer`, `ReviewDao.commentsForAuthor`, `DecisionService.assign`, `PaperDao.lockDeadline`, `PdfCheck`, `ReviewService` |
| A test per functional path and per High threat, named with the threat id | `ConfTrackFlowTest` |
| SAST | SpotBugs with FindSecBugs. See the test report |
| Cross-group review | Not done. Do not invent another group |

## What Moneer should say he did

Speak from the files, in this order if the examiner asks for your part.

1. The schema. `conftrack_app` can insert a paper and can update the content columns. It cannot delete. It cannot update `audit_log`. It cannot update a review score, only `locked`. The database owner is `postgres`, because an owner would ignore the grants.
2. The reviewer list. `PaperDao.listForReviewer` joins `assignment`. It decrypts the title and the abstract. It does not join `paper_author` and it does not select a name. `Views.ReviewerPaper` has no author field, so the window cannot show one by accident. The file the reviewer saves is named `submission.pdf`.
3. Submit. `PaperService.submit` asks `Authorizer` for `SUBMIT_PAPER`, then reads the deadline, then checks the title, the abstract, the file name, and the PDF for the authors' names and emails. The PDF must start with `%PDF-` and contain `%%EOF` in the last 2048 bytes, and it must be at most 8 MB. The ciphertext uses AES-GCM with AAD `paper-title:<id>`, so a blob moved to another row does not decrypt.
4. The file name. `paper.pdf;rm` and `../secret.pdf` are rejected. Nothing in `src/main` starts a process. The test `ArchitectureTest` reads the sources and fails if `ProcessBuilder` appears.

## What Khalil should say he did

1. Passwords. Argon2id, a new 16-byte salt every time, 19 MiB, 2 iterations. The denylist has more than 3000 entries. `password1234` is rejected. There is no rule that demands a symbol. The hash uses the characters the person typed. The denylist comparison uses a lower-case copy only.
2. Lockout. Five failures set `locked_until` to `clock_timestamp()` plus 15 minutes. The sixth attempt with the right password still fails. The message is always "Email or password is incorrect." The chair can unlock. An unknown email still runs Argon2, so the timing is not a list of users.
3. The chair's authenticator. HMAC-SHA1, 30 seconds, 6 digits, plus or minus one step. The RFC vector is time 59 seconds and code 287082. The secret in the database is AES-GCM. A chair who has not confirmed TOTP can only enrol, change password, or sign out.
4. Authorization. `RolePermissions` is a map. Anything not in the map is denied. Assign and decide call `reauthenticate` before the write. A session whose `last_seen` is older than 10 minutes is revoked.
5. The own-paper check. `DecisionService.assign` checks every reviewer first. If one of them is an author, it inserts nobody. The walkthrough submits as Noor, who is both an author and a reviewer, and the chair's attempt to assign Noor returns "A reviewer cannot be an author of that paper."
6. The audit chain. Each row's MAC covers the previous MAC and the fields, including the time as text. The app role cannot update the table. The test updates a row as `postgres` and `verify` returns false. A person who is both the superuser and the holder of the keystore can rebuild the chain. Say that. Do not claim the log is safe against that person.

## A question they are likely to ask, and a short answer

**Walk through one control.** Pick T3 if they ask for the project threat, or Argon2 if they ask for the baseline. For T3: the threat record is in the SDD, the requirement is SR-15, the code is the loop in `DecisionService.assign` that calls `papers.isAuthor` before `reviews.assign`, and the test is the walkthrough line in `T3_ownPaperRefusedAndFR_submitReviewDecision`.

**Change something and run the tests.** Open `SecurityPolicy.LOCKOUT_THRESHOLD`. It is 5. Change it to 3, run `mvn -Dtest=ConfTrackFlowTest#T8_lockoutAfterThreshold test`, and put it back. The test loops `LOCKOUT_THRESHOLD` times, so it follows the constant. The other live edit is `RolePermissions`: add `Permission.RECORD_DECISION` to the reviewer set and `T7_unauthorizedDecisionAndReauth` fails, because a reviewer would then be allowed to decide. Remove it again.

**Why is the deadline not locked with FOR SHARE?** PostgreSQL requires UPDATE for that lock. The application role must not be able to change the deadline, so the code reads `clock_timestamp()` in the same transaction as the insert, and the update statement checks the deadline again.

**Why does a failed login return null instead of throwing?** `Tx.in` rolls back when it sees `AppException`. The failure counter and the audit row have to commit. The method returns null, the transaction commits, and `login` then throws the message the user sees.

**Why is the letter built with concatenation?** `String.formatted` treats `%` in the title as a format code. The walkthrough title contains `100%`. The letter is title, track, decision, and one sentence that says it does not name the reviewers.

**Can the reviewer see the author if the window is changed?** No. The SQL for that list does not select the author. The window only has the fields the DAO returned.

**Student IDs.** Moneer Skaik is 60314058. Khalil Zakout is 60314057. The family name is Zakout.

**CVE scan.** It finished. OSV-Scanner 2.2.3 on 13 November 2026 found 12 vulnerabilities in the first pins (postgresql 42.7.5, Bouncy Castle 1.79, Logback 1.5.16). The pom now uses postgresql 42.7.12, Bouncy Castle 1.85, and Logback 1.5.34. A second run of the same scanner on that pom reported no issues. OWASP Dependency-Check 12.1.1 was run twice on 13 November 2026. Both runs stopped because the NVD API returned HTTP 524, so that tool never produced a CVE list. The log is `report/evidence/dependency-check-nvd.txt`. The OSV summary is `report/evidence/osv-summary.txt`.

**What is still open?** Another group has not reviewed this code yet. The private repository is https://github.com/moneer95/conference-paper-submission-system. The keystore and the database password stay out of git. The Pages file did not keep this project's difficulty tag. ZAP was not run because this is the desktop track, not the HTTPS server track. The students still invite the instructor if that invite is not already on the repository.
