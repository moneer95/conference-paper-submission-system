# ConfTrack requirements

DACS3203, Fall 2026

Moneer Skaik and Khalil Zaqout

Student IDs: left blank. The brief does not ask for them on the cover.

Project: Conference Paper Submission System. Product name: ConfTrack. Conference: DACS Secure Systems 2026. Submission deadline stored in the database: 15 December 2026, 23:59 Asia/Qatar.

Stack chosen from the allowed list: Java 21, Maven, Swing, PostgreSQL through JDBC `PreparedStatement`, JDK JCA/JCE, Bouncy Castle Argon2id, SLF4J and Logback, JUnit 5. This is the desktop track. The optional client-server track is not used, so OWASP ZAP does not apply.

## Functional requirements

| ID | Requirement |
| --- | --- |
| FR-01 | A person can register as an author or a reviewer with a name, an email, and a password. |
| FR-02 | A registered person can sign in and sign out. The chair also enters a current authenticator code. |
| FR-03 | An author can submit one PDF on a track, with a title, an abstract, and up to six co-authors who already have author accounts. |
| FR-04 | An author can replace the title, abstract, and PDF of their own paper before the deadline and before a decision. |
| FR-05 | The chair can assign one to four reviewers to a paper that is not yet decided. |
| FR-06 | An assigned reviewer can submit one score from 1 to 5 and one comment. |
| FR-07 | The chair can record ACCEPT or REJECT once. |
| FR-08 | An author can read the decision letter and the review comments after the decision. |
| FR-09 | A reviewer sees only the papers assigned to them. |
| FR-10 | The chair can see every paper, including author names, so conflicts can be checked. The chair can unlock a locked account. |

## Use case cards

Each card is specific, states who can tell that it finished, and names the abuse case where the data is confidential. Security use cases are the controls, not extra features.

### UC-01 Register (FR-01)

Actor: a new author or reviewer. Trigger: Create an account. Precondition: the email is not already registered. Flow: the person enters a name, an email, a password of 12 to 128 characters, and the role AUTHOR or REVIEWER. Postcondition: one `app_user` row and one `user_role` row exist, and the password is stored only as an Argon2id hash. Confidential data: the password. AC-01: the person chooses `password1234` or another listed common password. SUC-01: `PasswordPolicy` rejects the denylist and short passwords before any hash is stored (SR-01).

### UC-02 Sign in (FR-02)

Actor: any account. Flow: email and password. The chair also enters a 6-digit TOTP code. Postcondition: a new 32-byte session token is stored only as SHA-256, and the previous failure count is cleared. AC-02: repeated wrong passwords. SUC-02: after 5 failures the account is locked for 15 minutes using the database clock, and the screen always says "Email or password is incorrect." (SR-02, SR-12). AC-03: someone sits down at an unlocked screen. SUC-03: a session idle for more than 10 minutes is revoked on the next call (SR-06).

### UC-03 Submit a paper (FR-03)

Actor: author. Flow: track from the allow-list Security, Systems, Applications; title; abstract; PDF; optional co-author emails. Postcondition: a `paper` row in status SUBMITTED and one `paper_author` row per author. Confidential data: title, abstract, PDF, and author identity during review. AC-04: the PDF or the title contains an author name or email. SUC-04: `PdfCheck` rejects the upload (SR-14, SR-17). AC-05: the file name is `paper.pdf;rm` or a path. SUC-05: the name is rejected and never passed to a shell (SR-19). AC-06: the submit happens after the deadline. SUC-06: the deadline is compared with `clock_timestamp()` (SR-16).

### UC-04 Update a paper (FR-04)

Actor: an author of that paper. Flow: new title, abstract, and PDF. Postcondition: the same paper id has new ciphertext and a new `updated_at`. AC-07: another author, or the same author after the decision, writes over it. SUC-07: the update statement requires authorship, an open deadline, and a status other than DECIDED (SR-04, SR-18).

### UC-05 Assign reviewers (FR-05)

Actor: chair with a confirmed authenticator. Flow: the chair enters the password and a current TOTP code again, then one to four reviewer emails. Postcondition: `assignment` rows exist and the paper is UNDER_REVIEW. AC-08: the chair assigns an author of that paper. SUC-08: the service refuses when the reviewer id is in `paper_author` (SR-15). AC-09: a reviewer or an author calls assign. SUC-09: `Authorizer` denies ASSIGN_REVIEWERS (SR-04).

### UC-06 Submit a review (FR-06)

Actor: assigned reviewer. Flow: score 1 to 5 and a comment of 20 to 4000 characters. Postcondition: one `review` row. The reviewer cannot change it later. AC-10: the comment contains the reviewer's name or email. SUC-10: the comment is scanned with the same phrase list as a PDF (SR-14). AC-11: a second review is sent after the decision. SUC-11: the service refuses and the database allows the app to update only the `locked` column (SR-18).

### UC-07 Record a decision (FR-07)

Actor: chair. Flow: password and TOTP again, then ACCEPT or REJECT. Postcondition: the paper is DECIDED, reviews are locked, and one letter is stored. The letter states the paper id, title, track, and decision, and the sentence "This letter does not name the reviewers." AC-12: a reviewer records a decision, or the chair records a second one. SUC-12: only RECORD_DECISION is allowed, and `decide` updates a row only when the status is not already DECIDED (SR-04, SR-05, SR-18).

### UC-08 Read the letter and comments (FR-08, FR-09)

Actor: author of that paper. Flow: the author opens the letter and the comments. Postcondition: the author sees scores and comments labelled Reviewer 1, Reviewer 2, and so on. AC-13: the author learns who wrote a review, or a reviewer learns who wrote the paper. SUC-13: the reviewer query does not select author columns, and the author query does not select `reviewer_id` (SR-14).

### UC-09 Chair list (FR-10)

Actor: chair. The chair sees author names because conflict assignment cannot be done blind. A reviewer calling the same service method is denied.

### UC-10 Change password and enrol an authenticator

Actor: the signed-in person. Changing a password requires the current password and revokes every session. A chair who has not confirmed TOTP can only enrol, change password, or sign out.

## Data classification

| Class | Examples | Handling |
| --- | --- | --- |
| Public | Conference name, tracks, the fact that a deadline exists | Shown on the sign-in screen |
| Internal | Role names, paper status, scores after a decision | Shown only to a person the service allows |
| Confidential | PDF, title, abstract, reviews, letters, names and emails during review | AES-256-GCM. Reviewer screens omit author names. Author screens omit reviewer names |
| Restricted | Password hashes, TOTP secrets, session token hashes, HMAC key, AES key | Hashes and ciphertext in PostgreSQL. Keys only in `secrets/conftrack.p12`, which is not in Git |

Names and emails are personal data. Qatar Law No. 13 of 2016 on Personal Data Privacy Protection is the reason they are encrypted and not written into the audit detail. The audit stores an event name and a short reason such as `password` or `conflict`, never the password, the TOTP secret, or the PDF.

## Security requirements

| ID | Requirement | Test |
| --- | --- | --- |
| SR-01 | Passwords are Argon2id, version 1.3, 16-byte salt, 32-byte hash, 19 MiB, 2 iterations. The denylist has at least 3000 entries. There is no composition rule. The hash uses the password exactly as typed. | `PolicyTest`, `T8_lockoutAfterThreshold` |
| SR-02 | Five failures lock the account for 15 minutes on the database clock. A failure while already locked does not extend the lock. | `T8_lockoutAfterThreshold` |
| SR-03 | The chair signs in with TOTP, HMAC-SHA1, 30 seconds, 6 digits, RFC 6238, including the test vector 287082. | `TotpTest`, `T7_unauthorizedDecisionAndReauth` |
| SR-04 | Every service method calls `Authorizer`. An unknown permission is denied. | `T1_...`, `T7_...` |
| SR-05 | Assign and decide ask for the password and a current TOTP code again. | `T7_unauthorizedDecisionAndReauth` |
| SR-06 | A session idle for more than 10 minutes is revoked. | `T11_idleSessionEnds` |
| SR-07 | Every SQL statement in `src/main` is a `PreparedStatement`. | `ArchitectureTest`, `T5_sqlInTitleDoesNotDropTheTable` |
| SR-08 | Track, role, decision, score, email, name, title, abstract, comment, and file name are allow-listed or length-limited. | `PolicyTest` |
| SR-09 | The application connects as `conftrack_app`. That role cannot DELETE, cannot UPDATE the audit log, and cannot UPDATE a review score. | `T10_auditTamperDetected` |
| SR-10 | Confidential fields use AES-256-GCM. The key is a PKCS12 entry `conftrack-aes`. | `T9_ciphertextHidesPlaintext` |
| SR-11 | Each audit row stores an HMAC-SHA256 over the previous MAC and the row fields. | `T10_auditTamperDetected` |
| SR-12 | Users see a fixed sentence. SQL state is written only to the log. | login and database-error paths |
| SR-13 | A paper, its authors, and the audit row commit together. A denied assign writes nothing if a later reviewer in the same request is refused. | `DecisionService.assign` checks every reviewer before inserting |
| SR-14 | Reviewer DTOs have no author field. Author comment DTOs have no reviewer id. | `T1_reviewerViewOmitsAuthorAndT2_letterOmitsReviewer` |
| SR-15 | A reviewer who is an author of the paper is refused. | `T3_ownPaperRefusedAndFR_submitReviewDecision` |
| SR-16 | The deadline comparison uses `clock_timestamp()`, not the JVM clock. | `T4_deadlineAndT6_filenameAndT12_pdf` |
| SR-17 | A PDF must start with `%PDF-`, end with `%%EOF` in the last 2048 bytes, and be at most 8 MB. | `T4_deadlineAndT6_filenameAndT12_pdf` |
| SR-18 | After a decision, reviews lock and the paper cannot be updated. | walkthrough lines in `T3_...` |
| SR-19 | The application does not call a shell. A file name with `;` or a slash is rejected. | `ArchitectureTest`, `T4_...` |
| SR-20 | The letter body is built in `DecisionService` and does not include reviewer names. | `T1_...` |

## ASVS 5.0.0 mapping

Level 1 items this project implements. The client-server items are marked not applicable because this build is the Swing desktop track.

| ASVS | What ConfTrack does |
| --- | --- |
| V1.2.4 | `PreparedStatement` placeholders. `ArchitectureTest` rejects SQL built with `+` |
| V1.2.5 | No `ProcessBuilder` or `Runtime.exec` under `src/main` |
| V2.2.1, V2.2.2 | `Inputs` allow-lists in the service, which the GUI cannot bypass |
| V5.2.1, V5.2.2 | 8 MB cap and `%PDF-` magic bytes |
| V5.3.2 | File names cannot contain `/` or `\` and are not used as paths |
| V6.1.1, V6.3.1 | Temporary lockout, 15 minutes, and the chair can unlock. The message does not say which account exists |
| V6.2.1 | Minimum length 12, above the ASVS floor of 8 |
| V6.2.2, V6.2.3 | A password change requires the current password |
| V6.2.4 | `common-passwords.txt` has more than 3000 entries. `PasswordPolicy.load` refuses to start with fewer |
| V6.2.5 | No requirement for a symbol, a digit, or a capital letter |
| V6.2.8 | The denylist compares a lower-case copy. The hash uses the original characters |
| V7.2.3 | Session token is 32 bytes from `SecureRandom`. The database stores SHA-256 only |
| V7.2.4 | Sign-in always inserts a new session |
| V7.4.1, V7.4.2 | Sign-out, idle timeout, password change, and disable revoke sessions |
| V8.1.1, V8.2.1, V8.2.2, V8.3.1 | `Authorizer` plus a paper-author or assignment check on the row id |
| V11.3.1, V11.3.2 | AES-GCM, not ECB. A fresh 12-byte IV each time |
| V11.4.1, V11.4.2 | Passwords use Argon2id, not MD5 |
| V13.3.1 | Keystore password and database password are in `secrets/`, which Git ignores |
| V14.1.1 | The classification table above |
| V16.5.1 | `AppException` messages do not include SQL or key material |

Not applicable, with a reason: OAuth (V10) is not a login method here. HSTS and ZAP apply to the optional HTTPS server track, which this group did not take.

![Use cases](diagrams/usecases.png)
