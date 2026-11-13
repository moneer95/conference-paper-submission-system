# Test and security assurance report

DACS3203, Fall 2026. ConfTrack.

Moneer Skaik, 60314058, and Khalil Zakout, 60314057.

Results below are from this machine on 9 November 2026. `mvn test` reported 14 tests, 0 failures, 0 errors.

## Functional tests

| Requirement | Test | Result |
| --- | --- | --- |
| FR-01 register, and a common password is refused | `T8_lockoutAfterThreshold` registers `new.author@conftrack.test` after rejecting `password1234` | Pass, 0.478 s |
| FR-02 sign in | every flow test signs in; the chair uses a live TOTP code | Pass |
| FR-03 submit | `T3_ownPaperRefusedAndFR_submitReviewDecision` | Pass, 1.663 s |
| FR-04 update refused after a decision | the same test, last line of the walkthrough | Pass |
| FR-05 assign | the same test assigns Rami and Noor | Pass |
| FR-06 review | Rami and Noor each submit one review | Pass |
| FR-07 decision | the chair records ACCEPT | Pass |
| FR-08 letter | the letter contains ACCEPT and does not contain Rami or Noor | Pass |
| FR-09 reviewer list | empty before assignment; after assignment the text has no author name | Pass |
| FR-10 chair list and unlock | `T8` unlocks the locked account; `DecisionService.list` is what the chair window calls | Pass |

The walkthrough command printed:

```
PASS submit paper 5ab1f2c7-fd35-4b4f-ac74-a2909c2c3ba6
PASS reviewer list is empty before assignment
PASS author-reviewer submitted 3f83a650-62ce-410c-bf5b-8c244ae19b52
PASS author-reviewer is refused on their own paper -> A reviewer cannot be an author of that paper.
PASS chair assigned two reviewers
PASS reviewer view has no author name
PASS reviewer submitted a review
PASS second review submitted
PASS chair recorded ACCEPT
PASS review locks after the decision -> Reviews are locked after the decision.
PASS letter has the decision and no reviewer name
PASS author comments are labelled Reviewer N
PASS update after the decision -> This paper can no longer be changed.
PASS walkthrough finished
```

## GUI

The window was started with `mvn -q -DskipTests exec:java` on a display. The sign-in form shows the conference name, email, password, the chair authenticator field, Sign in, and Create an account.

![Sign-in window](evidence/gui-login.png)

The buttons call `AccountService`, `PaperService`, `ReviewService`, and `DecisionService`. The submit, review, and decision path was exercised by the walkthrough, which calls those same methods. A second click-through would not use a different server.

## Security tests

| ID | Test method | What it checks | Result |
| --- | --- | --- | --- |
| T1, T2 | `T1_reviewerViewOmitsAuthorAndT2_letterOmitsReviewer` | Reviewer text has no author. Letter and comment label have no reviewer | Pass, 0.486 s |
| T3 | `T3_ownPaperRefusedAndFR_submitReviewDecision` | Noor cannot be assigned to Noor's paper | Pass |
| T4, T6, T12 | `T4_deadlineAndT6_filenameAndT12_pdf` | Shell-like file name, a non-PDF, an author name inside the PDF, and a deadline moved backwards with the superuser | Pass, 0.309 s |
| T5 | `T5_sqlInTitleDoesNotDropTheTable` | Title `'; DROP TABLE paper; --` is stored as a title. The email `' OR '1'='1` is rejected as an email | Pass, 0.285 s |
| T7 | `T7_unauthorizedDecisionAndReauth` | Lin cannot update Ada's paper. A chair with TOTP turned off cannot assign. A wrong password cannot decide | Pass, 0.477 s |
| T8 | `T8_lockoutAfterThreshold` | `password1234` is rejected. After `LOCKOUT_THRESHOLD` failures the right password fails, then the chair unlocks it | Pass |
| T9 | `T9_ciphertextHidesPlaintext` | Email and title ciphertext do not contain the plaintext | Pass, 0.320 s |
| T10 | `T10_auditTamperDetected` | App role DELETE and UPDATE on `audit_log`, and UPDATE of `review.score`, return SQLState 42501. A superuser edit makes `verify` return false | Pass, 0.354 s |
| T11 | `T11_idleSessionEnds` | `last_seen` moved 11 minutes back ends the session. A password change revokes it too | Pass, 0.381 s |
| AC-01 | `PolicyTest.denylistHasAtLeastThreeThousandEntries` | More than 3000 entries. `password1234` and `123456789012` are rejected. The demo password is accepted | Pass |
| SR-03 | `TotpTest.rfc6238Sha1Vector` | Time 59 seconds produces 287082 | Pass |
| SR-19 | `ArchitectureTest.mainSourcesStayOffTheShellAndOffStatement` | `src/main` has no `ProcessBuilder`, `Runtime.getRuntime`, `createStatement`, `ScriptEngine`, or SQL built with `+` | Pass |

Negative tests included above: a service call without permission (T7), a second review after the decision (T3 walkthrough), and an edited audit row (T10).

## SAST

SpotBugs 4.8.6 with FindSecBugs 1.13.0, effort Max. The report in `report/evidence/spotbugsXml.xml` has 30 findings, all priority 2, and no priority 1 (High) finding. They are `EI_EXPOSE_REP` and `EI_EXPOSE_REP2`.

Triage: they say a record returns its array. The arrays are ciphertext, salts, and session tokens inside the process. Cloning them on every read would not add a trust boundary. They are not FindSecBugs injection findings. Left as accepted, not High.

Two High findings from the first scan were fixed before this count: `Totp.randomSecret` now uses one `SecureRandom` field, and the walkthrough writer names UTF-8. `DecisionService` no longer builds the letter with `String.formatted`, which was both a SpotBugs format warning and a bug if a title contained `%`.

Semgrep was not available as a package on this machine, and a full ruleset download was not completed in time to quote a second scanner. SpotBugs with FindSecBugs is the scan this report relies on. SonarQube was not used.

## Dependencies and secrets

Dependency versions in `app/pom.xml` are PostgreSQL JDBC 42.7.12, Bouncy Castle 1.85, SLF4J 2.0.16, Logback 1.5.34, and JUnit 5.11.4.

OWASP Dependency-Check 12.1.1 was run on 9 November 2026 and again on 13 November 2026 after the dependency bumps. The NVD API returned HTTP 524 both times, so that tool produced no CVE list. The log is in `report/evidence/dependency-check-nvd.txt`. The verdict below is from OSV-Scanner 2.2.3 on 13 November 2026.

The first scan, of postgresql 42.7.5, bcprov-jdk18on 1.79, and logback 1.5.16, found 12 vulnerabilities in 3 packages. Every one is listed in `report/evidence/osv-summary.txt`:

| CVE | Package | CVSS | Fixed in |
| --- | --- | --- | --- |
| CVE-2025-11226 | logback-core 1.5.16 | 5.9 | 1.5.19 |
| CVE-2026-10532 | logback-core 1.5.16 | 2.9 | 1.5.34 |
| CVE-2026-9828 | logback-core 1.5.16 | 1.2 | 1.5.33 |
| CVE-2026-1225 | logback-core 1.5.16 | 1.8 | 1.5.25 |
| CVE-2025-14813 | bcprov-jdk18on 1.79 | 9.3 | 1.80.2 |
| CVE-2026-8763 | bcprov-jdk18on 1.79 | 9.3 | 1.85 |
| CVE-2026-0636 | bcprov-jdk18on 1.79 | 6.5 | 1.80.2 |
| CVE-2026-5598 | bcprov-jdk18on 1.79 | 8.9 | 1.80.2 |
| CVE-2026-13506 | bcprov-jdk18on 1.79 | 8.7 | 1.85 |
| CVE-2026-42198 | postgresql 42.7.5 | 7.5 | 42.7.11 |
| CVE-2025-49146 | postgresql 42.7.5 | 8.2 | 42.7.7 |
| CVE-2026-54291 | postgresql 42.7.5 | 8.2 | 42.7.12 |

The pom was moved to the highest fixed version of each of those three libraries. The second OSV-Scanner run on that pom reported no issues. `mvn test` after that change passed: 14 tests, 0 failures.

Gitleaks 8.24.2 scanned the git history (`--log-opts=--all`). The scan of the code commits reported no leaks. The database password, the keystore password, the keystore file, and `chair-totp.txt` are gitignored. The demo password `lantern-harbour-maple` is in `Seed` and in the README on purpose. It is a classroom password, not a database credential. The scan output is `report/evidence/gitleaks.txt`.

## Dynamic testing

OWASP ZAP is not run. The brief asks for ZAP on the optional client-server track. This submission is the Swing desktop track.

## Threat register after the tests

| ID | Status |
| --- | --- |
| T1, T2, T3, T4, T5, T6, T7, T8, T9, T11, T12 | Mitigated. The test named in the SDD passed |
| T10 | Mitigated for `conftrack_app`. Accepted where a superuser also has the keystore file. Owners: both students |

## Cross-group review

Not done. The brief asks another group to review the code. This report does not invent that review. Paste their comments here after the lab, and answer them in a commit.

Partner notes from reading this repository are in `report/contributions.md`.
