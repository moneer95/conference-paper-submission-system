# Contribution statements

DACS3203, Fall 2026. ConfTrack.

Moneer Skaik, 60314058, and Khalil Zakout, 60314057.

The split below matches the files in this repository. Each person should be able to open the other person's files and explain them.

## Moneer Skaik, 60314058

- The schema and the grants in `app/sql/02-schema.sql` (SR-09).
- `PaperDao` and `ReviewDao`, including the reviewer query that never selects an author, and the author query that never selects `reviewer_id` (SR-14, T1, T2).
- `PaperService` submit and update, the deadline read, and the PDF and identity checks (SR-16, SR-17, T4, T12).
- `Inputs.pdfFileName` and the rule that a bad name is rejected rather than cleaned (SR-19, T6).
- The Swing paper screens in `MainWindow` and the submit path in `Walkthrough`.

## Khalil Zakout, 60314057

- `PasswordHasher`, `PasswordPolicy`, and the denylist (SR-01, T8).
- `Totp` and the chair sign-in and enrol path in `AccountService` (SR-03).
- `Authorizer`, `RolePermissions`, and session idle timeout (SR-04, SR-06, T7, T11).
- `AuditDao` HMAC chain and the commit-then-throw rule for failures (SR-11, T10).
- `DecisionService` assign and decide, including the second password prompt and the conflict check (SR-05, SR-15, T3).
- The JUnit tests named `T7`, `T8`, `T10`, and `T11`, and `TotpTest`.

## Partner review notes

These are notes from reading each other's code in this repository. They are not a substitute for the cross-group review, which has to be done with another group in the lab.

- A `FOR SHARE` lock on `conference` needs UPDATE, and this role must not have UPDATE on the deadline. The read is a plain `SELECT` of `clock_timestamp()` in the same transaction. Khalil asked for that to be written in the design document. It is in the SDD.
- Throwing `AppException` inside `Tx.in` rolls the transaction back, so a login failure was losing its counter. The failure methods now return and the caller throws after commit.
- The decision letter used to be `String.formatted`. A title containing `%` would throw. It is now concatenated. The walkthrough title contains `100%`.
- The session grant omitted `mfa_verified` on the first draft. The schema now allows that column to be updated, and no others.

## Cross-group review

Not done. The brief asks for a review by another group. Inventing that group's name or comments would be false. The section in the test report is the place to paste their comments after the lab.

## Peer evaluation

The confidential peer evaluation is a form each student fills in for the instructor. It is not included here.

## GitHub

The brief requires a private repository, with the partner and the instructor invited, and it forbids a public repository. The repository is https://github.com/moneer95/conference-paper-submission-system. The keystore, the database password, and `chair-totp.txt` stay gitignored. The classroom demo password is in `Seed` and the README because the demo cannot be run without it. It is not a database credential.
