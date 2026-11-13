# ConfTrack

DACS3203, Fall 2026. Moneer Skaik, 60314058, and Khalil Zakout, 60314057.

ConfTrack is a desktop application for one conference. An author submits a PDF. The chair assigns reviewers. Reviewers score the paper without seeing the authors. The chair records ACCEPT or REJECT. The author reads a letter that does not name the reviewers.

## What you need

Java 21, Maven, and PostgreSQL 16. The application connects as `conftrack_app` over `127.0.0.1`, not as a superuser. Setup uses `sudo -n -u postgres`.

## Create the database and the accounts

From `app/`:

```bash
bash scripts/setup.sh
```

The script drops and recreates the `conftrack` database and the `conftrack_app` role, applies `sql/02-schema.sql`, writes `secrets/local.properties` (mode 600), creates `secrets/conftrack.p12`, and loads the demo people. It does not print the database password. A template without secrets is `secrets/local.properties.example`.

Demo password for every seeded account: `lantern-harbour-maple`

| Person | Email | Roles |
| --- | --- | --- |
| Samira Rahman | chair@conftrack.test | Chair, authenticator already confirmed |
| Ada Mansour | ada.author@conftrack.test | Author |
| Lin Haddad | lin.author@conftrack.test | Author |
| Rami Nasser | rami.reviewer@conftrack.test | Reviewer |
| Noor Saleh | noor.reviewer@conftrack.test | Author and reviewer |

The chair code changes every 30 seconds:

```bash
mvn -q -DskipTests exec:java -Dexec.args=totp
```

The same URI is in `secrets/chair-totp.txt`. Add it to any authenticator app that supports `otpauth://`.

## Run

```bash
mvn -q -DskipTests exec:java
```

That opens the window. `gui` is the default. The other commands are `walkthrough`, `totp`, `init`, and `seed`.

## Five-minute demo

1. Sign in as Ada. Submit a PDF on the Security track. Co-author: `lin.author@conftrack.test`. The file must be a real PDF and must not contain Ada, Mansour, Lin, or Haddad.
2. Sign in as the chair with the current authenticator code. Assigning Noor to a paper Noor wrote is refused. Assign `rami.reviewer@conftrack.test` and `noor.reviewer@conftrack.test` to Ada's paper. The chair enters the password and the code again.
3. Sign in as Rami. The list shows the title and not the authors. Submit a score and a comment that does not contain Rami's name.
4. Sign in as the chair and record ACCEPT. Rami cannot submit a second review. Ada's letter says ACCEPT and does not name Rami or Noor.

The same path, without clicking, is:

```bash
mvn -q -DskipTests exec:java -Dexec.args=walkthrough
```

## Tests

```bash
mvn test
```

The test reset uses `sudo -n -u postgres` because `conftrack_app` cannot truncate tables.

## Documents

The requirements, the design and threat model, the test report, and the contribution statements are in `report/`. `what-we-did.md` is the interview notes for this submission.
