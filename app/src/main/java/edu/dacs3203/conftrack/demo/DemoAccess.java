package edu.dacs3203.conftrack.demo;

import edu.dacs3203.conftrack.AppContext;
import edu.dacs3203.conftrack.crypto.Digests;
import edu.dacs3203.conftrack.crypto.Totp;
import edu.dacs3203.conftrack.db.Tx;
import edu.dacs3203.conftrack.error.AppException;
import edu.dacs3203.conftrack.setup.Seed;
import java.time.Instant;

/** Local demo helper. It uses the same keystore the app already has; it does not skip login. */
public final class DemoAccess {
    private DemoAccess() {
    }

    public static String currentChairCode(AppContext app) {
        return Tx.in(app.database(), connection -> {
            var row = app.users().findById(connection, Seed.CHAIR_ID).orElseThrow(AppException::unavailable);
            byte[] secret = app.users().decryptTotp(row);
            try {
                return Totp.currentCode(secret, Instant.now());
            } finally {
                Digests.wipe(secret);
            }
        });
    }

    public static String chairUri(AppContext app) {
        return Tx.in(app.database(), connection -> {
            var row = app.users().findById(connection, Seed.CHAIR_ID).orElseThrow(AppException::unavailable);
            byte[] secret = app.users().decryptTotp(row);
            try {
                return Totp.otpauthUri(Seed.CHAIR_EMAIL, secret);
            } finally {
                Digests.wipe(secret);
            }
        });
    }
}
