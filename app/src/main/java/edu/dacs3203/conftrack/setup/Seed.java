package edu.dacs3203.conftrack.setup;

import edu.dacs3203.conftrack.AppContext;
import edu.dacs3203.conftrack.authz.Role;
import edu.dacs3203.conftrack.crypto.Digests;
import edu.dacs3203.conftrack.crypto.PasswordHasher;
import edu.dacs3203.conftrack.crypto.Totp;
import edu.dacs3203.conftrack.db.Tx;
import edu.dacs3203.conftrack.error.AppException;
import java.util.UUID;

/** Demo accounts. Database passwords and the keystore are not in this class. */
public final class Seed {
    public static final UUID CHAIR_ID = UUID.fromString("10000000-0000-4000-8000-000000000001");
    public static final UUID ADA_ID = UUID.fromString("10000000-0000-4000-8000-000000000002");
    public static final UUID LIN_ID = UUID.fromString("10000000-0000-4000-8000-000000000003");
    public static final UUID RAMI_ID = UUID.fromString("10000000-0000-4000-8000-000000000004");
    public static final UUID NOOR_ID = UUID.fromString("10000000-0000-4000-8000-000000000005");

    public static final String CHAIR_EMAIL = "chair@conftrack.test";
    public static final String ADA_EMAIL = "ada.author@conftrack.test";
    public static final String LIN_EMAIL = "lin.author@conftrack.test";
    public static final String RAMI_EMAIL = "rami.reviewer@conftrack.test";
    public static final String NOOR_EMAIL = "noor.reviewer@conftrack.test";
    public static final String DEMO_PASSWORD = "lantern-harbour-maple";

    private Seed() {
    }

    public static byte[] insertDemo(AppContext app) {
        char[] password = DEMO_PASSWORD.toCharArray();
        try {
            PasswordHasher hasher = new PasswordHasher();
            return Tx.in(app.database(), connection -> {
                if (app.users().findById(connection, CHAIR_ID).isPresent()) {
                    throw AppException.validation("Demo accounts are already loaded.");
                }
                add(app, connection, hasher, password, CHAIR_ID, CHAIR_EMAIL, "Samira Rahman", Role.CHAIR);
                add(app, connection, hasher, password, ADA_ID, ADA_EMAIL, "Ada Mansour", Role.AUTHOR);
                add(app, connection, hasher, password, LIN_ID, LIN_EMAIL, "Lin Haddad", Role.AUTHOR);
                add(app, connection, hasher, password, RAMI_ID, RAMI_EMAIL, "Rami Nasser", Role.REVIEWER);
                add(app, connection, hasher, password, NOOR_ID, NOOR_EMAIL, "Noor Saleh", Role.AUTHOR);
                app.users().insertRole(connection, NOOR_ID, Role.REVIEWER);
                byte[] totp = Totp.randomSecret();
                app.users().storeTotp(connection, CHAIR_ID, totp);
                app.users().confirmTotp(connection, CHAIR_ID);
                app.audit().append(connection, CHAIR_ID, "TOTP_CONFIRMED", "SUCCESS", "account", CHAIR_ID.toString(), "seed");
                return totp;
            });
        } finally {
            Digests.wipe(password);
        }
    }

    private static void add(AppContext app, java.sql.Connection connection, PasswordHasher hasher, char[] password,
                            UUID id, String email, String name, Role role) throws java.sql.SQLException {
        app.users().insert(connection, id, email, name, hasher.hash(password));
        app.users().insertRole(connection, id, role);
        app.audit().append(connection, id, "REGISTER", "SUCCESS", "account", id.toString(), role.name());
    }
}
