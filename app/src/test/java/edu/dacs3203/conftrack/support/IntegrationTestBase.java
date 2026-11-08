package edu.dacs3203.conftrack.support;

import edu.dacs3203.conftrack.AppContext;
import edu.dacs3203.conftrack.config.AppConfig;
import edu.dacs3203.conftrack.crypto.Digests;
import edu.dacs3203.conftrack.setup.Seed;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;

public abstract class IntegrationTestBase {
    protected static AppContext app;

    @BeforeAll
    static void open() {
        app = AppContext.open(AppConfig.load());
    }

    @BeforeEach
    void reset() {
        PostgresAdmin.truncate();
        byte[] secret = Seed.insertDemo(app);
        Digests.wipe(secret);
    }
}
