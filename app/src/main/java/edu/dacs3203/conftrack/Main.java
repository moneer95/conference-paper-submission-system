package edu.dacs3203.conftrack;

import edu.dacs3203.conftrack.config.AppConfig;
import edu.dacs3203.conftrack.crypto.Digests;
import edu.dacs3203.conftrack.crypto.KeyRing;
import edu.dacs3203.conftrack.crypto.Totp;
import edu.dacs3203.conftrack.demo.DemoAccess;
import edu.dacs3203.conftrack.demo.Walkthrough;
import edu.dacs3203.conftrack.setup.Seed;
import edu.dacs3203.conftrack.ui.MainWindow;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.swing.SwingUtilities;

public final class Main {
    private Main() {
    }

    public static void main(String[] args) throws Exception {
        String command = args.length == 0 ? "gui" : args[0];
        switch (command) {
            case "init" -> KeyRing.createIfAbsent(AppConfig.load());
            case "seed" -> seed();
            case "totp" -> printTotp();
            case "walkthrough" -> walkthrough();
            case "gui" -> SwingUtilities.invokeLater(() -> new MainWindow(AppContext.open(AppConfig.load())).setVisible(true));
            default -> throw new IllegalArgumentException("Use gui, walkthrough, totp, init, or seed.");
        }
    }

    private static void seed() throws Exception {
        AppContext app = AppContext.open(AppConfig.load());
        byte[] secret = Seed.insertDemo(app);
        try {
            Path file = Path.of("secrets", "chair-totp.txt");
            Files.writeString(file, Totp.base32(secret) + System.lineSeparator()
                    + Totp.otpauthUri(Seed.CHAIR_EMAIL, secret) + System.lineSeparator());
        } finally {
            Digests.wipe(secret);
        }
        System.out.println("Demo accounts loaded. Chair authenticator URI is in secrets/chair-totp.txt");
    }

    private static void printTotp() {
        AppContext app = AppContext.open(AppConfig.load());
        System.out.println(DemoAccess.currentChairCode(app));
        System.out.println(DemoAccess.chairUri(app));
    }

    private static void walkthrough() {
        AppContext app = AppContext.open(AppConfig.load());
        Walkthrough.run(app, new java.io.PrintWriter(new java.io.OutputStreamWriter(System.out, java.nio.charset.StandardCharsets.UTF_8), true));
    }
}
