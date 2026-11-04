package edu.dacs3203.conftrack.ui;

import edu.dacs3203.conftrack.AppContext;
import edu.dacs3203.conftrack.auth.Session;
import edu.dacs3203.conftrack.authz.Role;
import edu.dacs3203.conftrack.demo.SamplePdf;
import edu.dacs3203.conftrack.domain.Views.AuthorPaper;
import edu.dacs3203.conftrack.domain.Views.BlindComment;
import edu.dacs3203.conftrack.domain.Views.ChairPaper;
import edu.dacs3203.conftrack.domain.Views.OtpSetup;
import edu.dacs3203.conftrack.domain.Views.ReviewerPaper;
import edu.dacs3203.conftrack.error.AppException;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;
import java.util.UUID;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;
import javax.swing.filechooser.FileNameExtensionFilter;

/**
 * Desktop client. It calls the same services the walkthrough uses.
 * User text is shown in text fields and lists, never in an HTML label.
 */
public final class MainWindow extends JFrame {
    private final AppContext app;
    private final CardLayout cards = new CardLayout();
    private final JPanel root = new JPanel(cards);
    private final JTextField email = new JTextField(28);
    private final JPasswordField password = new JPasswordField(28);
    private final JTextField totp = new JTextField(8);
    private final DefaultListModel<Row> papers = new DefaultListModel<>();
    private final JList<Row> list = new JList<>(papers);
    private final JLabel who = new JLabel(" ");
    private final JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
    private Session session;

    public MainWindow(AppContext app) {
        super("ConfTrack");
        this.app = app;
        setDefaultCloseOperation(WindowConstants.EXIT_ON_CLOSE);
        root.add(loginPanel(), "login");
        root.add(workPanel(), "work");
        setContentPane(root);
        pack();
        setLocationRelativeTo(null);
    }

    private JPanel loginPanel() {
        JPanel form = new JPanel(new GridLayout(0, 1, 6, 6));
        form.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));
        form.add(new JLabel("ConfTrack — DACS Secure Systems 2026"));
        form.add(new JLabel("Email"));
        form.add(email);
        form.add(new JLabel("Password"));
        form.add(password);
        form.add(new JLabel("Authenticator code (chair only)"));
        form.add(totp);
        JButton signIn = new JButton("Sign in");
        signIn.addActionListener(e -> signIn());
        JButton register = new JButton("Create an account");
        register.addActionListener(e -> register());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT));
        buttons.add(signIn);
        buttons.add(register);
        form.add(buttons);
        getRootPane().setDefaultButton(signIn);
        return form;
    }

    private JPanel workPanel() {
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        JPanel header = new JPanel(new BorderLayout());
        header.add(who, BorderLayout.WEST);
        JButton logout = new JButton("Sign out");
        logout.addActionListener(e -> signOut());
        header.add(logout, BorderLayout.EAST);
        panel.add(header, BorderLayout.NORTH);
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        panel.add(new JScrollPane(list), BorderLayout.CENTER);
        panel.add(actions, BorderLayout.SOUTH);
        return panel;
    }

    private void signIn() {
        try {
            session = app.accounts().login(email.getText(), password.getPassword(), totp.getText());
            totp.setText("");
            showWork();
        } catch (AppException e) {
            tell(e);
        }
    }

    private void register() {
        JTextField name = new JTextField();
        JTextField address = new JTextField();
        JPasswordField chosen = new JPasswordField();
        JComboBox<String> role = new JComboBox<>(new String[] {"AUTHOR", "REVIEWER"});
        JPanel form = form(new JLabel("Name"), name, new JLabel("Email"), address,
                new JLabel("Password"), chosen, new JLabel("Role"), role);
        if (JOptionPane.showConfirmDialog(this, form, "Create an account", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            app.accounts().register(name.getText(), address.getText(), chosen.getPassword(), String.valueOf(role.getSelectedItem()));
            JOptionPane.showMessageDialog(this, "Account created. Sign in with that email.");
        } catch (AppException e) {
            tell(e);
        }
    }

    private void showWork() {
        who.setText(session.displayName() + "  ·  " + session.roles());
        actions.removeAll();
        if (session.has(Role.AUTHOR)) {
            actions.add(button("Submit a paper", this::submitPaper));
            actions.add(button("Update selected", this::updatePaper));
            actions.add(button("Decision letter", this::showLetter));
            actions.add(button("Comments", this::showComments));
            actions.add(button("Download PDF", this::downloadOwn));
        }
        if (session.has(Role.REVIEWER)) {
            actions.add(button("Write a review", this::review));
            actions.add(button("Download assigned PDF", this::downloadAssigned));
        }
        if (session.has(Role.CHAIR) && session.mfaVerified()) {
            actions.add(button("Assign reviewers", this::assign));
            actions.add(button("Record decision", this::decide));
            actions.add(button("Check the audit log", this::checkAudit));
            actions.add(button("Unlock an account", this::unlock));
        }
        if (session.has(Role.CHAIR) && !session.mfaVerified()) {
            actions.add(button("Set up authenticator", this::enrol));
        }
        actions.add(button("Change password", this::changePassword));
        refresh();
        cards.show(root, "work");
        pack();
    }

    private void refresh() {
        papers.clear();
        try {
            if (session.has(Role.CHAIR) && session.mfaVerified()) {
                for (ChairPaper paper : app.decisions().list(session)) {
                    papers.addElement(new Row(paper.id(), paper.track() + "  " + paper.title()
                            + "  " + paper.status() + "  " + paper.authors()));
                }
            } else if (session.has(Role.REVIEWER) && !session.has(Role.AUTHOR)) {
                addReviewerRows();
            } else if (session.has(Role.AUTHOR)) {
                for (AuthorPaper paper : app.papers().listOwn(session)) {
                    String decision = paper.decision() == null ? "" : "  " + paper.decision();
                    papers.addElement(new Row(paper.id(), paper.track() + "  " + paper.title()
                            + "  " + paper.status() + decision));
                }
                if (session.has(Role.REVIEWER)) {
                    addReviewerRows();
                }
            }
        } catch (AppException e) {
            if (e.publicMessage().startsWith("Your session")) {
                signOut();
            }
            tell(e);
        }
    }

    private void addReviewerRows() {
        for (ReviewerPaper paper : app.papers().listAssigned(session)) {
            papers.addElement(new Row(paper.id(), paper.track() + "  " + paper.title()
                    + (paper.reviewed() ? "  reviewed" : "  needs a review")));
        }
    }

    private void submitPaper() {
        JComboBox<String> track = new JComboBox<>(new String[] {"Security", "Systems", "Applications"});
        JTextField title = new JTextField();
        JTextArea body = area();
        JTextField coauthors = new JTextField();
        JPanel form = form(new JLabel("Track"), track, new JLabel("Title"), title,
                new JLabel("Abstract"), new JScrollPane(body), new JLabel("Co-author emails, comma separated"), coauthors);
        if (JOptionPane.showConfirmDialog(this, form, "Submit a paper", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        byte[] pdf = choosePdf();
        if (pdf == null) {
            return;
        }
        try {
            UUID id = app.papers().submit(session, String.valueOf(track.getSelectedItem()), title.getText(),
                    body.getText(), "submission.pdf", pdf, coauthors.getText());
            JOptionPane.showMessageDialog(this, "Submitted " + id);
            refresh();
        } catch (AppException e) {
            tell(e);
        }
    }

    private void updatePaper() {
        Row row = selected();
        if (row == null) {
            return;
        }
        JTextField title = new JTextField();
        JTextArea body = area();
        JPanel form = form(new JLabel("New title"), title, new JLabel("New abstract"), new JScrollPane(body));
        if (JOptionPane.showConfirmDialog(this, form, "Update the paper", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        byte[] pdf = choosePdf();
        if (pdf == null) {
            return;
        }
        try {
            app.papers().update(session, row.id(), title.getText(), body.getText(), "submission.pdf", pdf);
            refresh();
        } catch (AppException e) {
            tell(e);
        }
    }

    private void showLetter() {
        Row row = selected();
        if (row == null) {
            return;
        }
        try {
            showText("Decision letter", app.papers().readLetter(session, row.id()));
        } catch (AppException e) {
            tell(e);
        }
    }

    private void showComments() {
        Row row = selected();
        if (row == null) {
            return;
        }
        try {
            StringBuilder text = new StringBuilder();
            List<BlindComment> comments = app.papers().comments(session, row.id());
            if (comments.isEmpty()) {
                text.append("No reviews yet.");
            }
            for (BlindComment comment : comments) {
                text.append(comment.label()).append("  score ").append(comment.score()).append('\n')
                        .append(comment.comment()).append("\n\n");
            }
            showText("Reviews", text.toString());
        } catch (AppException e) {
            tell(e);
        }
    }

    private void review() {
        Row row = selected();
        if (row == null) {
            return;
        }
        JComboBox<Integer> score = new JComboBox<>(new Integer[] {1, 2, 3, 4, 5});
        score.setSelectedItem(3);
        JTextArea body = area();
        JPanel form = form(new JLabel("Score"), score, new JLabel("Comment"), new JScrollPane(body));
        if (JOptionPane.showConfirmDialog(this, form, "Submit a review", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            app.reviews().submit(session, row.id(), (Integer) score.getSelectedItem(), body.getText());
            refresh();
        } catch (AppException e) {
            tell(e);
        }
    }

    private void assign() {
        Row row = selected();
        if (row == null) {
            return;
        }
        JTextField reviewers = new JTextField();
        JPasswordField again = new JPasswordField();
        JTextField code = new JTextField();
        JPanel form = form(new JLabel("Reviewer emails"), reviewers, new JLabel("Your password"), again,
                new JLabel("Authenticator code"), code);
        if (JOptionPane.showConfirmDialog(this, form, "Assign reviewers", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            app.decisions().assign(session, again.getPassword(), code.getText(), row.id(), reviewers.getText());
            refresh();
        } catch (AppException e) {
            tell(e);
        }
    }

    private void decide() {
        Row row = selected();
        if (row == null) {
            return;
        }
        JComboBox<String> decision = new JComboBox<>(new String[] {"ACCEPT", "REJECT"});
        JPasswordField again = new JPasswordField();
        JTextField code = new JTextField();
        JPanel form = form(new JLabel("Decision"), decision, new JLabel("Your password"), again,
                new JLabel("Authenticator code"), code);
        if (JOptionPane.showConfirmDialog(this, form, "Record a decision", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            app.decisions().decide(session, again.getPassword(), code.getText(), row.id(),
                    String.valueOf(decision.getSelectedItem()));
            refresh();
        } catch (AppException e) {
            tell(e);
        }
    }

    private void checkAudit() {
        try {
            boolean intact = app.decisions().auditIntact(session);
            int count = app.decisions().auditCount(session);
            JOptionPane.showMessageDialog(this, intact
                    ? "The audit log matches. " + count + " rows."
                    : "The audit log does not match. Details are in the application log.");
        } catch (AppException e) {
            tell(e);
        }
    }

    private void unlock() {
        String address = JOptionPane.showInputDialog(this, "Email to unlock");
        if (address == null) {
            return;
        }
        try {
            app.accounts().unlock(session, address);
            JOptionPane.showMessageDialog(this, "The account can sign in again.");
        } catch (AppException e) {
            tell(e);
        }
    }

    private void enrol() {
        try {
            OtpSetup setup = app.accounts().startEnroll(session);
            String code = JOptionPane.showInputDialog(this,
                    "Add this secret to an authenticator app, then enter the current code:\n" + setup.base32Secret());
            if (code == null) {
                return;
            }
            session = app.accounts().confirmEnroll(session, code);
            showWork();
        } catch (AppException e) {
            tell(e);
        }
    }

    private void changePassword() {
        JPasswordField current = new JPasswordField();
        JPasswordField next = new JPasswordField();
        JPanel form = form(new JLabel("Current password"), current, new JLabel("New password"), next);
        if (JOptionPane.showConfirmDialog(this, form, "Change password", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        try {
            app.accounts().changePassword(session, current.getPassword(), next.getPassword());
            JOptionPane.showMessageDialog(this, "Password changed. Sign in again.");
            signOut();
        } catch (AppException e) {
            tell(e);
        }
    }

    private void downloadOwn() {
        save(row -> app.papers().downloadOwn(session, row.id()));
    }

    private void downloadAssigned() {
        save(row -> app.papers().downloadAssigned(session, row.id()));
    }

    private void save(PdfSource source) {
        Row row = selected();
        if (row == null) {
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new java.io.File("submission.pdf"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        try {
            Files.write(chooser.getSelectedFile().toPath(), source.load(row));
        } catch (AppException e) {
            tell(e);
        } catch (IOException e) {
            JOptionPane.showMessageDialog(this, "The file could not be saved.");
        }
    }

    private byte[] choosePdf() {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileFilter(new FileNameExtensionFilter("PDF", "pdf"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return null;
        }
        try {
            return Files.readAllBytes(chooser.getSelectedFile().toPath());
        } catch (IOException e) {
            JOptionPane.showMessageDialog(this, "The file could not be read.");
            return null;
        }
    }

    private void signOut() {
        if (session != null) {
            try {
                app.accounts().logout(session);
            } catch (AppException ignored) {
                // The local window still returns to the sign-in form.
            }
        }
        session = null;
        papers.clear();
        cards.show(root, "login");
    }

    private Row selected() {
        Row row = list.getSelectedValue();
        if (row == null) {
            JOptionPane.showMessageDialog(this, "Select a paper first.");
        }
        return row;
    }

    private void tell(AppException error) {
        JOptionPane.showMessageDialog(this, error.publicMessage());
    }

    private void showText(String title, String text) {
        JTextArea area = area();
        area.setText(text);
        area.setEditable(false);
        JOptionPane.showMessageDialog(this, new JScrollPane(area), title, JOptionPane.PLAIN_MESSAGE);
    }

    private static JButton button(String label, Runnable action) {
        JButton button = new JButton(label);
        button.addActionListener(e -> action.run());
        return button;
    }

    private static JTextArea area() {
        JTextArea area = new JTextArea(6, 36);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        return area;
    }

    private static JPanel form(java.awt.Component... parts) {
        JPanel form = new JPanel(new GridLayout(0, 1, 4, 4));
        for (java.awt.Component part : parts) {
            form.add(part);
        }
        return form;
    }

    @FunctionalInterface
    private interface PdfSource {
        byte[] load(Row row);
    }

    private record Row(UUID id, String label) {
        @Override
        public String toString() {
            return label;
        }
    }

    /** Used by the demo when a file dialog is not wanted. */
    static byte[] sample() {
        return SamplePdf.text("A conference paper.");
    }

    public static void open(AppContext app) {
        SwingUtilities.invokeLater(() -> new MainWindow(app).setVisible(true));
    }
}
