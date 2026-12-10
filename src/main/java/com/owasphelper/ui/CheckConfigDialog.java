package com.owasphelper.ui;

import com.owasphelper.scan.CheckToggle;
import com.owasphelper.settings.CheckSettings;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Window;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Modal dialog that lets the user turn individual checks on or off. The choices are saved in
 * {@link CheckSettings} (Burp's user preferences) and take effect on the next scan or live response, so no
 * reload is needed. Shown from the dashboard's "Checks..." button.
 */
public final class CheckConfigDialog {

    /** Friendly labels for the known check ids; an unknown id falls back to showing the id itself. */
    private static final Map<String, String> LABELS = new LinkedHashMap<>();

    static {
        LABELS.put("security-headers", "Missing security headers (CSP, X-Content-Type-Options, ...)");
        LABELS.put("hsts", "HSTS not enforced");
        LABELS.put("cookie-security", "Cookie flags (Secure / HttpOnly / SameSite)");
        LABELS.put("cors", "CORS misconfiguration");
        LABELS.put("version-disclosure", "Software / version disclosure in headers");
        LABELS.put("error-messages", "Database errors and stack traces");
        LABELS.put("reflected-input", "Reflected input (XSS hunting aid)");
        LABELS.put("password-over-http", "Password field over cleartext HTTP");
        LABELS.put("token-in-url", "Session token or credential in URL");
        LABELS.put("mixed-content", "Mixed content (HTTP sub-resource on HTTPS)");
        LABELS.put("directory-listing", "Directory listing enabled");
        LABELS.put("tech-fingerprint-cookie", "Technology fingerprint via cookie name");
        LABELS.put("sensitive-data", "Secrets / sensitive data in body");
        LABELS.put("debug-page", "Framework debug page / diagnostic endpoint");
        LABELS.put("open-redirect", "Open redirect (Location from a parameter)");
        LABELS.put(CheckToggle.ACTIVE_XSS_ID, "Reflected XSS probe (active, Burp Pro audits only)");
    }

    private CheckConfigDialog() {
    }

    /** Opens the dialog and blocks until the user closes it. */
    public static void open(Component parent, CheckSettings settings, List<String> checkIds) {
        Window owner = parent instanceof Window ? (Window) parent : null;
        JDialog dialog = new JDialog(owner, "Configure checks", JDialog.ModalityType.APPLICATION_MODAL);

        JPanel list = new JPanel();
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));
        list.setBorder(BorderFactory.createEmptyBorder(10, 12, 6, 12));

        Map<String, JCheckBox> boxes = new LinkedHashMap<>();
        for (String id : checkIds) {
            JCheckBox box = new JCheckBox(LABELS.getOrDefault(id, id), settings.isEnabled(id));
            box.setAlignmentX(Component.LEFT_ALIGNMENT);
            boxes.put(id, box);
            list.add(box);
        }

        JLabel hint = new JLabel("Changes apply to new scans and live traffic; findings already listed stay.");
        hint.setBorder(BorderFactory.createEmptyBorder(6, 2, 0, 2));
        hint.setForeground(new java.awt.Color(0x55, 0x55, 0x55));
        list.add(hint);

        JScrollPane scroll = new JScrollPane(list);
        scroll.setPreferredSize(new Dimension(440, Math.min(360, 60 + boxes.size() * 28)));

        JButton enableAll = new JButton("Enable all");
        enableAll.addActionListener(e -> boxes.values().forEach(b -> b.setSelected(true)));
        JButton disableAll = new JButton("Disable all");
        disableAll.addActionListener(e -> boxes.values().forEach(b -> b.setSelected(false)));
        JButton save = new JButton("Save");
        save.addActionListener(e -> {
            boxes.forEach((id, box) -> settings.setEnabled(id, box.isSelected()));
            dialog.dispose();
        });
        JButton cancel = new JButton("Cancel");
        cancel.addActionListener(e -> dialog.dispose());

        Box buttons = Box.createHorizontalBox();
        buttons.setBorder(BorderFactory.createEmptyBorder(6, 12, 10, 12));
        buttons.add(enableAll);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(disableAll);
        buttons.add(Box.createHorizontalGlue());
        buttons.add(save);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(cancel);

        JPanel content = new JPanel(new BorderLayout());
        content.add(scroll, BorderLayout.CENTER);
        content.add(buttons, BorderLayout.SOUTH);

        dialog.setContentPane(content);
        dialog.getRootPane().setDefaultButton(save);
        dialog.pack();
        dialog.setLocationRelativeTo(parent);
        dialog.setVisible(true);
    }
}
