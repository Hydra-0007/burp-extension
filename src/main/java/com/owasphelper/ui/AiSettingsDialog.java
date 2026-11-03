package com.owasphelper.ui;

import com.owasphelper.ai.AiClient;
import com.owasphelper.ai.AiProvider;
import com.owasphelper.ai.AiSettings;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Window;
import java.util.concurrent.ExecutionException;

/**
 * Modal dialog for the "bring your own AI" settings: provider, endpoint, API key, model and limits.
 * A Test button sends one tiny prompt so the user can check the configuration before saving.
 */
public final class AiSettingsDialog {

    private AiSettingsDialog() {
    }

    /** Opens the settings dialog and blocks until the user closes it. */
    public static void open(Component parent, AiSettings settings) {
        Window owner = parent instanceof Window ? (Window) parent : null;
        JDialog dialog = new JDialog(owner, "AI assistant settings", JDialog.ModalityType.APPLICATION_MODAL);

        JCheckBox enabled = new JCheckBox("Enable the AI assistant", settings.isEnabled());
        JComboBox<AiProvider> provider = new JComboBox<>(AiProvider.values());
        JTextField baseUrl = new JTextField(32);
        JTextField model = new JTextField(32);
        JPasswordField apiKey = new JPasswordField(32);
        JTextField maxTokens = new JTextField(8);
        JTextField temperature = new JTextField(8);

        provider.setSelectedItem(settings.provider());
        baseUrl.setText(settings.baseUrl());
        model.setText(settings.model());
        apiKey.setText(settings.apiKey());
        maxTokens.setText(settings.maxTokens());
        temperature.setText(settings.temperature());

        model.setToolTipText("Model name your account can use. These change over time, so set one that exists for you.");
        apiKey.setToolTipText("Sent as a Bearer token. Leave blank to use the " + AiSettings.KEY_ENV_VAR
                + " environment variable instead, so the key is not written to disk.");
        maxTokens.setToolTipText("Maximum reply length in tokens. Blank or 0 lets the provider decide.");
        temperature.setToolTipText("Blank uses the provider default. Lower is more focused; 0.2 suits security use.");

        // Picking a provider fills in its endpoint and a suggested model; added after the initial values.
        provider.addActionListener(e -> {
            AiProvider p = (AiProvider) provider.getSelectedItem();
            if (p != null) {
                baseUrl.setText(p.defaultBaseUrl());
                model.setText(p.defaultModel());
            }
        });

        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(10, 10, 6, 10));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(4, 4, 4, 4);
        c.anchor = GridBagConstraints.WEST;
        int row = 0;

        c.gridx = 0;
        c.gridy = row++;
        c.gridwidth = 2;
        form.add(enabled, c);
        c.gridwidth = 1;

        row = addRow(form, c, row, "Provider:", provider);
        row = addRow(form, c, row, "Base URL:", baseUrl);
        row = addRow(form, c, row, "API key:", apiKey);
        row = addRow(form, c, row, "Model:", model);
        row = addRow(form, c, row, "Max tokens:", maxTokens);
        row = addRow(form, c, row, "Temperature:", temperature);

        JTextArea status = new JTextArea(3, 32);
        status.setEditable(false);
        status.setLineWrap(true);
        status.setWrapStyleWord(true);
        status.setOpaque(false);
        status.setText("The assistant uses your own provider and key. Requests go straight to the endpoint "
                + "above, not through Burp's proxy.");
        c.gridx = 0;
        c.gridy = row++;
        c.gridwidth = 2;
        c.fill = GridBagConstraints.HORIZONTAL;
        form.add(new JScrollPane(status), c);

        JButton test = new JButton("Test connection");
        JButton save = new JButton("Save");
        JButton cancel = new JButton("Cancel");

        test.addActionListener(e -> {
            test.setEnabled(false);
            status.setText("Testing...");
            AiSettings.Snapshot cfg = AiSettings.snapshotOf((AiProvider) provider.getSelectedItem(),
                    baseUrl.getText(), new String(apiKey.getPassword()), model.getText(),
                    maxTokens.getText(), temperature.getText());
            new SwingWorker<String, Void>() {
                @Override
                protected String doInBackground() throws Exception {
                    return AiClient.complete(cfg, "You are a connection test.",
                            "Reply with the single word OK.");
                }

                @Override
                protected void done() {
                    try {
                        status.setText("Success. The model replied: " + get().strip());
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } catch (ExecutionException ex) {
                        Throwable cause = ex.getCause();
                        status.setText("Failed: " + (cause == null ? ex.toString() : cause.getMessage()));
                    } finally {
                        test.setEnabled(true);
                    }
                }
            }.execute();
        });

        save.addActionListener(e -> {
            settings.update(enabled.isSelected(), (AiProvider) provider.getSelectedItem(), baseUrl.getText(),
                    new String(apiKey.getPassword()), model.getText(), maxTokens.getText(), temperature.getText());
            dialog.dispose();
        });
        cancel.addActionListener(e -> dialog.dispose());

        Box buttons = Box.createHorizontalBox();
        buttons.setBorder(BorderFactory.createEmptyBorder(0, 10, 10, 10));
        buttons.add(test);
        buttons.add(Box.createHorizontalGlue());
        buttons.add(save);
        buttons.add(Box.createHorizontalStrut(6));
        buttons.add(cancel);

        JPanel content = new JPanel(new BorderLayout());
        content.add(form, BorderLayout.CENTER);
        content.add(buttons, BorderLayout.SOUTH);

        dialog.setContentPane(content);
        dialog.getRootPane().setDefaultButton(save);
        dialog.pack();
        dialog.setLocationRelativeTo(parent);
        dialog.setVisible(true);
    }

    private static int addRow(JPanel form, GridBagConstraints c, int row, String label, JComponent field) {
        c.gridx = 0;
        c.gridy = row;
        c.fill = GridBagConstraints.NONE;
        c.weightx = 0;
        form.add(new JLabel(label), c);
        c.gridx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weightx = 1;
        form.add(field, c);
        c.weightx = 0;
        return row + 1;
    }
}
