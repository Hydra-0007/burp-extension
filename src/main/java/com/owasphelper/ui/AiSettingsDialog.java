package com.owasphelper.ui;

import com.owasphelper.ai.AiClient;
import com.owasphelper.ai.AiProvider;
import com.owasphelper.ai.AiSettings;

import com.owasphelper.ai.AiException;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.DefaultComboBoxModel;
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
import java.util.LinkedHashSet;
import java.util.List;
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
        JComboBox<String> model = new JComboBox<>();
        model.setEditable(true);
        JPasswordField apiKey = new JPasswordField(32);
        JTextField maxTokens = new JTextField(8);
        JTextField temperature = new JTextField(8);
        JCheckBox jsonMode = new JCheckBox("Request strict JSON from the model", settings.jsonMode());

        provider.setSelectedItem(settings.provider());
        baseUrl.setText(settings.baseUrl());
        setModelText(model, settings.model());
        apiKey.setText(settings.apiKey());
        maxTokens.setText(settings.maxTokens());
        temperature.setText(settings.temperature());

        model.setToolTipText("Model name your provider can use. Click \"Detect local AI\" to list the models "
                + "your running server has, or type one.");
        apiKey.setToolTipText("Sent as a Bearer token. Leave blank to use the " + AiSettings.KEY_ENV_VAR
                + " environment variable instead, so the key is not written to disk.");
        maxTokens.setToolTipText("Longest reply, in tokens. Leave blank to let the provider decide (best for "
                + "models that think before answering, where a small cap can be used up before any answer).");
        temperature.setToolTipText("Blank sends 0 on the review, discovery and test tasks, so their answers repeat, "
                + "and the provider default on chat and explanations. Lower is more focused; 0.2 suits security use.");
        jsonMode.setToolTipText("Ask the provider for strict JSON (response_format) on the review, discovery "
                + "and test tasks so replies parse reliably. Turn off only if your endpoint rejects it.");

        // Picking a provider fills in its endpoint, a suggested model and its suggested reply limit; added
        // after the initial values so it doesn't overwrite the loaded settings on open.
        provider.addActionListener(e -> {
            AiProvider p = (AiProvider) provider.getSelectedItem();
            if (p != null) {
                baseUrl.setText(p.defaultBaseUrl());
                setModelText(model, p.defaultModel());
                maxTokens.setText(p.defaultMaxTokens());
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

        c.gridx = 0;
        c.gridy = row++;
        c.gridwidth = 2;
        form.add(jsonMode, c);
        c.gridwidth = 1;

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

        JButton detect = new JButton("Detect local AI");
        detect.setToolTipText("Look for an AI server running on this machine (Ollama, LM Studio, ...) and list "
                + "its models");
        JButton test = new JButton("Test connection");
        JButton save = new JButton("Save");
        JButton cancel = new JButton("Cancel");

        detect.addActionListener(e -> {
            detect.setEnabled(false);
            status.setText("Looking for a local AI server...");
            final String enteredBase = baseUrl.getText();
            final String key = new String(apiKey.getPassword());
            new SwingWorker<Detection, Void>() {
                @Override
                protected Detection doInBackground() {
                    return detectLocalAi(enteredBase, key);
                }

                @Override
                protected void done() {
                    try {
                        Detection d = get();
                        if (d == null) {
                            status.setText("No local AI server found on the usual ports. Start one (for example "
                                    + "'ollama serve'), or enter its Base URL above, then try again.");
                        } else {
                            baseUrl.setText(d.baseUrl());
                            fillModels(model, d.models());
                            if (d.models().isEmpty()) {
                                status.setText("Reached a server at " + d.baseUrl() + " but it reports no models. "
                                        + "Pull one (for example 'ollama pull qwen2.5-coder:7b'), then detect again.");
                            } else {
                                status.setText("Found " + d.models().size() + " model(s) at " + d.baseUrl()
                                        + ". Selected \"" + modelText(model) + "\"; pick another from the Model list "
                                        + "if you prefer, then Save.");
                            }
                        }
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } catch (ExecutionException ex) {
                        status.setText("Detection failed: " + causeMessage(ex));
                    } finally {
                        detect.setEnabled(true);
                    }
                }
            }.execute();
        });

        test.addActionListener(e -> {
            test.setEnabled(false);
            status.setText("Testing...");
            AiSettings.Snapshot cfg = AiSettings.snapshotOf((AiProvider) provider.getSelectedItem(),
                    baseUrl.getText(), new String(apiKey.getPassword()), modelText(model),
                    maxTokens.getText(), temperature.getText(), jsonMode.isSelected());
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
            String maxTokensProblem = AiSettings.maxTokensProblem(maxTokens.getText());
            String temperatureProblem = AiSettings.temperatureProblem(temperature.getText());
            if (maxTokensProblem != null) {
                status.setText(maxTokensProblem);
                maxTokens.requestFocusInWindow();
                return;
            }
            if (temperatureProblem != null) {
                status.setText(temperatureProblem);
                temperature.requestFocusInWindow();
                return;
            }
            settings.update(enabled.isSelected(), (AiProvider) provider.getSelectedItem(), baseUrl.getText(),
                    new String(apiKey.getPassword()), modelText(model), maxTokens.getText(), temperature.getText(),
                    jsonMode.isSelected());
            dialog.dispose();
        });
        cancel.addActionListener(e -> dialog.dispose());

        Box buttons = Box.createHorizontalBox();
        buttons.setBorder(BorderFactory.createEmptyBorder(0, 10, 10, 10));
        buttons.add(detect);
        buttons.add(Box.createHorizontalStrut(6));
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

    // ---- local-AI detection and the model picker ----

    /** A reachable AI endpoint and the models it reports. */
    private record Detection(String baseUrl, List<String> models) {
    }

    /**
     * Probes the entered base URL (if any) and the usual local AI ports for an OpenAI-compatible
     * {@code /models} list. Returns the first endpoint that responds, preferring one that lists models;
     * null if none respond. Runs off the Swing thread.
     */
    private static Detection detectLocalAi(String enteredBase, String apiKey) {
        String entered = enteredBase == null ? "" : enteredBase.trim();
        LinkedHashSet<String> candidates = new LinkedHashSet<>();
        if (!entered.isEmpty()) {
            candidates.add(entered);
        }
        candidates.add("http://localhost:11434/v1"); // Ollama
        candidates.add("http://127.0.0.1:11434/v1");
        candidates.add("http://localhost:1234/v1");  // LM Studio
        candidates.add("http://localhost:1337/v1");  // Jan
        candidates.add("http://localhost:8080/v1");  // llama.cpp / LocalAI

        Detection reachableButEmpty = null;
        for (String base : candidates) {
            // Only send the key to the endpoint the user actually configured; never leak it to the other
            // well-known local probes (local servers such as Ollama need no key anyway).
            String keyForBase = base.equals(entered) ? apiKey : "";
            try {
                List<String> models = AiClient.listModels(base, keyForBase);
                if (!models.isEmpty()) {
                    return new Detection(base, models);
                }
                if (reachableButEmpty == null) {
                    reachableButEmpty = new Detection(base, models);
                }
            } catch (AiException ignored) {
                // not running at this candidate; try the next
            }
        }
        return reachableButEmpty;
    }

    /** Replaces the model dropdown's contents, keeping it editable so a custom name can still be typed. */
    private static void fillModels(JComboBox<String> model, List<String> models) {
        DefaultComboBoxModel<String> listModel = new DefaultComboBoxModel<>();
        for (String name : models) {
            listModel.addElement(name);
        }
        model.setModel(listModel);
        model.setEditable(true);
        if (!models.isEmpty()) {
            model.setSelectedIndex(0);
        }
    }

    /** The model name the user chose or typed in the editable combo. */
    private static String modelText(JComboBox<String> model) {
        Object item = model.isEditable() && model.getEditor() != null
                ? model.getEditor().getItem() : model.getSelectedItem();
        return item == null ? "" : item.toString().trim();
    }

    /** Shows {@code value} in the editable combo as the current selection. */
    private static void setModelText(JComboBox<String> model, String value) {
        String v = value == null ? "" : value;
        model.setSelectedItem(v);
        if (model.getEditor() != null) {
            model.getEditor().setItem(v);
        }
    }

    private static String causeMessage(ExecutionException ex) {
        Throwable cause = ex.getCause();
        if (cause == null) {
            return ex.toString();
        }
        return cause.getMessage() == null ? cause.toString() : cause.getMessage();
    }
}
