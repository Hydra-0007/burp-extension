package com.owasphelper.ui;

import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Frame;
import java.awt.GraphicsConfiguration;
import java.awt.Rectangle;
import java.awt.Window;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * The window the AI Scope page opens in, from the "AI Scope" button on the OWASP Top 10 toolbar. A window of
 * its own gives the recon report and the scope chat room to read, instead of a small tab under the findings
 * list, and it can be maximised or moved to another screen.
 *
 * <p>One window is created on first use and reused. Closing it only hides it, and the report and chat live in
 * the {@link ScopePanel}, so they are still there when the window is opened again.</p>
 *
 * <p>Use it on the Swing event dispatch thread, except {@link #dispose()}, which is safe from any thread.</p>
 */
final class ScopeWindow {

    static final String TITLE = "AI Scope - OWASP Top 10 Helper";
    /** How much of Burp's main window the AI Scope window covers when it first opens. */
    private static final double SIZE_SHARE = 0.8;
    private static final int MIN_WIDTH = 800;
    private static final int MIN_HEIGHT = 600;

    private final Component page;
    private final Supplier<Component> burpWindow;
    private final Consumer<Component> theme;
    private JFrame frame;

    /**
     * @param page       the AI Scope page; it must not be added to any other container
     * @param burpWindow Burp's main window, to place and size this window and reuse its icon
     * @param theme      applies Burp's current theme to a component, so the window looks like the rest of Burp
     */
    ScopeWindow(Component page, Supplier<Component> burpWindow, Consumer<Component> theme) {
        this.page = page;
        this.burpWindow = burpWindow;
        this.theme = theme;
    }

    /** Opens the window, creating it on first use, or brings it to the front if it is already open. */
    void show() {
        if (frame == null) {
            frame = create();
        }
        // Burp's theme may have changed since the window was last open, and Burp only re-themes its own
        // tabs, so apply the current theme each time.
        theme.accept(frame);
        int state = frame.getExtendedState();
        if ((state & Frame.ICONIFIED) != 0) {
            frame.setExtendedState(state & ~Frame.ICONIFIED);
        }
        frame.setVisible(true);
        frame.toFront();
    }

    /** The window while it is open, to parent the AI Scope page's dialogs on; null while it is closed. */
    Window openWindow() {
        return frame != null && frame.isShowing() ? frame : null;
    }

    /** Closes the window for good, when the extension unloads. Safe to call from any thread. */
    void dispose() {
        SwingUtilities.invokeLater(() -> {
            if (frame != null) {
                frame.dispose();
                frame = null;
            }
        });
    }

    private JFrame create() {
        JFrame f = new JFrame(TITLE);
        f.setDefaultCloseOperation(WindowConstants.HIDE_ON_CLOSE);
        f.getContentPane().add(page, BorderLayout.CENTER);
        Window owner = windowOf(burpWindow.get());
        if (owner != null) {
            f.setIconImages(owner.getIconImages());
        }
        f.setSize(initialSize(owner));
        f.setLocationRelativeTo(owner); // centred on Burp, so it opens on the same screen
        return f;
    }

    private static Window windowOf(Component c) {
        if (c == null) {
            return null;
        }
        return c instanceof Window ? (Window) c : SwingUtilities.getWindowAncestor(c);
    }

    /** Most of Burp's window, at least {@value #MIN_WIDTH} x {@value #MIN_HEIGHT}, and never bigger than the screen. */
    private static Dimension initialSize(Window owner) {
        GraphicsConfiguration gc = owner == null ? null : owner.getGraphicsConfiguration();
        Rectangle screen = gc != null ? gc.getBounds()
                : new Rectangle(java.awt.Toolkit.getDefaultToolkit().getScreenSize());
        int baseWidth = owner != null && owner.getWidth() > 0 ? owner.getWidth() : screen.width;
        int baseHeight = owner != null && owner.getHeight() > 0 ? owner.getHeight() : screen.height;
        int width = Math.min(screen.width, Math.max(MIN_WIDTH, (int) (baseWidth * SIZE_SHARE)));
        int height = Math.min(screen.height, Math.max(MIN_HEIGHT, (int) (baseHeight * SIZE_SHARE)));
        return new Dimension(width, height);
    }
}
