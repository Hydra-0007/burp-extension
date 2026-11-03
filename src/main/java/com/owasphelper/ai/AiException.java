package com.owasphelper.ai;

/** A failed AI request, carrying a message suitable for showing to the user. */
public final class AiException extends Exception {

    private static final long serialVersionUID = 1L;

    public AiException(String message) {
        super(message);
    }

    public AiException(String message, Throwable cause) {
        super(message, cause);
    }
}
