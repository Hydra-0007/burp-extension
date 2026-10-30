package com.owasphelper.scan;

import com.owasphelper.model.OwaspFinding;

import java.util.List;

/** A single passive check. Implementations must be stateless and thread-safe. */
public interface Check {

    /** Stable identifier used in logging, e.g. "A05-security-headers". */
    String id();

    /** Inspect the context and return any findings (never null). */
    List<OwaspFinding> run(CheckContext ctx);
}
