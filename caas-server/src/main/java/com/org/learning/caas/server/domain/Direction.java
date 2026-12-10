package com.org.learning.caas.server.domain;

/** {@code PROTECT} covers encrypt, sign and wrap; {@code UNPROTECT} covers decrypt, verify and unwrap. */
public enum Direction {
    PROTECT, UNPROTECT
}
