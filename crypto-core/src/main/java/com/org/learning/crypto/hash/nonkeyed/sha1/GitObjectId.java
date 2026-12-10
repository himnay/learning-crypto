package com.org.learning.crypto.hash.nonkeyed.sha1;

import com.org.learning.crypto.common.Bytes;

import java.nio.charset.StandardCharsets;

/**
 * How Git names a file's content: {@code SHA-1("blob " + size + "\0" + content)}, the id that
 * {@code git hash-object FILE} prints. Git is a content-addressed store: the name <i>is</i> the hash, so any
 * change to the content changes the id, and every commit id transitively covers the whole tree.
 *
 * <p>Since SHAttered, Git hashes with SHA-1DC: a SHA-1 that detects the inputs a collision attack needs and
 * otherwise gives the same output as plain SHA-1. Repositories can also opt into SHA-256 object names with
 * {@code git init --object-format=sha256}.
 */
public final class GitObjectId {

    private GitObjectId() {
    }

    /** The blob id Git gives {@code content}, as 40 hex characters. */
    public static String blob(byte[] content) {
        byte[] header = ("blob " + content.length + "\0").getBytes(StandardCharsets.US_ASCII);
        return new Sha1().hex(Bytes.concat(header, content));
    }
}
