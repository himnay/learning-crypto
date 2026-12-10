package com.org.learning.crypto.hash.nonkeyed.sha1;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class GitObjectIdTest {

    @Test
    void matchesGitHashObjectForHelloWorld() {
        // printf 'hello world\n' | git hash-object --stdin
        assertThat(GitObjectId.blob(Bytes.utf8("hello world\n"))).isEqualTo("3b18e512dba79e4c8300dd08aeb37f8e728b8dad");
    }

    @Test
    void emptyFileHasGitsWellKnownEmptyBlobId() {
        assertThat(GitObjectId.blob(new byte[0])).isEqualTo("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
    }

    @Test
    void blobIdIsNotThePlainSha1OfTheContent() {
        // given
        byte[] content = Bytes.utf8("hello world\n");

        // when / then: the "blob <size>\0" header is part of what gets hashed
        assertThat(GitObjectId.blob(content)).isNotEqualTo(new Sha1().hex(content));
    }
}
