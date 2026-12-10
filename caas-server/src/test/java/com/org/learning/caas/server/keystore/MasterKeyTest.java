package com.org.learning.caas.server.keystore;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.org.learning.caas.server.config.CaasProperties;
import com.org.learning.crypto.common.Bytes;

class MasterKeyTest {

    @TempDir
    Path dir;

    static CaasProperties props(Path file, String password, boolean create) {
        return new CaasProperties("admin",
                new CaasProperties.MasterKeyProperties(file.toString(), password, "caas-master", create));
    }

    @Test
    void createsTheKeystoreWhenMissingAndAllowed() {
        Path f = dir.resolve("nested/master.p12");
        assertThat(new MasterKey(props(f, "pw", true)).alias()).isEqualTo("caas-master");
        assertThat(f).exists();
    }

    @Test
    void reloadsTheSameKeyOnNextStart() {
        Path f = dir.resolve("master.p12");
        byte[] material = Bytes.random(32);
        byte[] wrapped = new MasterKey(props(f, "pw", true)).wrap(material);
        assertThat(new MasterKey(props(f, "pw", false)).unwrap(wrapped)).isEqualTo(material);
    }

    @Test
    void failsWhenMissingAndNotAllowed() {
        assertThatThrownBy(() -> new MasterKey(props(dir.resolve("none.p12"), "pw", false)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("none.p12").hasMessageContaining("create-if-missing");
    }

    @Test
    void wrongPasswordFailsNamingTheFile() {
        Path f = dir.resolve("master.p12");
        new MasterKey(props(f, "pw", true));
        assertThatThrownBy(() -> new MasterKey(props(f, "wrong", false))).hasMessageContaining("master.p12");
    }

    @Test
    void wrapsEveryMaterialLengthTheProfilesUse() {
        MasterKey mk = new MasterKey(props(dir.resolve("m.p12"), "pw", true));
        for (int n : new int[] {16, 32, 48, 64}) {
            byte[] m = Bytes.random(n);
            byte[] w = mk.wrap(m);
            assertThat(w).hasSize(n + 8).isNotEqualTo(m);
            assertThat(mk.unwrap(w)).isEqualTo(m);
        }
    }
}
