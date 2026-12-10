package com.org.learning.crypto.symmetric.aes;

import static com.org.learning.crypto.common.Bytes.fromHex;

/** NIST SP 800-38A Appendix F: the AES-128 examples every mode test checks against. */
public final class Sp80038a {

    public static final byte[] KEY = fromHex("2b7e151628aed2a6abf7158809cf4f3c");
    public static final byte[] IV = fromHex("000102030405060708090a0b0c0d0e0f");
    public static final byte[] CTR_INITIAL_COUNTER = fromHex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

    public static final byte[] PLAINTEXT = fromHex("""
            6bc1bee22e409f96e93d7e117393172a
            ae2d8a571e03ac9c9eb76fac45af8e51
            30c81c46a35ce411e5fbc1191a0a52ef
            f69f2445df4f9b17ad2b417be66c3710""");

    /** F.1.1 ECB-AES128.Encrypt */
    public static final byte[] ECB = fromHex("""
            3ad77bb40d7a3660a89ecaf32466ef97
            f5d3d58503b9699de785895a96fdbaaf
            43b1cd7f598ece23881b00e3ed030688
            7b0c785e27e8ad3f8223207104725dd4""");

    /** F.2.1 CBC-AES128.Encrypt */
    public static final byte[] CBC = fromHex("""
            7649abac8119b246cee98e9b12e9197d
            5086cb9b507219ee95db113a917678b2
            73bed6b8e3c1743b7116e69e22229516
            3ff1caa1681fac09120eca307586e1a7""");

    /** F.3.13 CFB128-AES128.Encrypt */
    public static final byte[] CFB128 = fromHex("""
            3b3fd92eb72dad20333449f8e83cfb4a
            c8a64537a0b3a93fcde3cdad9f1ce58b
            26751f67a3cbb140b1808cf187a4f4df
            c04b05357c5d1c0eeac4c66f9ff7f2e6""");

    /** F.4.1 OFB-AES128.Encrypt */
    public static final byte[] OFB = fromHex("""
            3b3fd92eb72dad20333449f8e83cfb4a
            7789508d16918f03f53c52dac54ed825
            9740051e9c5fecf64344f7a82260edcc
            304c6528f659c77866a510d9c1d6ae5e""");

    /** F.5.1 CTR-AES128.Encrypt */
    public static final byte[] CTR = fromHex("""
            874d6191b620e3261bef6864990db6ce
            9806f66b7970fdff8617187bb9fffdff
            5ae4df3edbd5d35e5b4f09020db03eab
            1e031dda2fbe03d1792170a0f3009cee""");

    private Sp80038a() {
    }
}
