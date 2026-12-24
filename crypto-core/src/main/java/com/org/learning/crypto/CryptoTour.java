package com.org.learning.crypto;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;
import com.org.learning.crypto.hash.nonkeyed.blake2.Blake2b;
import com.org.learning.crypto.hash.nonkeyed.blake3.Blake3;
import com.org.learning.crypto.hash.nonkeyed.crc32.Crc32;
import com.org.learning.crypto.hash.nonkeyed.crc32.CrcForgery;
import com.org.learning.crypto.hash.nonkeyed.keccak.Keccak256;
import com.org.learning.crypto.hash.nonkeyed.md5.Md5;
import com.org.learning.crypto.hash.nonkeyed.murmur3.MurmurHash3;
import com.org.learning.crypto.hash.nonkeyed.ripemd160.BitcoinAddress;
import com.org.learning.crypto.hash.nonkeyed.ripemd160.Ripemd160;
import com.org.learning.crypto.hash.nonkeyed.sha1.Sha1;
import com.org.learning.crypto.hash.nonkeyed.sha2.LengthExtensionAttack;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;
import com.org.learning.crypto.hash.nonkeyed.sha3.Sha3;
import com.org.learning.crypto.hash.nonkeyed.sm3.Sm3;
import com.org.learning.crypto.hash.keyed.blake2.Blake2bMac;
import com.org.learning.crypto.hash.keyed.blake3.Blake3Mac;
import com.org.learning.crypto.hash.keyed.cmac.AesCmac;
import com.org.learning.crypto.hash.keyed.cmac.CbcMacForgery;
import com.org.learning.crypto.hash.keyed.gmac.AesGmac;
import com.org.learning.crypto.hash.keyed.hkdf.Hkdf;
import com.org.learning.crypto.hash.keyed.hmac.Hmac;
import com.org.learning.crypto.hash.keyed.hmac.HmacFromScratch;
import com.org.learning.crypto.hash.keyed.hmac.WebhookSignature;
import com.org.learning.crypto.hash.keyed.kmac.Kmac;
import com.org.learning.crypto.hash.keyed.siphash.SipHash;
import com.org.learning.crypto.hash.password.DictionaryAttack;
import com.org.learning.crypto.hash.password.PasswordHasher;
import com.org.learning.crypto.hash.password.argon2.Argon2id;
import com.org.learning.crypto.hash.password.bcrypt.Bcrypt;
import com.org.learning.crypto.hash.password.pbkdf2.Pbkdf2;
import com.org.learning.crypto.hash.password.scrypt.Scrypt;
import com.org.learning.crypto.symmetric.SymmetricCipher;
import com.org.learning.crypto.symmetric.aes.AesFromScratch;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import com.org.learning.crypto.symmetric.aes.cbc.AesCbc;
import com.org.learning.crypto.symmetric.aes.ccm.AesCcm;
import com.org.learning.crypto.symmetric.aes.cbc.PaddingOracle;
import com.org.learning.crypto.symmetric.aes.cbc.PaddingOracleAttack;
import com.org.learning.crypto.symmetric.aes.cfb.AesCfb;
import com.org.learning.crypto.symmetric.aes.ctr.AesCtr;
import com.org.learning.crypto.symmetric.aes.ecb.AesEcb;
import com.org.learning.crypto.symmetric.aes.ecb.EcbPatternLeak;
import com.org.learning.crypto.symmetric.aes.gcm.AesGcm;
import com.org.learning.crypto.symmetric.aes.gcmsiv.AesGcmSiv;
import com.org.learning.crypto.symmetric.aes.kw.AesKeyWrap;
import com.org.learning.crypto.symmetric.aes.ofb.AesOfb;
import com.org.learning.crypto.symmetric.aes.siv.AesSiv;
import com.org.learning.crypto.symmetric.aes.xts.AesXts;
import com.org.learning.crypto.symmetric.ascon.AsconAead128;
import com.org.learning.crypto.symmetric.blowfish.Blowfish;
import com.org.learning.crypto.symmetric.camellia.Camellia;
import com.org.learning.crypto.symmetric.chacha20.ChaCha20Poly1305;
import com.org.learning.crypto.symmetric.chacha20.XChaCha20Poly1305;
import com.org.learning.crypto.symmetric.des.Des;
import com.org.learning.crypto.symmetric.rc4.Rc4;
import com.org.learning.crypto.symmetric.rc4.Rc4FromScratch;
import com.org.learning.crypto.symmetric.salsa20.XSalsa20Poly1305;
import com.org.learning.crypto.symmetric.sm4.Sm4;
import com.org.learning.crypto.symmetric.tripledes.TripleDes;
import com.org.learning.crypto.symmetric.twofish.Twofish;

import javax.crypto.SecretKey;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * A guided tour: every algorithm in the repository on one input, then the attack demos. Run it with
 * {@code mvn -q -pl crypto-core compile exec:java} from the repository root. The tests are the proof; this is the
 * quick look.
 */
public final class CryptoTour {

    private static final byte[] FOX = Bytes.utf8("The quick brown fox jumps over the lazy dog");

    private CryptoTour() {
    }

    public static void main(String[] args) {
        hashes();
        keyedHashes();
        passwordHashing();
        symmetricEncryption();
        attacks();
    }

    private static void hashes() {
        section("1. Non-keyed hashes of \"The quick brown fox jumps over the lazy dog\"");
        List<HashFunction> hashes = List.of(new Md5(), new Sha1(), new Ripemd160(), Sha2.SHA_256, Sha2.SHA_512,
                Sha3.SHA3_256, new Keccak256(), new Blake2b(32), new Blake3(), new Sm3());
        for (HashFunction hash : hashes) {
            System.out.printf("  %-12s %s%n", hash.algorithm(), hash.hex(FOX));
        }
        byte[] cog = Bytes.utf8("The quick brown fox jumps over the lazy cog");
        System.out.printf("%n  Avalanche: \"dog\" → \"cog\" changes %d of 256 SHA-256 output bits%n",
                Bytes.differingBits(Sha2.SHA_256.hash(FOX), Sha2.SHA_256.hash(cog)));
        System.out.printf("  Non-cryptographic (fast, no security): CRC-32 %08x  CRC-32C %08x  MurmurHash3 %08x%n",
                Crc32.crc32(FOX), Crc32.crc32c(FOX), MurmurHash3.hash32(FOX, 0));
        byte[] publicKey = Bytes.fromHex("0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352");
        System.out.println("  Bitcoin address = Base58(RIPEMD-160(SHA-256(key)) + checksum): "
                + BitcoinAddress.fromPublicKey(publicKey));
    }

    private static void keyedHashes() {
        section("2. Keyed hashes (MAC): integrity + authenticity");
        byte[] key = Bytes.utf8("key");
        System.out.println("  HMAC-SHA256 (JDK)          " + Bytes.hex(new Hmac(Hmac.Algorithm.HMAC_SHA256, key).tag(FOX)));
        System.out.println("  HMAC-SHA256 (from scratch) " + Bytes.hex(HmacFromScratch.sha256(key).tag(FOX)));
        System.out.println("  " + WebhookSignature.HEADER + ": "
                + WebhookSignature.sign(Bytes.utf8("webhook-secret"), Bytes.utf8("{\"action\":\"opened\"}")));

        byte[] key32 = Sha2.SHA_256.hash(key); // fixed keys, so the output is the same on every run
        byte[] key16 = Arrays.copyOf(key32, 16);
        System.out.println("  BLAKE2b-256 keyed          " + Bytes.hex(new Blake2bMac(key32, 32).tag(FOX)));
        System.out.println("  BLAKE3 keyed               " + Bytes.hex(new Blake3Mac(key32).tag(FOX)));
        System.out.println("  KMAC256, S = \"tour\"        "
                + Bytes.hex(new Kmac(Kmac.Variant.KMAC256, key32, "tour", 32).tag(FOX)));
        System.out.println("  AES-CMAC                   " + Bytes.hex(new AesCmac(key16).tag(FOX)));
        System.out.println("  AES-GMAC (nonce ‖ tag)     " + Bytes.hex(new AesGmac(key16).tag(FOX)));
        System.out.println("  SipHash-2-4 (64-bit)       " + Bytes.hex(SipHash.sipHash24(key16).tag(FOX)));
        System.out.println("  HKDF: one secret, two keys " + Bytes.hex(Hkdf.derive(new byte[0], key32,
                Bytes.utf8("client write key"), 16)) + " / " + Bytes.hex(Hkdf.derive(new byte[0], key32,
                Bytes.utf8("server write key"), 16)));
    }

    private static void passwordHashing() {
        section("3. Password hashing: slow, salted, self-describing (default parameters, timed)");
        Map<String, PasswordHasher> hashers = Map.of(
                "PBKDF2", new Pbkdf2(), "bcrypt", new Bcrypt(), "scrypt", new Scrypt(), "Argon2id", new Argon2id());
        for (String name : List.of("PBKDF2", "bcrypt", "scrypt", "Argon2id")) {
            long start = System.nanoTime();
            String encoded = hashers.get(name).hash("correct horse battery staple".toCharArray());
            System.out.printf("  %-9s %4d ms  %s%n", name, (System.nanoTime() - start) / 1_000_000, encoded);
        }
        String leaked = Sha2.SHA_256.hex(Bytes.utf8("sunshine"));
        var table = DictionaryAttack.precompute(List.of("123456", "password", "qwerty", "sunshine", "dragon"), Sha2.SHA_256);
        System.out.println("\n  Unsalted SHA-256 " + leaked.substring(0, 16) + "... cracked by table lookup: "
                + DictionaryAttack.lookup(table, leaked).orElse("?"));
    }

    private static void symmetricEncryption() {
        section("4. Symmetric encryption of the fox message (hex, IV/nonce first)");
        SecretKey aesKey = AesKeys.generate(256);
        List<SymmetricCipher> ciphers = List.of(new AesEcb(aesKey), new AesCbc(aesKey), new AesCfb(aesKey),
                new AesOfb(aesKey), new AesCtr(aesKey), new AesGcm(aesKey), new AesGcmSiv(Bytes.random(32)),
                new AesCcm(Bytes.random(16)), new AesSiv(Bytes.random(64)),
                new ChaCha20Poly1305(Bytes.random(32)), new XChaCha20Poly1305(Bytes.random(32)),
                new XSalsa20Poly1305(Bytes.random(32)), new AsconAead128(Bytes.random(16)),
                new Camellia(Bytes.random(32)), new Sm4(Bytes.random(16)), new Twofish(Bytes.random(32)),
                new Rc4(Bytes.random(16)), new Blowfish(Bytes.random(16)), new Des(Bytes.random(8)),
                new TripleDes(Bytes.random(24)));
        for (SymmetricCipher cipher : ciphers) {
            byte[] message = cipher.encrypt(FOX);
            String hex = Bytes.hex(message);
            System.out.printf("  %-26s %3d B  %s...%n", cipher.algorithm(), message.length, hex.substring(0, 48));
        }

        System.out.println("\n  AES-128 rounds, FIPS 197 Appendix B (state after each round):");
        AesFromScratch aes = new AesFromScratch(Bytes.fromHex("2b7e151628aed2a6abf7158809cf4f3c"));
        List<byte[]> rounds = aes.encryptRounds(Bytes.fromHex("3243f6a8885a308d313198a2e0370734"));
        for (int round = 0; round < rounds.size(); round++) {
            System.out.printf("    round %2d  %s%n", round, Bytes.hex(rounds.get(round)));
        }

        System.out.println("\n  AES-XTS (disk encryption): the same 32 bytes in two sectors, no IV, no growth:");
        AesXts xts = new AesXts(Bytes.random(64));
        byte[] sector = Bytes.utf8("same 32 bytes in every sector!!!");
        for (long number = 0; number < 2; number++) {
            System.out.printf("    sector %d  %s%n", number, Bytes.hex(xts.encryptSector(number, sector)));
        }
        byte[] wrapped = AesKeyWrap.wrap(Bytes.random(32), Bytes.random(32));
        System.out.printf("%n  AES key wrap: a 32-byte data key under a KEK becomes %d bytes: %s%n",
                wrapped.length, Bytes.hex(wrapped));
        AesSiv siv = new AesSiv(Bytes.random(64));
        System.out.println("  AES-SIV is deterministic, same input gives same output: "
                + Arrays.equals(siv.encrypt(FOX), siv.encrypt(FOX)));
    }

    private static void attacks() {
        section("5. Attacks");
        ecbPenguin();
        lengthExtension();
        paddingOracle();
        ctrBitFlip();
        rc4Bias();
        crcForgery();
        cbcMacForgery();
    }

    private static void ecbPenguin() {
        List<String> padlock = List.of(
                "                        ",
                "         ######         ",
                "        ##    ##        ",
                "        ##    ##        ",
                "      ############      ",
                "      #####  #####      ",
                "      #####  #####      ",
                "      ############      ",
                "                        ");
        SecretKey key = AesKeys.generate(128);
        byte[] picture = EcbPatternLeak.picture(padlock);
        List<String> ecb = EcbPatternLeak.render(new AesEcb(key).encrypt(picture), 24, padlock.size());
        byte[] cbcMessage = new AesCbc(key).encrypt(picture);
        byte[] cbcCiphertext = Arrays.copyOfRange(cbcMessage, 16, cbcMessage.length);
        List<String> cbc = EcbPatternLeak.render(cbcCiphertext, 24, padlock.size());
        System.out.println("  The ECB penguin: one character per 16-byte block");
        System.out.printf("  %-26s %-26s %s%n", "plaintext", "AES-ECB", "AES-CBC");
        for (int row = 0; row < padlock.size(); row++) {
            System.out.printf("  |%s| |%s| |%s|%n", padlock.get(row), ecb.get(row), cbc.get(row));
        }
    }

    private static void lengthExtension() {
        byte[] secret = Bytes.utf8("server-side-secret");
        byte[] message = Bytes.utf8("user=alice&role=user");
        byte[] naiveTag = Sha2.SHA_256.hash(Bytes.concat(secret, message));
        var forgery = LengthExtensionAttack.forge(message, naiveTag, secret.length, Bytes.utf8("&role=admin"));
        boolean naiveAccepts = MessageDigest.isEqual(
                Sha2.SHA_256.hash(Bytes.concat(secret, forgery.message())), forgery.tag());
        boolean hmacAccepts = new Hmac(Hmac.Algorithm.HMAC_SHA256, secret).verify(forgery.message(), forgery.tag());
        System.out.println("\n  Length extension: forged \"...&role=admin\" without the secret");
        System.out.println("    SHA-256(secret ‖ message) accepts the forgery: " + naiveAccepts);
        System.out.println("    HMAC-SHA256 accepts the forgery:              " + hmacAccepts);
    }

    private static void paddingOracle() {
        SecretKey key = AesKeys.generate(256);
        byte[] intercepted = new AesCbc(key).encrypt(Bytes.utf8("PIN=4921; transfer 950 GBP to acct 12-34-56"));
        PaddingOracle server = new PaddingOracle(key);
        byte[] recovered = PaddingOracleAttack.decrypt(intercepted, server::isPaddingValid);
        System.out.printf("%n  Padding oracle: recovered \"%s\" with %d yes/no queries and no key%n",
                Bytes.utf8String(recovered), server.queries());
    }

    private static void ctrBitFlip() {
        AesCtr ctr = new AesCtr(AesKeys.generate(256));
        byte[] message = ctr.encrypt(Bytes.utf8("pay amount=100 to bob"));
        int position = 16 + "pay amount=".length(); // skip the 16-byte counter block
        message[position] ^= (byte) ('1' ^ '9'); // the attacker knows the format, not the key
        System.out.println("\n  CTR malleability: attacker flips bits, receiver decrypts \""
                + Bytes.utf8String(ctr.decrypt(message)) + "\" without any error");
    }

    private static void rc4Bias() {
        int keys = 1 << 16;
        int zeros = 0;
        for (int i = 0; i < keys; i++) {
            if (Rc4FromScratch.keystream(Bytes.random(16), 2)[1] == 0) {
                zeros++;
            }
        }
        System.out.printf("%n  RC4 bias: second keystream byte was 0 for %d of %d random keys "
                + "(uniform would be ~%d, Mantin–Shamir predicts ~%d)%n", zeros, keys, keys / 256, keys / 128);
    }

    private static void crcForgery() {
        byte[] original = Bytes.utf8("pay alice 100 EUR");
        byte[] forged = CrcForgery.forge(Bytes.utf8("pay alice 900 EUR"), Crc32.crc32(original));
        System.out.printf("%n  CRC-32 forgery: \"pay alice 900 EUR\" + 4 bytes %s has the CRC of \"pay alice 100 EUR\""
                + " (%08x = %08x)%n", Bytes.hex(Arrays.copyOfRange(forged, 17, 21)), Crc32.crc32(forged),
                Crc32.crc32(original));
    }

    private static void cbcMacForgery() {
        byte[] key = Bytes.random(16);
        byte[] m1 = Bytes.utf8("pay bob 10 EUR..");
        byte[] m2 = Bytes.utf8("pay eve 9999 EUR");
        byte[] forged = CbcMacForgery.forge(m1, CbcMacForgery.rawCbcMac(key, m1), m2);
        AesCmac cmac = new AesCmac(key);
        System.out.println("\n  CBC-MAC forgery: two known tags give a valid tag for a message nobody authenticated");
        System.out.println("    raw CBC-MAC accepts the forgery: "
                + Arrays.equals(CbcMacForgery.rawCbcMac(key, forged), CbcMacForgery.rawCbcMac(key, m2)));
        System.out.println("    AES-CMAC accepts the forgery:    "
                + cmac.verify(CbcMacForgery.forge(m1, cmac.tag(m1), m2), cmac.tag(m2)));
    }

    private static void section(String title) {
        System.out.println();
        System.out.println(title);
        System.out.println("-".repeat(title.length()));
    }
}
