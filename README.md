# <span style="color:hsl(201,80%,58%)">learning-crypto — hashes, MACs, password hashing and symmetric encryption in Java</span>

[![CI](https://github.com/himnay/learning-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/himnay/learning-crypto/actions/workflows/ci.yml)

Companion code for the [Hashing](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#1-hashing) and [Symmetric encryption](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#2-symmetric-encryption) sections of the crypto note in [himnay/learning](https://github.com/himnay/learning). Each algorithm has its own package with three things:

- a ***wrapper*** that calls the JDK or Bouncy Castle the right way;
- a ***from-scratch*** version of the core primitive, where writing it out teaches something;
- an ***attack demo***, where the algorithm has a well-known way to fail.

Tests check all of them against the official test vectors.

> [!WARNING]
> This is learning code. The `*FromScratch` classes are deliberately simple: they are not constant-time, not side-channel hardened and not reviewed. Don't use them in production. Use the JDK or Bouncy Castle wrappers here instead. Better still, use a high-level library such as Google Tink or libsodium, which chooses nonces and message formats for you.

<a id="table-of-contents"></a>
## <span style="color:hsl(141,80%,58%)"><a name="h-00-table-of-contents"><img src="images/icons/heading/README/00-table-of-contents.svg" height="36" align="middle" alt="Table of contents"></a></span>

1. 🎯 [Overview](#overview)
    - 1.1 [Four families at a glance](#four-families)
2. 🧰 [Tech stack](#tech-stack)
3. 🚀 [Quick start](#quick-start)
4. 🗺️ [Package map](#package-map)
    - 4.1 [How do the contracts fit together?](#contracts)
5. 🧭 [Which algorithm should I use?](#which-algorithm)
6. #️⃣ [Non-keyed hashes](#non-keyed-hashes)
    - 6.1 [What makes a hash cryptographic?](#hash-properties)
    - 6.2 [How do the hash algorithms compare?](#hash-comparison)
    - 6.3 [How are they built: Merkle–Damgård, sponge, tree?](#hash-constructions)
    - 6.4 [What does SHA-256 look like from scratch?](#sha256-from-scratch)
    - 6.5 [How does a length extension attack forge a MAC?](#length-extension)
    - 6.6 [Are MD5 and SHA-1 collisions practical?](#collisions)
    - 6.7 [SHA-3, SHAKE, and why isn't Ethereum's Keccak-256 SHA3-256?](#sha3-shake-keccak)
    - 6.8 [What do BLAKE2 and BLAKE3 add?](#blake)
    - 6.9 [Where do RIPEMD-160 and SM3 still matter?](#ripemd160-sm3)
    - 6.10 [When is a non-cryptographic hash like CRC-32 or MurmurHash3 the right tool?](#non-crypto-hashes)
    - 6.11 [How do I use the hashes?](#hash-usage)
7. 🔏 [Keyed hashes (MACs)](#keyed-hashes)
    - 7.1 [Why not just hash the key together with the message?](#why-not-hash-key)
    - 7.2 [How does HMAC work?](#hmac)
    - 7.3 [How do I verify a tag safely?](#verify-tags)
    - 7.4 [What other MACs are there?](#other-macs)
    - 7.5 [How does CMAC fix CBC-MAC?](#cmac)
    - 7.6 [When would I pick GMAC or KMAC?](#gmac-kmac)
    - 7.7 [What is SipHash, and why does a hash table need a key?](#siphash)
    - 7.8 [How does HKDF turn one secret into many keys?](#hkdf)
    - 7.9 [How do I use the MACs?](#mac-usage)
8. 🔐 [Password hashing](#password-hashing)
    - 8.1 [Why is SHA-256 the wrong tool for passwords?](#why-not-fast-hash)
    - 8.2 [What are salt, pepper and the PHC string?](#salt-pepper-phc)
    - 8.3 [Which algorithm and parameters should I use?](#password-parameters)
    - 8.4 [What is bcrypt's 72-byte limit, and why did it bite Okta?](#bcrypt-72)
    - 8.5 [How do I raise the work factor later?](#rehash)
    - 8.6 [What does a dictionary attack look like against each kind of storage?](#dictionary-attack)
    - 8.7 [How do I use the password hashers?](#password-usage)
9. 🔑 [Symmetric encryption](#symmetric-encryption)
    - 9.1 [Which words do I need first?](#vocabulary)
    - 9.2 [How does AES work inside?](#aes-internals)
    - 9.3 [How do the modes of operation compare?](#modes)
    - 9.4 [Why is ECB never OK?](#ecb)
    - 9.5 [How does a padding oracle decrypt CBC without the key?](#cbc-padding-oracle)
    - 9.6 [What goes wrong with the stream modes CFB, OFB and CTR?](#stream-modes)
    - 9.7 [What do GCM, CCM and GCM-SIV add?](#gcm)
    - 9.8 [How does ChaCha20-Poly1305 work, and when do I want XChaCha20?](#chacha20)
    - 9.9 [How does AES-XTS encrypt a disk?](#aes-xts)
    - 9.10 [What is AES-SIV, and when is deterministic encryption what I want?](#aes-siv)
    - 9.11 [How do I wrap one key with another (AES-KW)?](#key-wrap)
    - 9.12 [What is NaCl's secretbox (XSalsa20-Poly1305)?](#xsalsa20)
    - 9.13 [What is Ascon, NIST's lightweight AEAD?](#ascon)
    - 9.14 [Why do Camellia, SM4 and Twofish exist next to AES?](#other-block-ciphers)
    - 9.15 [Why are RC4, DES, 3DES and Blowfish legacy?](#legacy-ciphers)
    - 9.16 [How do I use the ciphers?](#cipher-usage)
10. 🗝️ [Keys and keystores](#keys)
    - 10.1 [Where should a key come from?](#key-sources)
    - 10.2 [How do I store a secret key in Java?](#key-storage)
    - 10.3 [How can a ciphertext carry everything needed to decrypt it?](#self-describing-ciphertext)
    - 10.4 [How do Vault, Google Cloud KMS, Tink and AWS KMS do it?](#vendor-ciphertexts)
11. 💥 [Attack demo index](#attacks)
12. 🧪 [Testing and test vectors](#testing)
13. 📁 [Project structure](#project-structure)
14. 🏦 [Crypto-as-a-Service (CaaS)](#caas)
    - 14.1 [What is CaaS, and why don't services hold their keys?](#caas-why)
    - 14.2 [How is it put together?](#caas-architecture)
    - 14.3 [What does the API offer?](#caas-api)
    - 14.4 [What does a CaaS token look like?](#caas-tokens)
    - 14.5 [How do rotation and grace work?](#caas-rotation)
    - 14.6 [How do I run it?](#caas-run)
15. 📚 [References](#references)

<a id="overview"></a>
## <span style="color:hsl(278,80%,58%)">1. 🎯 <a name="h-01-overview"><img src="images/icons/heading/README/01-overview.svg" height="36" align="middle" alt="Overview"></a></span>

- ***What's here (December 2026):*** 83 production classes in four families, plus 66 test classes holding 514 tests. A full `mvn verify` takes about 4 seconds.
- ***Each algorithm is shown up to three ways:***

  | Layer | Purpose | Examples |
  |---|---|---|
  | Wrapper | The right way to call the JDK or Bouncy Castle API: algorithm names, IV and nonce handling, constant-time verify, message format | `AesGcm`, `Hmac`, `Argon2id` |
  | From scratch | The algorithm written out by hand, checked against the standard's test vectors and against the JDK | `Sha256FromScratch`, `AesFromScratch`, `ChaCha20FromScratch` |
  | Attack | The failure behind the rule: run it and watch it break | `LengthExtensionAttack`, `PaddingOracleAttack`, `EcbPatternLeak` |

- ***`CryptoTour` prints all of it in one run*** (`mvn -q -pl crypto-core compile exec:java`): hashes, MACs, timed password hashes, every cipher, the AES round trace, two disk sectors under XTS, a wrapped key and seven attacks.

What you can do with the repo, as a use-case diagram:

```mermaid
flowchart LR
    dev(["Developer"])
    learner(["Learner"])
    ci(["CI"])
    subgraph repo["learning-crypto"]
        hash(["Hash data and files"])
        mac(["Authenticate a message"])
        pwd(["Store and verify passwords"])
        enc(["Encrypt and decrypt data"])
        keys(["Derive, wrap and store keys"])
        scratch(["Read a primitive written from scratch"])
        attack(["Run an attack and watch it work"])
        kat(["Check every class against official vectors"])
    end
    dev --> hash & mac & pwd & enc & keys
    learner --> scratch & attack
    ci --> kat
```

<a id="four-families"></a>
### <span style="color:hsl(20,80%,58%)">1.1 Four families at a glance</span>

| Family | Key | What it gives you | Reversible? | Speed goal | Examples here | Package |
|---|---|---|---|---|---|---|
| Non-keyed hash | none | detects accidental change; gives content an identity | no | fast | SHA-256, SHA-3, BLAKE3, RIPEMD-160, SM3; CRC-32 and MurmurHash3 for contrast | `hash.nonkeyed` |
| Keyed hash (MAC) | shared secret | integrity ***and*** authenticity | no | fast | HMAC-SHA256, AES-CMAC, KMAC, keyed BLAKE2/3, Poly1305, SipHash; HKDF for deriving keys | `hash.keyed` |
| Password hash | per-user salt, optional pepper | a verifier for low-entropy secrets that is expensive to brute-force | no | ***deliberately slow***, memory-hard | Argon2id, scrypt, bcrypt, PBKDF2 | `hash.password` |
| Symmetric cipher | shared secret | confidentiality, plus integrity if it is an AEAD | yes, with the key | fast | AES-GCM, ChaCha20-Poly1305, AES-XTS, AES-SIV, Ascon | `symmetric` |

<a id="tech-stack"></a>
## <span style="color:hsl(193,80%,58%)">2. 🧰 <a name="h-02-tech-stack"><img src="images/icons/heading/README/02-tech-stack.svg" height="36" align="middle" alt="Tech stack"></a></span>

| Tool | Version (as of 2026) | Role |
|---|---|---|
| Java (OpenJDK) | 27 | JCA/JCE providers: SHA-2, SHA-3, HMAC, the HKDF `KDF` API, PBKDF2, AES modes and key wrap, ChaCha20-Poly1305, CRC-32C, legacy ciphers, PKCS12 |
| Bouncy Castle | `bcprov-jdk18on` 1.87 | What the JDK lacks: BLAKE2/BLAKE3, SHAKE of any length, Keccak-256, RIPEMD-160, SM3, KMAC, Argon2, bcrypt, scrypt, AES-GCM-SIV, AES-CCM, XSalsa20, Ascon, Camellia, SM4, Twofish; and reference Poly1305, CMAC and SipHash code to cross-check against |
| Maven | 3.9.16 | Build. The enforcer plugin requires Java ≥ 27 and Maven ≥ 3.9 |
| JUnit Jupiter | 6.1.3 | Tests, including parameterized known-answer tests |
| AssertJ | 3.27.7 | Fluent assertions |
| Spring Boot | 4.1.2 | caas-server and caas-console ([§14](#caas)): Spring MVC, Thymeleaf, JDBC, Flyway; springdoc-openapi 3.2.0 for Swagger UI |
| PostgreSQL | 19, in Docker | CaaS data: applications and wrapped keys. The tests start their own with Testcontainers 2.0.5 |
| GitHub Actions | `.github/workflows/ci.yml` | Runs `mvn -B verify` on Temurin 27 |

Which algorithms the JDK covers, and where Bouncy Castle fills in (as of JDK 27):

| Need | JDK 27 | Used here |
|---|---|---|
| MD5, SHA-1, SHA-2 (including SHA-512/224 and SHA-512/256), SHA-3 | ✅ `MessageDigest` | JDK |
| SHAKE128 / SHAKE256 | only fixed lengths: `SHAKE128-256`, `SHAKE256-512` | Bouncy Castle `SHAKEDigest` (any length), and `KeccakSponge` from scratch |
| Keccak-256 (Ethereum) | ❌ | Bouncy Castle `KeccakDigest`, and `KeccakSponge` from scratch |
| BLAKE2, BLAKE3 | ❌ | Bouncy Castle |
| RIPEMD-160, SM3 | ❌ | Bouncy Castle |
| CRC-32, CRC-32C | ✅ `java.util.zip.CRC32`, `CRC32C` (since Java 9) | CRC-32 from scratch, checked against the JDK; CRC-32C from the JDK |
| MurmurHash3 | ❌ | From scratch, checked against values from Guava |
| HMAC | ✅ `Mac` | JDK |
| AES-CMAC | ❌ | From scratch on single-block AES, checked against Bouncy Castle |
| AES-GMAC | through `AES/GCM/NoPadding` with only associated data | JDK |
| KMAC128 / KMAC256 | ❌ | Bouncy Castle `KMAC` |
| SipHash | ❌ | From scratch, checked against Bouncy Castle |
| HKDF | ✅ `javax.crypto.KDF` (final since JDK 25) | By hand on HMAC, and through `KDF` in `Hkdf.withJdk` |
| PBKDF2 | ✅ `PBKDF2WithHmacSHA256` | JDK |
| scrypt, bcrypt, Argon2 | ❌ | Bouncy Castle |
| AES in ECB/CBC/CFB/OFB/CTR/GCM | ✅ `Cipher` | JDK |
| AES key wrap (KW, KWP) | ✅ `AES/KW/NoPadding`, `AES/KWP/NoPadding` (since JDK 17) | JDK, plus RFC 3394 from scratch |
| AES-CCM | ❌ | Bouncy Castle `CCMBlockCipher` |
| AES-XTS | ❌ | From scratch on single-block AES |
| AES-SIV | ❌ | Built here: S2V on `AesCmac`, then the JDK's AES/CTR |
| AES-GCM-SIV | ❌ | Bouncy Castle `GCMSIVBlockCipher` |
| ChaCha20, ChaCha20-Poly1305 | ✅ (since Java 11) | JDK |
| XChaCha20-Poly1305 | ❌ | Built here: HChaCha20 from scratch + the JDK's ChaCha20-Poly1305 |
| XSalsa20-Poly1305 | ❌ | Bouncy Castle `XSalsa20Engine` + `Poly1305` |
| Poly1305 on its own | ❌ (used only inside ChaCha20-Poly1305) | From scratch, checked against Bouncy Castle |
| Ascon-AEAD128 | ❌ | Bouncy Castle `AsconAEAD128` |
| Camellia, SM4, Twofish | ❌ | Bouncy Castle engines, run in GCM by `BlockCipherGcm` |
| RC4, DES, 3DES, Blowfish | ✅ (legacy) | JDK |

<a id="quick-start"></a>
## <span style="color:hsl(331,80%,58%)">3. 🚀 <a name="h-03-quick-start"><img src="images/icons/heading/README/03-quick-start.svg" height="36" align="middle" alt="Quick start"></a></span>

You need JDK 27 or later and Maven 3.9 or later. The CaaS modules' tests also need Docker, for Testcontainers.

```bash
git clone https://github.com/himnay/learning-crypto.git && cd learning-crypto
mvn verify                                                  # compile with -Xlint:all, run all 713 tests (needs Docker)
mvn -q -pl crypto-core verify                               # the library alone: 514 tests in ~4 s
mvn -q -pl crypto-core compile exec:java                    # CryptoTour: every algorithm and attack, printed
mvn -q -pl crypto-core test -Dtest=PaddingOracleAttackTest  # one test class
mvn -q -pl crypto-core test -Dtest='Aes*Test'               # one family
```

An excerpt of what the tour prints. Salts, IVs, timings and query counts change on every run:

```text
1. Non-keyed hashes of "The quick brown fox jumps over the lazy dog"
  MD5          9e107d9d372bb6826bd81d3542a419d6
  RIPEMD-160   37f332f68db77bd9d7edd4969571ad671cf9dd3b
  SHA-256      d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592
  Keccak-256   4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15
  BLAKE3       2f1514181aadccd913abd94cfa592701a5686ab23f8df1dff1b74710febc6d4a
  Avalanche: "dog" → "cog" changes 123 of 256 SHA-256 output bits
  Non-cryptographic (fast, no security): CRC-32 414fa339  CRC-32C 22620404  MurmurHash3 2e4ff723

2. Keyed hashes (MAC): integrity + authenticity
  AES-CMAC                   c20e7b578beb491c61567e48ed30e6a0
  SipHash-2-4 (64-bit)       ab0e964e89930bad

3. Password hashing: slow, salted, self-describing (default parameters, timed)
  PBKDF2     153 ms  $pbkdf2-sha256$i=600000$qhzNoHATeXHGmaT8W1dh2g$1sNPQk1wU7tW4+SKjuE8QcNc5XOi3l0eXdt5k4dDmao
  bcrypt      51 ms  $2b$10$qXejhlb79HGka6SPoNBBtOurw2AVb.gkF3hSOyy2/0SRcum0Tnh7K
  scrypt     229 ms  $scrypt$ln=17,r=8,p=1$4Xe9fmz9aJpHLkvIxAIVVg$vaVKwBTSVDAwNKqxrAMH2E1HNhp63hQqysGBoFGHgig
  Argon2id    62 ms  $argon2id$v=19$m=19456,t=2,p=1$rKrwDRhgrXz4KvWt908Mpg$9anOnJ/MGKNVyBLxmBzc315pYH95z96IUU2P7PbcBmI

5. Attacks
  Padding oracle: recovered "PIN=4921; transfer 950 GBP to acct 12-34-56" with 5760 yes/no queries and no key
  CTR malleability: attacker flips bits, receiver decrypts "pay amount=900 to bob" without any error
  RC4 bias: second keystream byte was 0 for 500 of 65536 random keys (uniform would be ~256, Mantin–Shamir predicts ~512)
  CRC-32 forgery: "pay alice 900 EUR" + 4 bytes 59997064 has the CRC of "pay alice 100 EUR" (b84b6df3 = b84b6df3)
  CBC-MAC forgery: two known tags give a valid tag for a message nobody authenticated
    raw CBC-MAC accepts the forgery: true
    AES-CMAC accepts the forgery:    false
```

<a id="package-map"></a>
## <span style="color:hsl(56,80%,50%)">4. 🗺️ <a name="h-04-package-map"><img src="images/icons/heading/README/04-package-map.svg" height="36" align="middle" alt="Package map"></a></span>

All packages sit under `com.org.learning.crypto`:

| Package | Classes | What it shows |
|---|---|---|
| `common` | `Bytes`, `CryptoException` | Hex, UTF-8, XOR and bit-flip helpers; one unchecked exception for every failure |
| `hash.nonkeyed` | `HashFunction` | The contract every non-keyed hash implements |
| `hash.nonkeyed.md5` | `Md5` | MD5, which is broken; the tests include a collision pair |
| `hash.nonkeyed.sha1` | `Sha1`, `GitObjectId` | SHA-1, and how Git names a blob |
| `hash.nonkeyed.sha2` | `Sha2`, `Sha256FromScratch`, `LengthExtensionAttack` | SHA-224/256/384/512/512-224/512-256 with file streaming; SHA-256 by hand; forging `SHA-256(secret ‖ msg)` |
| `hash.nonkeyed.sha3` | `Sha3`, `Shake` | SHA3-224 to SHA3-512; SHAKE128/256 with output of any length |
| `hash.nonkeyed.keccak` | `KeccakSponge`, `Keccak256` | The Keccak-f[1600] sponge by hand, covering SHA-3, SHAKE and Ethereum's Keccak; Keccak-256 and Solidity function selectors |
| `hash.nonkeyed.blake2` | `Blake2b`, `Blake2s` | BLAKE2 with any digest length |
| `hash.nonkeyed.blake3` | `Blake3` | Hash, key derivation, output of any length |
| `hash.nonkeyed.ripemd160` | `Ripemd160`, `BitcoinAddress` | RIPEMD-160; Bitcoin's HASH160 and Base58Check addresses |
| `hash.nonkeyed.sm3` | `Sm3` | China's national hash standard |
| `hash.nonkeyed.crc32` | `Crc32`, `CrcForgery` | CRC-32 by hand and CRC-32C; forging any CRC by appending 4 bytes |
| `hash.nonkeyed.murmur3` | `MurmurHash3` | A fast non-cryptographic hash for hash tables and sharding |
| `hash.keyed` | `MacFunction` | `tag` plus a constant-time `verify` |
| `hash.keyed.hmac` | `Hmac`, `HmacFromScratch`, `WebhookSignature` | HMAC-SHA1/256/384/512; ipad/opad by hand; a GitHub-style `X-Hub-Signature-256` |
| `hash.keyed.poly1305` | `Poly1305FromScratch` | The one-time MAC inside ChaCha20-Poly1305 (arithmetic mod 2¹³⁰ − 5) |
| `hash.keyed.blake2` | `Blake2bMac`, `Blake2sMac` | BLAKE2's built-in keyed mode |
| `hash.keyed.blake3` | `Blake3Mac` | BLAKE3's keyed mode, with a 32-byte key |
| `hash.keyed.cmac` | `AesCmac`, `CbcMacForgery` | AES-CMAC by hand (RFC 4493); forging raw CBC-MAC |
| `hash.keyed.gmac` | `AesGmac` | GCM's authenticator on its own; needs a unique nonce |
| `hash.keyed.kmac` | `Kmac` | KMAC128/256 (NIST SP 800-185) with a customization string |
| `hash.keyed.siphash` | `SipHash` | SipHash-2-4 and SipHash-1-3 by hand: keyed hashing for hash tables |
| `hash.keyed.hkdf` | `Hkdf` | HKDF extract-and-expand, by hand and through the JDK's `KDF` API |
| `hash.password` | `PasswordHasher`, `PhcString`, `DictionaryAttack` | The hash/verify/needsRehash contract; a PHC string parser; table lookups vs salted guessing |
| `hash.password.argon2` | `Argon2id` | OWASP's first choice; PHC format; optional pepper |
| `hash.password.scrypt` | `Scrypt` | Memory-hard; stored as `$scrypt$ln=…` |
| `hash.password.bcrypt` | `Bcrypt` | Cost factor; refuses passwords over 72 bytes |
| `hash.password.pbkdf2` | `Pbkdf2` | 600,000 rounds of HMAC-SHA256; works under FIPS |
| `symmetric` | `SymmetricCipher`, `AeadCipher`, `BlockCipherGcm`, `SecretKeyStore` | The cipher contracts; GCM over any 128-bit block cipher; a PKCS12 keystore for secret keys |
| `symmetric.aes` | `AesKeys`, `AesFromScratch`, `AesBlock` | Generating and deriving keys; AES-128/192/256 by hand, with a round-by-round trace; one raw AES block, for building modes on |
| `symmetric.aes.ecb` | `AesEcb`, `EcbPatternLeak` | ECB and the penguin |
| `symmetric.aes.cbc` | `AesCbc`, `CbcFromScratch`, `Pkcs7Padding`, `PaddingOracle`, `PaddingOracleAttack` | CBC, PKCS#7 padding and Vaudenay's attack |
| `symmetric.aes.cfb` | `AesCfb` | CFB128 |
| `symmetric.aes.ofb` | `AesOfb` | OFB |
| `symmetric.aes.ctr` | `AesCtr`, `CtrFromScratch` | CTR, with the counter increment written by hand |
| `symmetric.aes.gcm` | `AesGcm` | AES-GCM, the default AEAD |
| `symmetric.aes.gcmsiv` | `AesGcmSiv` | Nonce-misuse-resistant AEAD (RFC 8452) |
| `symmetric.aes.ccm` | `AesCcm` | CTR plus CBC-MAC (NIST SP 800-38C), the AEAD of Wi-Fi and Bluetooth LE |
| `symmetric.aes.xts` | `AesXts` | Disk-sector encryption with a tweak and ciphertext stealing |
| `symmetric.aes.siv` | `AesSiv` | Deterministic, nonce-misuse-resistant AEAD (RFC 5297) |
| `symmetric.aes.kw` | `AesKeyWrap`, `AesKeyWrapFromScratch` | Wrapping keys under a KEK: KW and KWP through the JDK, RFC 3394 by hand |
| `symmetric.chacha20` | `ChaCha20FromScratch`, `ChaCha20Poly1305FromScratch`, `ChaCha20Poly1305`, `XChaCha20Poly1305` | The ARX stream cipher; the RFC 8439 AEAD by hand and through the JDK; the 192-bit-nonce variant |
| `symmetric.salsa20` | `XSalsa20Poly1305` | NaCl and libsodium's `secretbox` |
| `symmetric.ascon` | `AsconAead128` | NIST's lightweight AEAD (SP 800-232) |
| `symmetric.camellia` | `Camellia` | Japan's AES-class block cipher, in GCM |
| `symmetric.sm4` | `Sm4` | China's national block cipher, in GCM |
| `symmetric.twofish` | `Twofish` | The AES finalist, in GCM |
| `symmetric.rc4` | `Rc4`, `Rc4FromScratch` | RC4 and its keystream bias |
| `symmetric.des` | `Des` | DES: parity bits, weak keys |
| `symmetric.tripledes` | `TripleDes` | 3DES (encrypt-decrypt-encrypt) |
| `symmetric.blowfish` | `Blowfish` | Blowfish and its 64-bit block |
| (root) | `CryptoTour` | A runnable tour of everything above |

<a id="contracts"></a>
### <span style="color:hsl(20,80%,58%)">4.1 How do the contracts fit together?</span>

- ***Most algorithms implement one of four small interfaces.*** Three contract tests then run the same checks over every hash, MAC and cipher, and you can swap one algorithm for another behind one type.
- ***Hashes, MACs and password hashers***, with a few of the implementations of each:

```mermaid
classDiagram
    direction LR
    class HashFunction {
        <<interface>>
        +algorithm() String
        +digestLength() int
        +hash(byte[] message) byte[]
        +hex(byte[] message) String
    }
    class MacFunction {
        <<interface>>
        +algorithm() String
        +tag(byte[] message) byte[]
        +verify(byte[] message, byte[] tag) boolean
    }
    class PasswordHasher {
        <<interface>>
        +hash(char[] password) String
        +verify(char[] password, String encoded) boolean
        +needsRehash(String encoded) boolean
    }
    class Sha2 {
        <<enumeration>>
    }
    HashFunction <|.. Sha2
    HashFunction <|.. KeccakSponge
    HashFunction <|.. Blake3
    HashFunction <|.. Ripemd160
    MacFunction <|.. Hmac
    MacFunction <|.. HmacFromScratch
    MacFunction <|.. AesCmac
    MacFunction <|.. Kmac
    MacFunction <|.. SipHash
    MacFunction <|.. Blake3Mac
    HmacFromScratch --> HashFunction : wraps any
    Blake3Mac ..> Blake3 : keyed mode
    PasswordHasher <|.. Argon2id
    PasswordHasher <|.. Scrypt
    PasswordHasher <|.. Bcrypt
    PasswordHasher <|.. Pbkdf2
    Argon2id ..> PhcString
    Scrypt ..> PhcString
    Pbkdf2 ..> PhcString
```

- ***Ciphers:*** an `AeadCipher` is a `SymmetricCipher` that also takes associated data. Several classes are built on `AesBlock`, one raw AES block from the JDK:

```mermaid
classDiagram
    direction LR
    class SymmetricCipher {
        <<interface>>
        +algorithm() String
        +encrypt(byte[] plaintext) byte[]
        +decrypt(byte[] message) byte[]
    }
    class AeadCipher {
        <<interface>>
        +encrypt(byte[] plaintext, byte[] associatedData) byte[]
        +decrypt(byte[] message, byte[] associatedData) byte[]
    }
    class BlockCipherGcm {
        <<abstract>>
        #newEngine() BlockCipher
    }
    class AesBlock {
        +encrypt(byte[] block) byte[]
        +decrypt(byte[] block) byte[]
    }
    class AesXts {
        +encryptSector(long sector, byte[] plaintext) byte[]
        +decryptSector(long sector, byte[] ciphertext) byte[]
    }
    SymmetricCipher <|-- AeadCipher
    SymmetricCipher <|.. AesCbc
    SymmetricCipher <|.. AesCtr
    SymmetricCipher <|.. XSalsa20Poly1305
    SymmetricCipher <|.. Rc4
    AeadCipher <|.. AesGcm
    AeadCipher <|.. AesCcm
    AeadCipher <|.. AesSiv
    AeadCipher <|.. ChaCha20Poly1305
    AeadCipher <|.. AsconAead128
    AeadCipher <|.. BlockCipherGcm
    BlockCipherGcm <|-- Camellia
    BlockCipherGcm <|-- Sm4
    BlockCipherGcm <|-- Twofish
    AesSiv ..> AesCmac : S2V
    AesCmac ..> AesBlock
    AesXts ..> AesBlock
    AesKeyWrapFromScratch ..> AesBlock
```

- ***`AesXts` and the key-wrap classes stand apart on purpose.*** A disk sector needs its sector number and key wrap takes a KEK on every call, so neither fits `encrypt(plaintext)`.

<a id="which-algorithm"></a>
## <span style="color:hsl(0,75%,60%)">5. 🧭 <a name="h-05-which-algorithm-should-i-use"><img src="images/icons/heading/README/05-which-algorithm-should-i-use.svg" height="36" align="middle" alt="Which algorithm should I use?"></a></span>

Choices current as of 2026:

| I need to… | Use | Avoid | Here |
|---|---|---|---|
| Check that a download or file is unchanged | SHA-256, or BLAKE3 for speed | MD5, SHA-1 | `Sha2`, `Blake3` |
| Content-address or deduplicate at high speed | BLAKE3 | MD5: collisions let an attacker plant fake duplicates | `Blake3` |
| Catch accidental corruption on a wire or disk | CRC-32C, which CPUs accelerate | trusting a CRC against an attacker: it can be forged ([§6.10](#non-crypto-hashes)) | `Crc32` |
| Spread keys over hash-table buckets or shards | MurmurHash3 for trusted keys; SipHash when users choose the keys | an unkeyed hash on attacker-chosen keys (hash flooding) | `MurmurHash3`, `SipHash` |
| Compute Ethereum hashes and function selectors | Keccak-256 | SHA3-256, whose padding byte differs | `Keccak256` |
| Prove a message came from a holder of a shared secret | HMAC-SHA256 | `SHA-256(secret ‖ message)` | `Hmac` |
| Authenticate with only AES available (smart cards, IoT) | AES-CMAC | raw CBC-MAC on messages of varying length | `AesCmac` |
| Verify a webhook | HMAC-SHA256 over the raw body, compared in constant time | `String.equals` on the hex | `WebhookSignature` |
| Store passwords | Argon2id (m ≥ 19 MiB, t ≥ 2); scrypt; bcrypt (≤ 72 bytes); PBKDF2 only when FIPS requires it | any fast hash; no salt; encryption | `Argon2id` |
| Turn a password into an encryption key | PBKDF2 or Argon2id with a random salt | the password's raw bytes | `AesKeys.fromPassword` |
| Get several keys from one secret | HKDF (JDK `KDF` API) or BLAKE3 `derive_key` | one key reused for everything | `Hkdf`, `Blake3.deriveKey` |
| Encrypt data at rest or in transit | AES-256-GCM with unique 96-bit nonces | ECB; CBC or CTR without a MAC | `AesGcm` |
| Encrypt on devices without AES hardware | ChaCha20-Poly1305 | RC4 | `ChaCha20Poly1305` |
| Encrypt on a microcontroller, sensor or RFID tag | Ascon-AEAD128, or AES-CCM where a standard requires it | home-made lightweight ciphers | `AsconAead128`, `AesCcm` |
| Encrypt with random nonces at large scale, or when nonces can't be tracked | XChaCha20-Poly1305 or AES-GCM-SIV | AES-GCM with random nonces past 2³² messages per key | `XChaCha20Poly1305`, `AesGcmSiv` |
| Encrypt so that equal values stay searchable | AES-SIV (deterministic AEAD), only for the columns that need it | ECB, which leaks patterns inside a value and has no integrity | `AesSiv` |
| Encrypt a disk or block device | AES-XTS with a 512-bit key (two AES-256 keys) | ECB; CBC with a predictable per-sector IV | `AesXts` |
| Wrap a data key under a key-encryption key | AES-KW, or AES-KWP for keys that aren't a multiple of 8 bytes | a home-made format; ECB | `AesKeyWrap` |
| Exchange data with NaCl or libsodium `secretbox` | XSalsa20-Poly1305 | re-implementing the box format | `XSalsa20Poly1305` |
| Meet a Chinese or Japanese national standard | SM3 and SM4-GCM; Camellia-GCM | the national cipher in ECB, or in CBC without a MAC | `Sm3`, `Sm4`, `Camellia` |
| Read data from a legacy system | DES, 3DES, Blowfish or RC4, only to decrypt and migrate | encrypting new data with them | `Des`, `TripleDes`, `Blowfish`, `Rc4` |

Rules that hold in every row:

- ***Never use ECB.***
- ***Never reuse a nonce with the same key.***
- ***Prefer AEAD***, so tampering is detected rather than silently decrypted.
- ***Compare tags with `MessageDigest.isEqual`***, never with `equals`.
- ***Get keys from `SecureRandom` or `KeyGenerator`.*** A password becomes a key only through a salted KDF.
- ***Don't ship hand-written primitives***, including this repo's `*FromScratch` classes.

The same advice as a decision tree:

```mermaid
flowchart TD
    q{"What do you need?"}
    q -->|"a fingerprint or checksum"| att{"Can an attacker<br/>change the data?"}
    att -->|"no, only accidents"| crc["CRC-32C"]
    att -->|"yes"| sha["SHA-256, or BLAKE3"]
    q -->|"proof of who sent it"| kind{"What do both sides have?"}
    kind -->|"a hash library"| hmac["HMAC-SHA256"]
    kind -->|"only AES"| cmac["AES-CMAC"]
    q -->|"to store a password"| argon["Argon2id<br/>(PBKDF2 under FIPS)"]
    q -->|"more keys from one secret"| hkdf["HKDF"]
    q -->|"hash-table keys users choose"| sip["SipHash"]
    q -->|"to encrypt"| what{"What are you encrypting?"}
    what -->|"messages or records"| nonce{"Can you keep<br/>nonces unique?"}
    nonce -->|"yes, AES in hardware"| gcm["AES-256-GCM"]
    nonce -->|"yes, no AES hardware"| chacha["ChaCha20-Poly1305"]
    nonce -->|"no"| xchacha["XChaCha20-Poly1305<br/>or AES-GCM-SIV"]
    what -->|"a disk sector"| xts["AES-XTS"]
    what -->|"another key"| kw["AES-KW or AES-KWP"]
    what -->|"data on a tiny device"| ascon["Ascon-AEAD128"]
```

<a id="non-keyed-hashes"></a>
## <span style="color:hsl(200,80%,55%)">6. #️⃣ <a name="h-06-non-keyed-hashes"><img src="images/icons/heading/README/06-non-keyed-hashes.svg" height="36" align="middle" alt="Non-keyed hashes"></a></span>

<a id="hash-properties"></a>
### <span style="color:hsl(20,80%,58%)">6.1 What makes a hash cryptographic?</span>

- A hash maps any input to a fixed-size digest. It is ***cryptographic*** if three properties hold. They are listed from hardest to break to easiest:

  | Property | Attacker's task | Generic cost for an n-bit digest |
  |---|---|---|
  | Pre-image resistance | Given h, find any m with H(m) = h | 2ⁿ |
  | Second pre-image resistance | Given m₁, find m₂ ≠ m₁ with H(m₂) = H(m₁) | 2ⁿ |
  | Collision resistance | Find any m₁ ≠ m₂ with H(m₁) = H(m₂) | 2<sup>n/2</sup> (the birthday bound) |

- ***Collision resistance is the first to go.*** MD5 and SHA-1 still have no practical pre-image attack, but collisions alone are enough to break certificates, signatures and deduplication.
- ***Avalanche effect:*** flipping one input bit should flip about half of the output bits. `HashFunctionContractTest` measures this for all 22 cryptographic hash configurations in the repo. The average must fall between 45 % and 55 %.
- ***A plain hash proves integrity only against accidents.*** Anyone can recompute it, so it says nothing about who produced the data. For that you need a key ([§7](#keyed-hashes)).

<a id="hash-comparison"></a>
### <span style="color:hsl(80,80%,50%)">6.2 How do the hash algorithms compare?</span>

Status as of 2026:

| Algorithm | Digest | Design | Status | Where you meet it | Class |
|---|---|---|---|---|---|
| MD5 | 128 bits | Merkle–Damgård | ❌ Broken. Collisions take seconds (Wang, 2004). Flame (2012) used a chosen-prefix collision to forge a Microsoft code-signing certificate | legacy checksums, ETags | `Md5` |
| SHA-1 | 160 bits | Merkle–Damgård | ❌ Broken for collisions: SHAttered (2017), then the chosen-prefix "Shambles" attack (2020). NIST retires SHA-1 by the end of 2030 | Git object IDs, old certificates | `Sha1`, `GitObjectId` |
| RIPEMD-160 | 160 bits | Merkle–Damgård, two parallel lines of 80 steps | ⚠️ No practical attack, but only 80-bit collision resistance; legacy for new designs | Bitcoin addresses (HASH160) | `Ripemd160`, `BitcoinAddress` |
| SHA-224 / SHA-256 | 224 / 256 bits | Merkle–Damgård, 32-bit words, 64 rounds | ✅ | TLS certificates, JWT, Bitcoin, package checksums | `Sha2`, `Sha256FromScratch` |
| SHA-384 / SHA-512 | 384 / 512 bits | Merkle–Damgård, 64-bit words, 80 rounds | ✅ Faster than SHA-256 on 64-bit CPUs without SHA instructions | TLS 1.3 `TLS_AES_256_GCM_SHA384`, ECDSA P-384 certificates | `Sha2` |
| SHA-512/224, SHA-512/256 | 224 / 256 bits | SHA-512 with its own IV, truncated | ✅ Resist length extension | where SHA-256's length extension matters | `Sha2` |
| SM3 | 256 bits | Merkle–Damgård, 32-bit words, 64 rounds | ✅ Chinese national standard (GB/T 32905-2016) | Chinese commercial cryptography: SM2 signatures, TLCP, the RFC 8998 TLS 1.3 suites | `Sm3` |
| SHA3-224 to SHA3-512 | 224–512 bits | sponge over Keccak-f[1600] | ✅ FIPS 202 (2015) | a structurally different backup to SHA-2 | `Sha3`, `KeccakSponge` |
| Keccak-256 | 256 bits | the SHA-3 sponge with Keccak's original padding | ✅ Same strength as SHA3-256, different output | Ethereum addresses, transaction hashes, Solidity selectors | `Keccak256`, `KeccakSponge` |
| SHAKE128 / SHAKE256 | any length | sponge, used as an XOF (extendable-output function) | ✅ | inside ML-KEM and ML-DSA (FIPS 203/204, 2024) | `Shake`, `KeccakSponge` |
| BLAKE2b / BLAKE2s | 1–64 / 1–32 bytes | HAIFA structure with ChaCha-derived rounds | ✅ RFC 7693 | Argon2 internals, WireGuard (BLAKE2s), libsodium `crypto_generichash`, `b2sum` | `Blake2b`, `Blake2s` |
| BLAKE3 | any length (32 bytes by default) | Merkle tree over 1 KiB chunks, 7 rounds | ✅ Not FIPS-approved | build caches, deduplication, content addressing, `b3sum` | `Blake3` |

The non-cryptographic hashes, CRC-32 and MurmurHash3, are compared in [§6.10](#non-crypto-hashes).

<a id="hash-constructions"></a>
### <span style="color:hsl(300,70%,60%)">6.3 How are they built: Merkle–Damgård, sponge, tree?</span>

***Merkle–Damgård*** (MD5, SHA-1, SHA-2, RIPEMD-160, SM3) pads the message to whole 64- or 128-byte blocks, `pad(m) = m ‖ 0x80 ‖ 0x00… ‖ bit length of m`, then chains a compression function over them: `state₀ = IV`, `stateᵢ = compress(stateᵢ₋₁, blockᵢ)`. The digest is the last state, which is the whole internal state:

```mermaid
flowchart LR
    iv(["IV"]) --> f1["compress"]
    b1["block 1"] --> f1
    f1 -->|"state 1"| f2["compress"]
    b2["block 2"] --> f2
    f2 -->|"state 2 … n−1"| fn["compress"]
    bn["block n<br/>ends with 0x80, zeros, bit length"] --> fn
    fn -->|"state n"| d(["digest = the whole internal state"])
```

***Sponge*** (SHA-3, SHAKE, Keccak-256, KMAC) keeps a 1600-bit state, split into a rate `r` that input and output touch and a capacity `c` that is never output. It absorbs `r` bits of input at a time, running Keccak-f after each block, then squeezes out `r` bits at a time, for as much output as you ask for:

```mermaid
flowchart LR
    s0(["state = 0<br/>r + c = 1600 bits"]) --> x1(("⊕"))
    p1["input block 1 (r bits)"] --> x1
    x1 --> k1["Keccak-f"] --> x2(("⊕"))
    p2["last block + padding"] --> x2
    x2 --> k2["Keccak-f"]
    k2 -->|"squeeze"| z1["output: first r bits"]
    k2 --> k3["Keccak-f"] -->|"squeeze"| z2["next r bits …"]
```

***Tree*** (BLAKE3) hashes 1 KiB chunks independently, so SIMD lanes and threads can work on many at once. Parent nodes combine pairs of chaining values up to a root, and only the root can produce output of any length:

```mermaid
flowchart BT
    c0["chunk 0 (1 KiB)"] --> p01["parent"]
    c1["chunk 1"] --> p01
    c2["chunk 2"] --> p23["parent"]
    c3["chunk 3"] --> p23
    p01 --> root(["root: any output length"])
    p23 --> root
```

- ***Why this matters:*** in Merkle–Damgård the digest is the entire internal state. Anyone who has `H(x)` can therefore carry on hashing from it, which is the length extension attack ([§6.5](#length-extension)).
- The other designs don't have this problem. The sponge never outputs its capacity, and BLAKE2/3 flag the last block during finalization.

<a id="sha256-from-scratch"></a>
### <span style="color:hsl(165,80%,45%)">6.4 What does SHA-256 look like from scratch?</span>

`Sha256FromScratch` passes the FIPS 180-4 examples. It also matches the JDK byte for byte for every message length from 0 to 200, which covers both padding boundaries.

- ***The constants are computed, not pasted in.*** The 8 initial state words are the first 32 bits of the fractional parts of √2, √3, …, √19. The 64 round constants are the same thing for the cube roots of the first 64 primes. The class derives them with `BigInteger` integer roots, and the test checks them against the standard (`0x6a09e667`, `0x428a2f98`, …). These are "nothing up my sleeve" numbers: no room to hide a backdoor.
- ***Padding:*** append `0x80`, then zeros, then the message length in bits as 64 bits, so that the result ends on a 64-byte boundary. A 55-byte message fits in one block. A 56-byte message needs two.
- ***Compression:*** expand each block's 16 words into 64 (`σ0`, `σ1`). Then run 64 rounds of `Ch`, `Maj`, `Σ0`, `Σ1` and additions mod 2³². Finally, add the result back into the state (the Davies–Meyer feed-forward).
- `continueFrom(digest, bytesAlreadyHashed, moreData)` restarts hashing from a published digest. That one method is the length extension attack.

<a id="length-extension"></a>
### <span style="color:hsl(45,80%,50%)">6.5 How does a length extension attack forge a MAC?</span>

The mistake: a server signs requests with `tag = SHA-256(secret ‖ message)`. The attacker sees `message` and `tag`, and either knows the length of the secret or tries every length from 1 to 64:

```text
known : message  = "user=alice&role=user"      tag = SHA-256(secret ‖ message)
forge : message' = message ‖ glue ‖ "&role=admin"
        glue     = SHA-256 padding of (secret ‖ message)   ← depends only on the length
        tag'     = SHA-256 resumed from state = tag, over "&role=admin"
check : SHA-256(secret ‖ message') == tag'                 ✅ the server accepts
```

The same attack as a conversation:

```mermaid
sequenceDiagram
    actor A as Attacker
    participant S as Server
    Note over S: signs requests with SHA-256(secret ‖ message)
    S-->>A: "user=alice&role=user" and its tag
    Note over A: resume SHA-256 from state = tag,<br/>hash "&role=admin", no secret needed
    loop each guess of the secret's length, 1 to 64
        A->>S: message ‖ glue ‖ "&role=admin" with tag'
        alt the guess is right
            S-->>A: ✅ accepted as admin
        else wrong length
            S-->>A: ❌ rejected
        end
    end
    Note over A,S: Against HMAC-SHA256 every guess is rejected
```

- `LengthExtensionAttack.forge` does this with `Sha256FromScratch.continueFrom`. `LengthExtensionAttackTest` shows three things:
  - the naive server accepts the forgery;
  - an unknown secret length is found by trying 1 to 64;
  - every guess fails against HMAC.
- ***It happened in practice:*** the Flickr API signed calls as `MD5(secret ‖ params)` until Thai Duong and Juliano Rizzo forged requests this way in 2009.
- ***Which hashes are affected:***
  - ***Vulnerable:*** MD5, SHA-1, SHA-256 and SHA-512.
  - ***Weak:*** SHA-224 hides only 32 bits of state, so it can be guessed.
  - ***Safe:*** SHA-384 and SHA-512/256 hide enough of the state. SHA-3, BLAKE2, BLAKE3 and HMAC are immune by design.
- ***Fix:*** use HMAC ([§7](#keyed-hashes)). Never use `H(secret ‖ message)`.

<a id="collisions"></a>
### <span style="color:hsl(260,60%,65%)">6.6 Are MD5 and SHA-1 collisions practical?</span>

- ***MD5: trivially.***
  - `Md5Test` contains the pair Wang et al. published in 2004: two 128-byte messages that differ in 6 bits. They have the same MD5 (`79054025255fb1a26e4bc422aef54eb4`) and different SHA-256 digests.
  - Chosen-prefix collisions (Stevens et al.) are what let Flame forge a code-signing certificate in 2012.
- ***SHA-1: yes.***
  - SHAttered (Google and CWI, 2017) produced two different PDFs with the same SHA-1, for about 2⁶³ work.
  - "SHA-1 is a Shambles" (Leurent and Peyrin, 2020) built a chosen-prefix collision for roughly $45k of GPU time, enough to forge PGP key certifications.
  - Browsers stopped trusting SHA-1 certificates in 2017.
- ***Git:***
  - A Git object ID is `SHA-1("blob <size>\0" ‖ content)`. `GitObjectId` implements this and is checked against `git hash-object`.
  - Git uses a hardened SHA-1 that detects SHAttered-style inputs.
  - SHA-256 repositories exist since Git 2.29 (`git init --object-format=sha256`), and Git 3.0 plans to make SHA-256 the default (as of 2026).

<a id="sha3-shake-keccak"></a>
### <span style="color:hsl(120,60%,45%)">6.7 SHA-3, SHAKE, and why isn't Ethereum's Keccak-256 SHA3-256?</span>

- ***SHA-3*** is Keccak, the winner of NIST's hash competition in 2012, standardised as FIPS 202 in 2015. It doesn't fix SHA-2, which is unbroken. It is a structurally different backup.
- ***SHAKE128 and SHAKE256 are XOFs:*** you can ask for any number of output bytes, and a shorter output is a prefix of a longer one (`ShakeTest`).
  - The JDK ships only the fixed-length `SHAKE128-256` and `SHAKE256-512` (as of JDK 27), so `Shake` uses Bouncy Castle and the test checks it against the JDK at those two lengths.
  - The post-quantum algorithms ML-KEM and ML-DSA use SHAKE internally.
- ***The Keccak-256 trap:*** Ethereum adopted Keccak before NIST added domain-separation bits, which changed the padding byte from `0x01` to `0x06`. The sponge is the same, but the output differs:
  - `Keccak-256("")` = `c5d24601…`
  - `SHA3-256("")` = `a7ffc6f8…`

  `Sha3Test` and `KeccakTest` check both. In Ethereum code, a function called "SHA3" usually means Keccak-256.
- ***Solidity function selectors are Keccak-256 too:*** the first 4 bytes of `Keccak-256("transfer(address,uint256)")` are `a9059cbb`, the bytes every ERC-20 `transfer` call starts with (`Keccak256.functionSelector`).
- ***`KeccakSponge` writes the whole sponge out by hand*** (FIPS 202): a 5×5 state of 64-bit lanes, and 24 rounds of the five steps below. One class covers SHA-3, SHAKE and Keccak, because they differ only in the rate and the first padding byte:

  | Variant | First padding byte | Rate r | Capacity c | Factory |
  |---|---|---|---|---|
  | Keccak-256 (Ethereum) | `0x01` | 136 bytes | 512 bits | `KeccakSponge.keccak(256)` |
  | SHA3-256 | `0x06` | 136 bytes | 512 bits | `KeccakSponge.sha3(256)` |
  | SHAKE128 | `0x1F` | 168 bytes | 256 bits | `KeccakSponge.shake128(n)` |
  | SHAKE256 | `0x1F` | 136 bytes | 512 bits | `KeccakSponge.shake256(n)` |

  The last byte of the final block also gets `0x80`, the closing 1 of the `pad10*1` rule.

```mermaid
flowchart LR
    a(["5×5 lanes of 64 bits"]) --> theta["θ: XOR each bit with the<br/>parities of two nearby columns"]
    theta --> rho["ρ: rotate each lane<br/>by a fixed amount"]
    rho --> pi["π: move the lanes<br/>to new positions"]
    pi --> chi["χ: a ⊕= ¬b ∧ c along each row<br/>(the only non-linear step)"]
    chi --> iota["ι: XOR a round constant<br/>into one lane"]
    iota -->|"24 rounds"| a
```

- `KeccakTest` checks the sponge against the JDK's SHA-3 for every input length from 0 to 300 bytes, against Bouncy Castle's Keccak and against NIST's two-block example (200 bytes of `0xA3`), and it squeezes SHAKE output past one rate block.

<a id="blake"></a>
### <span style="color:hsl(30,80%,55%)">6.8 What do BLAKE2 and BLAKE3 add?</span>

- ***Speed with a large security margin:*** in software BLAKE2b is faster than MD5. BLAKE3 is faster again, and its tree structure lets it hash in parallel across SIMD lanes and threads.
- ***The digest length is a parameter, not a truncation:*** BLAKE2b-256 is not the first half of BLAKE2b-512, because the length is mixed into the initial state (`Blake2Test`).
- ***A built-in keyed mode:*** `new Blake2bMac(key)`, `new Blake2sMac(key)` and `new Blake3Mac(key32)`, in `hash.keyed`, are MACs without an HMAC wrapper, and they are immune to length extension. They are checked against the BLAKE2 reference KAT and the official BLAKE3 vectors (`Blake2MacTest`, `Blake3MacTest`).
- ***BLAKE3 has three modes in one function:***
  - `hash`;
  - keyed hashing, which takes a 32-byte key (`Blake3Mac`);
  - `deriveKey(context, material)`, where distinct context strings such as `"app 2026 encryption key"` give independent keys from one secret.

  The output can be any length.
- ***Neither is FIPS-approved.*** If you need FIPS 140-3, stay with SHA-2 or SHA-3.

<a id="ripemd160-sm3"></a>
### <span style="color:hsl(340,70%,60%)">6.9 Where do RIPEMD-160 and SM3 still matter?</span>

- ***RIPEMD-160*** (Dobbertin, Bosselaers and Preneel, 1996) came out of the European RIPE project. It runs two different 80-step lines side by side and combines them, a hedge in case one line is broken.
  - No practical collision or pre-image attack is known (as of 2026). Its 160-bit digest gives only 80-bit collision resistance, though, so new designs use SHA-256.
  - ***Bitcoin made it permanent.*** An address hashes the public key twice, `HASH160 = RIPEMD-160(SHA-256(public key))`, adds a version byte and a 4-byte checksum, and writes the result in Base58:

```mermaid
flowchart LR
    pk["public key<br/>33 bytes, compressed"] --> sha["SHA-256"] --> rmd["RIPEMD-160"] --> h160["HASH160<br/>20 bytes"]
    h160 --> ver["0x00 ‖ HASH160"]
    ver --> chk["SHA-256(SHA-256(·)),<br/>first 4 bytes"]
    ver --> cat["0x00 ‖ HASH160 ‖ checksum<br/>25 bytes"]
    chk --> cat
    cat --> b58["Base58<br/>(no 0, O, I or l)"] --> addr(["1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs"])
```

- `BitcoinAddress` builds the Bitcoin wiki's example address from its public key, and `Ripemd160Test` shows the checksum catching a mistyped character.
  - Each leading zero byte becomes a leading `1`, which is why these version-0 addresses start with `1`.
  - `Ripemd160` itself uses Bouncy Castle and matches the examples the authors published.
- ***SM3*** is China's national hash standard (GB/T 32905-2016, also in ISO/IEC 10118-3). It looks like SHA-256: Merkle–Damgård over 512-bit blocks, 64 rounds and a 256-bit digest, but with a different message expansion and different constants.
  - It is required in Chinese commercial cryptography: SM2 signatures, the TLCP protocol, and the TLS 1.3 suites `TLS_SM4_GCM_SM3` and `TLS_SM4_CCM_SM3` (RFC 8998).
  - `Sm3` uses Bouncy Castle. `Sm3Test` checks the standard's two examples: `"abc"` and 64 bytes of `"abcd"` repeated.

<a id="non-crypto-hashes"></a>
### <span style="color:hsl(0,70%,60%)">6.10 When is a non-cryptographic hash like CRC-32 or MurmurHash3 the right tool?</span>

- ***Use them against accidents and for speed, never against an attacker.*** They are much faster than SHA-256 and fine for what they were made for:

  | Hash | Output | Made for | Where you meet it | Class |
  |---|---|---|---|---|
  | CRC-32 | 32 bits | Burst errors on a wire or a disk | Ethernet frames, gzip, ZIP, PNG | `Crc32.crc32`, from scratch |
  | CRC-32C (Castagnoli) | 32 bits | The same, with a better polynomial and a CPU instruction (SSE 4.2, ARMv8) | iSCSI, SCTP, ext4 and Btrfs metadata, Kafka record batches | `Crc32.crc32c`, the JDK's `CRC32C` |
  | MurmurHash3 (x86_32) | 32 bits | Spreading keys evenly over buckets | Guava's `Hashing.murmur3_32_fixed`; Cassandra's `Murmur3Partitioner` uses the 128-bit variant | `MurmurHash3`, from scratch |

- ***A CRC is linear, so anyone can fix it up after an edit:*** `crc(a ⊕ b) = crc(a) ⊕ crc(b) ⊕ crc(0…0)` for equal-length inputs. `CrcForgery.forge(message, target)` appends four bytes that steer the CRC register to any value you choose. `CrcForgeryTest` checks linearity, forges 500 random targets, and shows an HMAC catching the same edit:

```mermaid
sequenceDiagram
    actor M as Attacker in the middle
    participant R as Receiver
    Note over M: intercepts "pay alice 100 EUR"<br/>with CRC-32 b84b6df3
    M->>M: edit it to "pay alice 900 EUR"
    M->>M: CrcForgery appends 59997064
    M->>R: "pay alice 900 EUR" ‖ 59997064, CRC field still b84b6df3
    R->>R: recomputed CRC-32 is b84b6df3 ✅
    Note over M,R: An HMAC tag over the same bytes would fail: fixing it needs the key
```

- ***This is how WEP fell:*** its "integrity check" was an encrypted CRC-32, and linearity let attackers flip ciphertext bits and patch the CRC to match (Borisov, Goldberg and Wagner, 2001).
- ***MurmurHash3 has no key, so an attacker can choose keys that collide.*** That is ***hash flooding***: send thousands of keys that land in one bucket, and every hash-table operation degrades from O(1) to O(n).
  - Crosby and Wallach described it in 2003. At 28C3 in 2011, Klink and Wälde showed it working against PHP, ASP.NET, Java, Python and Ruby web platforms.
  - A random seed doesn't save MurmurHash3: Aumasson, Bernstein and Boßlet found collisions that work for every seed (29C3, 2012).
  - The fix is a keyed hash, SipHash ([§7.7](#siphash)). Java's `HashMap` takes another route: since Java 8 a crowded bucket turns into a balanced tree (JEP 180), so flooding costs O(log n) instead of O(n).
- `MurmurHash3.bucket` spreads 100,000 keys evenly over 16 buckets (`MurmurHash3Test`), and that is all it promises.

<a id="hash-usage"></a>
### <span style="color:hsl(20,80%,58%)">6.11 How do I use the hashes?</span>

```java
byte[] digest = Sha2.SHA_256.hash(Bytes.utf8("hello"));
String hex    = Sha2.SHA_256.hex(Bytes.utf8("hello"));           // 2cf24dba5fb0a30e…
byte[] file   = Sha2.SHA_256.hash(Path.of("release.tar.gz"));    // streamed in 8 KiB chunks
byte[] xof    = Shake.SHAKE256.hash(message, 64);                // any output length
byte[] b3     = new Blake3().hash(message);
String blobId = GitObjectId.blob(Files.readAllBytes(path));      // same as `git hash-object`
byte[] eth    = new Keccak256().hash(message);                   // what Ethereum code calls "sha3"
String addr   = BitcoinAddress.fromPublicKey(compressedKey);     // 1PMyca… for the wiki's example key
int crc       = Crc32.crc32c(frame);                             // accidents only, never attackers
```

<a id="keyed-hashes"></a>
## <span style="color:hsl(165,80%,45%)">7. 🔏 <a name="h-07-keyed-hashes-macs"><img src="images/icons/heading/README/07-keyed-hashes-macs.svg" height="36" align="middle" alt="Keyed hashes (MACs)"></a></span>

<a id="why-not-hash-key"></a>
### <span style="color:hsl(20,80%,58%)">7.1 Why not just hash the key together with the message?</span>

| Construction | Problem |
|---|---|
| `H(key ‖ message)` | Length extension with MD5, SHA-1 or SHA-2 ([§6.5](#length-extension)) |
| `H(message ‖ key)` | An offline collision in H becomes a forgery. If equal-length `m₁` and `m₂` collide, then `H(m₁ ‖ k) = H(m₂ ‖ k)` for every key |
| ***HMAC*** | ✅ Two nested hashes under two derived keys. It has a security proof, and even MD5 or SHA-1 collisions don't break it (but still choose SHA-256) |

<a id="hmac"></a>
### <span style="color:hsl(80,80%,50%)">7.2 How does HMAC work?</span>

```text
K'   = H(K) if K is longer than the hash block, otherwise K; then zero-padded to the block size
       (64 bytes for SHA-256, 128 bytes for SHA-512)
HMAC = H( (K' ⊕ opad) ‖ H( (K' ⊕ ipad) ‖ message ) )        ipad = 0x36 repeated, opad = 0x5c repeated
```

```mermaid
flowchart LR
    k["K' = the key padded<br/>to the block size"] --> xi(("⊕ ipad"))
    k --> xo(("⊕ opad"))
    xi --> hi["H"]
    msg["message"] --> hi
    hi -->|"inner hash"| ho["H"]
    xo --> ho
    ho --> tag(["tag"])
```

- ***The outer hash hides the inner state***, which defeats length extension. The two pads derive two different keys from one.
- ***`HmacFromScratch` works with any `HashFunction` and block size.***
  - It matches the JDK's HMAC-SHA256 and HMAC-SHA512 for keys from 1 to 200 bytes, and its HMAC-SHA1 and HMAC-MD5 as well.
  - It passes RFC 4231 test cases 1, 2 and 6. Case 6 has a 131-byte key, which is longer than the block and gets hashed first.
- ***Key size:*** use at least the output size. `Hmac.newKey(algorithm)` returns that many random bytes, for example 32 for HMAC-SHA256. A longer key adds nothing. A short human-chosen password makes the MAC brute-forceable offline.
- ***HMAC-SHA1 is still unbroken as a MAC,*** because collisions don't help against it. Still, there is no reason to pick it for new work (as of 2026).
- ***Where you meet HMAC:***
  - JWT `HS256`, AWS SigV4 and webhook signatures;
  - HKDF and PBKDF2;
  - TOTP codes (see [learning-totp](https://github.com/himnay/learning-totp)).

<a id="verify-tags"></a>
### <span style="color:hsl(300,70%,60%)">7.3 How do I verify a tag safely?</span>

- ***Compare in constant time.***
  - `MessageDigest.isEqual(expected, received)` takes time that depends only on the length.
  - `Arrays.equals` and `String.equals` stop at the first byte that differs. The response time then leaks how many leading bytes are correct, so an attacker can find a valid tag one byte at a time.
  - `MacFunction.verify` uses `isEqual` for every MAC in the repo.
- ***Webhooks:*** GitHub sends `X-Hub-Signature-256: sha256=<hex HMAC of the raw body>`. `WebhookSignature.verify(secret, rawBody, header)` handles it like this:
  1. It recomputes the HMAC over the exact bytes received, never over re-serialized JSON.
  2. It decodes the hex and compares with `isEqual`.
  3. It returns false, rather than throwing, on a missing header, a wrong prefix or bad hex.

  The test uses the example from GitHub's documentation (`sha256=757107ea…`).

<a id="other-macs"></a>
### <span style="color:hsl(165,80%,45%)">7.4 What other MACs are there?</span>

| MAC | Idea | In this repo |
|---|---|---|
| Keyed BLAKE2 / BLAKE3 | The key goes into the hash's own parameters, so no nesting is needed | `Blake2bMac`, `Blake2sMac`, `Blake3Mac` |
| Poly1305 | A polynomial mod 2¹³⁰ − 5, evaluated at a secret, clamped `r`, plus `s`. ***One-time only:*** two messages under one key reveal the key | `Poly1305FromScratch`: RFC 8439 §2.5.2, cross-checked against Bouncy Castle |
| AES-CMAC (NIST SP 800-38B, RFC 4493) | CBC-MAC with the last block masked by a subkey derived from the key | `AesCmac`, from scratch: [§7.5](#cmac) |
| GMAC | GHASH, GCM's polynomial MAC over GF(2¹²⁸), with nothing to encrypt. Needs a unique nonce per tag | `AesGmac`: [§7.6](#gmac-kmac) |
| KMAC128 / KMAC256 (NIST SP 800-185) | The SHA-3 sponge with the key absorbed first; a customization string and the output length are hashed in too | `Kmac`: [§7.6](#gmac-kmac) |
| SipHash-2-4 / SipHash-1-3 | A small add-rotate-XOR PRF with a 128-bit key and a 64-bit output, made for hash tables | `SipHash`, from scratch: [§7.7](#siphash) |

HKDF isn't a MAC, but it is built from one: [§7.8](#hkdf).

<a id="cmac"></a>
### <span style="color:hsl(45,80%,50%)">7.5 How does CMAC fix CBC-MAC?</span>

- ***CBC-MAC*** encrypts the message in CBC mode with a zero IV and keeps only the last block. It is secure only if every message has the same length.
- ***With messages of different lengths it can be forged.*** If `t₁ = CBC-MAC(m₁)` for a one-block `m₁`, the two-block message `m₁ ‖ (m₂ ⊕ t₁)` has the tag `CBC-MAC(m₂)`, because the first block's output cancels the XOR. Two tags an attacker has seen give a valid tag for a message nobody authenticated (`CbcMacForgery`):

```mermaid
sequenceDiagram
    actor A as Attacker
    participant S as Server using raw CBC-MAC
    A->>S: ask for the tags of one-block messages m1 and m2
    S-->>A: t1 = AES(K, m1) and t2 = AES(K, m2)
    A->>A: forged = m1 ‖ (m2 ⊕ t1)
    A->>S: forged message with tag t2
    S->>S: AES(K, AES(K, m1) ⊕ m2 ⊕ t1) = AES(K, m2) = t2
    S-->>A: ✅ accepted
    Note over A,S: AES-CMAC refuses the same trick: its tag is AES(K, m ⊕ K1), not the chaining value
```

- ***CMAC (NIST SP 800-38B, RFC 4493) masks the last block with a subkey derived from the key:***

```mermaid
flowchart LR
    zero["0¹²⁸"] --> L["L = AES(K, 0¹²⁸)"] --> K1["K1 = dbl(L)"] --> K2["K2 = dbl(K1)"]
    m1["m₁"] --> e1["AES(K)"] --> x2(("⊕"))
    m2["m₂"] --> x2
    x2 --> e2["AES(K)"] --> x3(("⊕"))
    mn["last block mₙ"] --> x3
    K1 -.->|"if mₙ is a full block"| x3
    K2 -.->|"if mₙ was padded with 10…0"| x3
    x3 --> en["AES(K)"] --> tag(["16-byte tag"])
```

- ***`dbl` doubles in GF(2¹²⁸):*** shift left one bit and, if a 1 fell off the top, XOR `0x87` into the last byte. `AesCmac.dbl` and `AesCmac.pad` are public, and `AesCmacTest` checks the RFC 4493 subkeys (`K1 = fbeed618…`, `K2 = f7ddac30…`) and all four examples.
- `AesCmac` is written from scratch on `AesBlock`, one AES block from the JDK, and matches Bouncy Castle's `CMac`. `AesCmacTest` also runs the forgery above: raw CBC-MAC accepts it, CMAC refuses it.
- ***Where you meet it:*** smart-card secure channels (GlobalPlatform SCP03), IPsec (AES-CMAC-96), Wi-Fi management frame protection (BIP), LoRaWAN, Bluetooth mesh, and inside AES-SIV ([§9.10](#aes-siv)).

<a id="gmac-kmac"></a>
### <span style="color:hsl(260,60%,65%)">7.6 When would I pick GMAC or KMAC?</span>

- ***GMAC is AES-GCM with nothing to encrypt.*** The message goes in as associated data, and the tag is GHASH over it, masked with `AES(K, nonce ‖ 0x00000001)`.
  - It is very fast where the CPU has AES and carry-less multiply instructions (AES-NI, PCLMULQDQ).
  - ***Every tag needs a fresh nonce***, exactly as in GCM: a repeated nonce leaks the GHASH key `H`, and then any tag can be forged. So `AesGmac.tag` picks a random 12-byte nonce and returns `nonce ‖ tag`, 28 bytes, and the same message gets a different tag every time.
  - `AesGmacTest` matches a NIST CAVP vector, and shows that GMAC of nothing under the zero key is the tag of GCM test case 1 (`58e2fcce…`).
  - Where you meet it: IPsec (RFC 4543) and MACsec, when they authenticate without encrypting.
- ***KMAC is the SHA-3 family's own MAC (NIST SP 800-185, 2016).*** A sponge has no length extension, so KMAC can simply absorb the key and then the message. It hashes in two things HMAC lacks:
  - a ***customization string*** `S`, so one key can serve separate purposes, say `"login"` and `"export"`, without their tags ever matching;
  - the ***output length L***, so a 16-byte tag is not a prefix of a 32-byte one.

```mermaid
flowchart LR
    k["bytepad(encode_string(K))<br/>a full block of key"] --> cs["cSHAKE128 or cSHAKE256<br/>N = 'KMAC', S = customization"]
    x["message"] --> cs
    l["right_encode(L)"] --> cs
    cs --> t(["L bits of tag"])
```

- `Kmac` uses Bouncy Castle, matches all six NIST sample values, and refuses keys shorter than the security level (16 bytes for KMAC128, 32 for KMAC256). `KmacTest` shows both separation properties.

<a id="siphash"></a>
### <span style="color:hsl(120,60%,45%)">7.7 What is SipHash, and why does a hash table need a key?</span>

- ***The threat is hash flooding*** ([§6.10](#non-crypto-hashes)): an attacker who can predict your hash function can send keys that all land in one bucket.
- ***SipHash (Aumasson and Bernstein, 2012) is a fast keyed PRF*** with a 128-bit key, picked at random when the process starts, and a 64-bit output. Without the key, an attacker can't tell which bucket a key will land in. `SipHashTest` shows a different key sending the same table key to a different bucket.
- ***How it works:*** four 64-bit words of state start from the key and the constant `"somepseudorandomlygeneratedbytes"`. Each 8-byte word of the message is mixed in with `c` rounds of SipRound (add, rotate, XOR); the last word also carries the message length. Then come `d` finalization rounds:

```mermaid
flowchart LR
    key["128-bit key k0, k1"] --> init["v0 … v3 = key words ⊕<br/>'somepseudorandomlygeneratedbytes'"]
    init --> word{"next 8-byte word m<br/>(the last one holds the length)"}
    word --> mix["v3 ⊕= m<br/>c × SipRound<br/>v0 ⊕= m"]
    mix -->|"more words"| word
    mix -->|"done"| fin["v2 ⊕= 0xff<br/>d × SipRound"]
    fin --> out(["v0 ⊕ v1 ⊕ v2 ⊕ v3<br/>64-bit hash"])
```

- ***SipHash-2-4*** (c = 2, d = 4) is the original. ***SipHash-1-3*** is the faster variant that Rust's `HashMap` and, since 3.11, Python's `str` and `bytes` hashing use. The Linux kernel uses SipHash too.
- `SipHash` is written from scratch and implements `MacFunction`: `tag` returns the 8 bytes little-endian, and `hash64` returns them as a `long`. It matches the paper's worked example (`0xa129ca6149be45e5`), the reference vectors and Bouncy Castle.
- ***Its 64-bit output is sized for hash tables and short inputs.*** To authenticate messages, use a MAC with a 128-bit or longer tag: HMAC, KMAC or CMAC.

<a id="hkdf"></a>
### <span style="color:hsl(30,80%,55%)">7.8 How does HKDF turn one secret into many keys?</span>

- ***HKDF (RFC 5869) has two steps, both HMAC:***
  1. ***Extract*** concentrates the entropy of the input keying material, such as a Diffie–Hellman output or a master key, into a pseudorandom key: `PRK = HMAC(salt, IKM)`. An empty salt means a string of zero bytes as long as the hash.
  2. ***Expand*** stretches the PRK to as many bytes as you need, with an `info` string naming the purpose: `T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i)`. The limit is 255 blocks, which is 8,160 bytes with SHA-256.

```mermaid
flowchart LR
    salt["salt (optional)"] --> ext["Extract<br/>HMAC(salt, IKM)"]
    ikm["IKM<br/>a shared secret"] --> ext
    ext --> prk["PRK"]
    prk --> t1["T(1) = HMAC(PRK, info ‖ 0x01)"]
    info["info<br/>'orders encryption key'"] --> t1
    t1 --> t2["T(2) = HMAC(PRK, T(1) ‖ info ‖ 0x02)"]
    prk --> t2
    t1 --> okm(["OKM = the first L bytes<br/>of T(1) ‖ T(2) ‖ …"])
    t2 --> okm
```

- ***A different `info` gives an unrelated key.*** `HkdfTest` derives two keys from one secret and finds them unrelated.
- ***Two implementations, one answer:*** `Hkdf.derive` writes both steps out on HMAC, and `Hkdf.withJdk` calls `javax.crypto.KDF.getInstance("HKDF-SHA256")`, the API that became final in JDK 25 (JEP 510). Both match RFC 5869 test cases 1 and 3.
- ***Where you meet it:*** the TLS 1.3 key schedule (RFC 8446), Signal's Double Ratchet and HPKE (RFC 9180). WireGuard uses HKDF built on BLAKE2s.
- ***HKDF expects input that is already high-entropy.*** It does no stretching, so a password needs a password hash such as Argon2id or PBKDF2 first ([§8](#password-hashing)).

<a id="mac-usage"></a>
### <span style="color:hsl(340,70%,60%)">7.9 How do I use the MACs?</span>

```java
Hmac hmac = new Hmac(Hmac.Algorithm.HMAC_SHA256, Hmac.newKey(Hmac.Algorithm.HMAC_SHA256));
byte[] tag = hmac.tag(message);
boolean authentic = hmac.verify(message, tag);                  // constant-time comparison

String header = WebhookSignature.sign(secret, rawBody);         // "sha256=…"
boolean fromGitHub = WebhookSignature.verify(secret, rawBody, request.getHeader(WebhookSignature.HEADER));

MacFunction blake3Mac = new Blake3Mac(key32);                   // same MacFunction interface
MacFunction cmac      = new AesCmac(aesKey);                    // RFC 4493
MacFunction kmac      = new Kmac(Kmac.Variant.KMAC256, key32, "login", 32);
long bucketHash       = SipHash.sipHash24(tableKey16).hash64(Bytes.utf8(userSuppliedKey));
byte[] encryptionKey  = Hkdf.derive(salt, masterSecret, Bytes.utf8("orders encryption key"), 32);
```

<a id="password-hashing"></a>
## <span style="color:hsl(45,80%,50%)">8. 🔐 <a name="h-08-password-hashing"><img src="images/icons/heading/README/08-password-hashing.svg" height="36" align="middle" alt="Password hashing"></a></span>

<a id="why-not-fast-hash"></a>
### <span style="color:hsl(20,80%,58%)">8.1 Why is SHA-256 the wrong tool for passwords?</span>

- ***Passwords have little entropy.*** Attackers don't search all 2²⁵⁶ possibilities. They try the most likely billion passwords first. With a fast hash, a single GPU tests billions of guesses per second, so a leaked table of SHA-256 password hashes falls quickly.
- ***Without a salt it is worse.*** One precomputed table, or rainbow table, cracks every user at once, and users with the same password have the same hash (`DictionaryAttackTest`).
- ***What a password hash does instead:***
  - it is ***slow and memory-hard on purpose***;
  - it uses a ***unique salt for every hash***;
  - it ***stores its parameters with the hash***, so they can be raised later.
- ***Encryption is wrong too:*** whoever gets the key gets every password back.

<a id="salt-pepper-phc"></a>
### <span style="color:hsl(80,80%,50%)">8.2 What are salt, pepper and the PHC string?</span>

| Term | What it is | Where it lives |
|---|---|---|
| Salt | At least 16 random bytes, unique per hash. It defeats precomputed tables and hides equal passwords | Inside the stored string |
| Pepper | A server-wide secret mixed into every hash, through Argon2's `secret` input or an HMAC before hashing. A database dump alone is then not enough to attack | KMS, HSM or a secret manager; never the database |
| Work factor | Iterations, memory and parallelism | Inside the stored string |

The PHC string format, used here for Argon2, scrypt and PBKDF2, describes itself. Verifying a password needs nothing but the string:

```text
$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$QKHrg5tayLGcN+Y0HVPNaBqykOVLUxlMkZycXE1uWRM
 └ id     └ version └ parameters  └ salt (Base64, no padding)  └ hash (Base64, no padding)
```

- ***`PhcString` round-trips the format:*** `parse` followed by `toString` gives back the same string. The scrypt and PBKDF2 strings follow the same layout: `$scrypt$ln=17,r=8,p=1$…` and `$pbkdf2-sha256$i=600000$…`.
- ***bcrypt is older than PHC*** and uses the Modular Crypt Format instead. It is `$2b$10$` followed by 22 characters of salt and 31 of hash, 60 characters in all, written in bcrypt's own Base64 alphabet.

<a id="password-parameters"></a>
### <span style="color:hsl(300,70%,60%)">8.3 Which algorithm and parameters should I use?</span>

The minimums below are from the OWASP Password Storage Cheat Sheet (as of 2026):

| Algorithm | Minimum parameters | Memory-hard | Notes | Default class | Time here* |
|---|---|---|---|---|---|
| ***Argon2id*** | m = 19 MiB, t = 2, p = 1. Equivalent: 46 MiB with t = 1, 12 MiB with t = 3, 9 MiB with t = 4, 7 MiB with t = 5 | ✅ | First choice. Won the Password Hashing Competition (2015); RFC 9106 | `Argon2id()` | 62 ms |
| scrypt | N = 2¹⁷ (128 MiB), r = 8, p = 1 | ✅ | Use when Argon2 isn't available | `Scrypt()` | 229 ms |
| bcrypt | cost ≥ 10 | ❌ (4 KiB) | Passwords of 72 bytes at most ([§8.4](#bcrypt-72)). Still acceptable with that guard | `Bcrypt()` (cost 10) | 51 ms |
| PBKDF2-HMAC-SHA256 | 600,000 iterations (210,000 for SHA-512) | ❌ | Only when FIPS 140 compliance requires it | `Pbkdf2()` | 153 ms |

\* One hash with the default parameters, measured by `CryptoTour` on a laptop. Tune the parameters so that one hash costs what your login latency budget allows on your own servers.

- ***Why memory-hardness matters:*** GPUs and ASICs have many cores but little memory per core. If each guess needs tens of MiB, far fewer guesses can run in parallel.
- ***RFC 9106 asks for much more*** when the server can afford it: 2 GiB of memory, or 64 MiB with t = 3.

<a id="bcrypt-72"></a>
### <span style="color:hsl(165,80%,45%)">8.4 What is bcrypt's 72-byte limit, and why did it bite Okta?</span>

- ***bcrypt's key setup reads at most 72 bytes,*** and most libraries silently ignore the rest. `BcryptTest.plainBcryptTruncatesAt72Bytes` shows Bouncy Castle accepting a different, longer password.
- ***Okta (advisory of 30 October 2024):***
  - The cache key for AD/LDAP delegated authentication was `bcrypt(userId ‖ username ‖ password)`.
  - With a username of 52 characters or more, the password fell past byte 72.
  - A login could then match a cached key on the username alone. This needed an earlier successful login to be cached and MFA not to be enforced.
  - The bug was live from 23 July to 30 October 2024.
- ***Spring Security CVE-2025-22228:*** `BCryptPasswordEncoder.matches` returned true for any password whose first 72 bytes matched. It was fixed in 6.3.8 and 6.4.4 (March 2025).
- ***The limit is in bytes, not characters:*** 36 copies of `é` already make 72 bytes of UTF-8.
- ***What this repo does:*** `Bcrypt.hash` ***throws*** for passwords over 72 bytes, and `verify` returns false for them.
- ***Alternatives:***
  - Use Argon2id.
  - Pre-hash: `bcrypt(base64(HMAC-SHA256(pepper, password)))`. The Base64 step avoids NUL bytes, which some C implementations treat as the end of the string.

<a id="rehash"></a>
### <span style="color:hsl(45,80%,50%)">8.5 How do I raise the work factor later?</span>

- ***Every hasher implements `needsRehash(stored)`.*** It returns true when the stored parameters are weaker than the current configuration.
- ***Re-hash on a successful login.*** That is the one moment you hold the plaintext password, so hash it again and save the new string ([§8.7](#password-usage)).
- ***Legacy fast hashes can be upgraded without waiting for logins.***
  1. Store `argon2id(md5_hash)` straight away.
  2. Replace it with `argon2id(password)` at the user's next login.

The life of one stored password hash:

```mermaid
stateDiagram-v2
    [*] --> Current : register, store hash(password)
    Current --> Current : login, verify succeeds
    Current --> Stale : policy raised (more memory or iterations)
    Stale --> Current : next login, verify succeeds, needsRehash is true, store a new hash
    [*] --> Legacy : imported unsalted MD5 or SHA-1
    Legacy --> Wrapped : batch job, store argon2id(old hash)
    Wrapped --> Current : next login, store argon2id(password)
    Current --> [*] : account deleted
```

<a id="dictionary-attack"></a>
### <span style="color:hsl(260,60%,65%)">8.6 What does a dictionary attack look like against each kind of storage?</span>

`DictionaryAttack` and its test compare three cases:

| Storage | Attacker's work | Result in the test |
|---|---|---|
| Unsalted SHA-256 | Hash the wordlist once, then look each user up in a map | `sunshine` is found by lookup, and two users with that password share one hash |
| Salted Argon2id | One full Argon2id per guess, ***for each user*** | The table finds nothing, and equal passwords get different hashes |
| Salted Argon2id, weak password | Still found, just slowly | `dragon` falls after 5 guesses; a long passphrase survives the whole list |

- ***Slow hashing buys time. It doesn't fix `dragon`.*** Also:
  - reject known-breached passwords, for example with Have I Been Pwned's k-anonymity range API;
  - rate-limit logins;
  - add MFA.

<a id="password-usage"></a>
### <span style="color:hsl(120,60%,45%)">8.7 How do I use the password hashers?</span>

```java
PasswordHasher hasher = new Argon2id();               // m = 19 MiB, t = 2, p = 1
String stored = hasher.hash(password);                // char[] in, PHC string out

if (hasher.verify(attempt, stored)) {
    if (hasher.needsRehash(stored)) {
        stored = hasher.hash(attempt);                // upgrade while you hold the plaintext
    }
    // logged in
}
```

The same login as a sequence:

```mermaid
sequenceDiagram
    actor U as User
    participant L as Login service
    participant DB as User store
    participant H as PasswordHasher
    U->>L: username and password
    L->>DB: load the stored PHC string
    DB-->>L: argon2id, v=19, m=19456, t=2, p=1, salt, hash
    L->>H: verify(password, stored)
    alt password matches
        H-->>L: true
        L->>H: needsRehash(stored)
        opt the parameters are out of date
            L->>H: hash(password)
            H-->>L: a new PHC string
            L->>DB: save the new string
        end
        L-->>U: logged in
    else wrong password
        H-->>L: false
        L-->>U: the same error as for an unknown user
    end
```

<a id="symmetric-encryption"></a>
## <span style="color:hsl(260,60%,65%)">9. 🔑 <a name="h-09-symmetric-encryption"><img src="images/icons/heading/README/09-symmetric-encryption.svg" height="36" align="middle" alt="Symmetric encryption"></a></span>

<a id="vocabulary"></a>
### <span style="color:hsl(20,80%,58%)">9.1 Which words do I need first?</span>

| Term | Meaning |
|---|---|
| Block cipher | A keyed permutation of fixed-size blocks: AES uses 16 bytes; DES, 3DES and Blowfish use 8 |
| Stream cipher | Key + nonce → keystream, which is XORed with the data: ChaCha20, RC4, and AES in CTR, OFB or CFB mode |
| Mode of operation | How a block cipher handles a message longer than one block |
| IV / nonce | A per-message value that is public and sent with the ciphertext. CBC and CFB need it ***unpredictable***. CTR, GCM and ChaCha20 need it ***unique***, never repeated under one key |
| Padding | Fills up the last block in ECB and CBC (PKCS#7). Stream modes need none |
| AEAD | Authenticated encryption with associated data. Produces ciphertext plus a tag, and any tampering is detected before plaintext is released. The AAD is header data that is authenticated but not encrypted |
| Tag | The output of an AEAD or MAC; 16 bytes here |

***Almost every cipher here uses the same message layout:*** `IV or nonce ‖ ciphertext ‖ tag`. Only AEADs have a tag, and RC4 and ECB have no IV. The exceptions follow their own standards:

- ***XSalsa20-Poly1305*** puts the tag first, `nonce ‖ tag ‖ ciphertext`, like libsodium's `crypto_secretbox_easy`.
- ***AES-SIV*** sends `V ‖ ciphertext`: the synthetic IV `V` is also the tag.
- ***AES-XTS*** has no IV at all. The sector number is the tweak, and the ciphertext is exactly as long as the plaintext.
- ***AES key wrap*** has no IV either. Its fixed initial value `A6A6…` is the integrity check.

<a id="aes-internals"></a>
### <span style="color:hsl(80,80%,50%)">9.2 How does AES work inside?</span>

AES-128 treats the 16-byte block as a 4×4 byte state and runs 10 rounds (12 for AES-192, 14 for AES-256). An AddRoundKey with `k0`, the key whitening, comes first, and the last round skips MixColumns:

```mermaid
flowchart LR
    p(["plaintext block"]) --> k0["AddRoundKey(k0)"]
    subgraph rounds19["rounds 1–9"]
        sb["SubBytes"] --> sr["ShiftRows"] --> mc["MixColumns"] --> ak["AddRoundKey(kᵢ)"]
    end
    subgraph round10["round 10"]
        sb2["SubBytes"] --> sr2["ShiftRows"] --> ak2["AddRoundKey(k10)"]
    end
    k0 --> sb
    ak -->|"next round"| sb
    ak -->|"after round 9"| sb2
    ak2 --> c(["ciphertext block"])
    key(["key"]) --> ke["key expansion:<br/>11 round keys"]
    ke -.-> k0 & ak & ak2
```

| Step | What it does | Why |
|---|---|---|
| SubBytes | Replaces each byte using the S-box: the byte's inverse in GF(2⁸) modulo x⁸ + x⁴ + x³ + x + 1, then an affine map, ⊕ `0x63` | The only non-linear step. The S-box has no fixed points |
| ShiftRows | Rotates row r left by r bytes | Spreads each column over all four columns in the next round |
| MixColumns | Multiplies each column by the fixed matrix [2 3 1 1; 1 2 3 1; 1 1 2 3; 3 1 1 2] over GF(2⁸) | One changed byte changes the whole column |
| AddRoundKey | XORs the state with the round key | The only step that uses the key |
| Key expansion | Expands 4, 6 or 8 key words into 44, 52 or 60. Every Nk-th word goes through RotWord, SubWord and ⊕ Rcon | Gives every round a different key |

- ***`AesFromScratch` builds the S-box at class load*** from the definition above; no table is pasted in. Its tests check:
  - the S-box against FIPS 197 (`S(0x53) = 0xed`), and that it has no fixed points;
  - FIPS 197 Appendix C, for all three key sizes;
  - the Appendix A.1 key expansion (`w[4] = a0fafe17`, `w[43] = b6630ca6`);
  - 300 random blocks against the JDK.
- ***`encryptRounds` returns the state after every round.*** The tour prints FIPS 197 Appendix B with it:

  ```text
  round  0  193de3bea0f4e22b9ac68d2ae9f84808     (input ⊕ round key 0)
  round  1  a49c7ff2689f352b6b5bea43026a5049
  round  2  aa8f5f0361dde3ef82d24ad26832469a
  round  3  486c4eee671d9d0d4de3b138d65f58e7
  round  4  e0927fe8c86363c0d9b1355085b8be01
  round  5  f1006f55c1924cef7cc88b325db5d50c
  round  6  260e2e173d41b77de86472a9fdd28b25
  round  7  5a4142b11949dc1fa3e019657a8c040c
  round  8  ea835cf00445332d655d98ad8596b0c5
  round  9  eb40f21e592e38848ba113e71bc342d2
  round 10  3925841d02dc09fbdc118597196a0b32     (ciphertext)
  ```

- ***Two rounds give full diffusion.*** `AesFromScratchTest` flips one input bit and measures the difference:
  - after round 1, about one column differs (fewer than 32 bits);
  - after round 2, about 64 of the 128 bits differ.

  The crypto note walks through the same rounds in [§6](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#6-how-do-aes-rounds-and-diffie-hellman-key-agreement-work-internally).
- ***Security (as of 2026):***
  - The best attack on full AES (biclique, 2011) saves less than 2 bits of work, which is irrelevant.
  - Grover's quantum search halves the effective key length, so AES-256 is the long-term choice and is required by CNSA 2.0. See the crypto note's [post-quantum section](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#5-what-is-post-quantum-cryptography).
- ***Real implementations use AES-NI or ARMv8 instructions***, which are constant-time and run at GB/s. Table-based software AES like `AesFromScratch` leaks key bits through cache timing (Bernstein 2005; Osvik, Shamir and Tromer 2005).

<a id="modes"></a>
### <span style="color:hsl(300,70%,60%)">9.3 How do the modes of operation compare?</span>

| Mode | IV / nonce | Padding | Parallel encrypt / decrypt | One flipped ciphertext bit → | Authenticated | If the IV / nonce repeats | Verdict |
|---|---|---|---|---|---|---|---|
| ECB | none | PKCS#7 | ✅ / ✅ | that block is garbled | ❌ | (deterministic anyway) | ❌ never |
| CBC | 16 B, unpredictable | PKCS#7 | ❌ / ✅ | its block is garbled, and the same bit flips in the next block | ❌ | equal message prefixes become visible | legacy; only with encrypt-then-MAC |
| CFB | 16 B, unpredictable | none | ❌ / ✅ | the same bit flips, and the next block is garbled | ❌ | the first block's XOR leaks | legacy |
| OFB | 16 B, unique | none | ❌ / ❌ (but the keystream can be precomputed) | only the same bit flips | ❌ | the whole keystream is reused | legacy |
| CTR | 12 B nonce + 4 B counter, unique | none | ✅ / ✅ | only the same bit flips | ❌ | the whole keystream is reused | a building block only |
| ***GCM*** | 12 B, unique | none | ✅ / ✅ | the tag check fails and nothing is released | ✅ 16 B tag | keystream reuse, and the GHASH key leaks, so tags can be forged | ✅ the default (TLS 1.3) |
| GCM-SIV | 12 B; reuse tolerated | none | two passes / ✅ | the tag check fails | ✅ | only reveals that two messages were equal | ✅ when uniqueness can't be guaranteed |
| ChaCha20-Poly1305 | 12 B, unique | none | ✅ / ✅ | the tag check fails | ✅ | same failure as GCM | ✅ the default without AES hardware |
| XChaCha20-Poly1305 | 24 B; random is fine | none | ✅ / ✅ | the tag check fails | ✅ | same as GCM, but random 24-byte nonces don't repeat in practice | ✅ random nonces at scale |
| CCM | 7–13 B (12 here), unique | none | ❌ / ❌ (the CBC-MAC half is sequential) | the tag check fails | ✅ 4–16 B tag | keystream reuse, as with CTR | ✅ where a standard requires it: Wi-Fi, Bluetooth LE, IEEE 802.15.4 |
| SIV | none; a nonce can be one of the associated-data inputs | none | two passes / two passes | the tag check fails | ✅ 16 B synthetic IV | only reveals that two messages were equal | ✅ deterministic encryption, key wrapping |
| XTS | the sector number, used as a tweak | none (ciphertext stealing) | ✅ / ✅ | that 16-byte block is garbled, silently | ❌ | (deterministic per sector by design) | ✅ disk sectors only |
| KW / KWP | none: a fixed initial value | KW: whole 8-byte blocks; KWP pads | ❌ / ❌ (six passes) | the integrity check fails | ✅ for keys | (deterministic by design) | ✅ wrapping keys |
| XSalsa20-Poly1305 | 24 B; random is fine | none | ✅ / ✅ | the tag check fails | ✅ | same as GCM, but random 24-byte nonces don't repeat in practice | ✅ NaCl and libsodium `secretbox` |
| Ascon-AEAD128 | 16 B, unique | none | ❌ / ❌ (one sponge) | the tag check fails | ✅ 16 B tag | keystream reuse, and the security guarantees are gone | ✅ small devices (NIST SP 800-232) |

- ***Each row is pinned to NIST, IEEE or RFC test vectors*** in its own test class.
- ***Camellia, SM4 and Twofish run in GCM*** here, exactly like AES ([§9.14](#other-block-ciphers)).
- ***`SymmetricCipherContractTest` runs all 20 ciphers through the same checks:***
  - round trip at 11 message lengths;
  - fresh randomness on every encryption, except in the deterministic ECB, RC4 and AES-SIV;
  - tamper rejection for every byte of an AEAD message;
  - malleability of the stream modes.

<a id="ecb"></a>
### <span style="color:hsl(165,80%,45%)">9.4 Why is ECB never OK?</span>

- ***ECB encrypts each 16-byte block on its own,*** so equal plaintext blocks produce equal ciphertext blocks, and the structure of the data survives encryption.
- ***`EcbPatternLeak` makes this visible.*** It turns a picture into one 16-byte block per pixel, encrypts it, then draws the ciphertext by block value. This is the classic "ECB penguin":

  ```text
  plaintext                  AES-ECB                    AES-CBC
  |                        | |                        | |.:@=+@*.===-:%#:-:=-:##@|
  |         ######         | |         ######         | |#=@==@%#@%%=@+-*+#++=.#.|
  |        ##    ##        | |        ##    ##        | |#@%==@-*#:*@:=:*@.#%+-:-|
  |        ##    ##        | |        ##    ##        | |%#=##+.##+*%:=-*#-+%.:.*|
  |      ############      | |      ############      | |.#=*-.#@*==@:+.#-#:#@.@%|
  |      #####  #####      | |      #####  #####      | |.:@+%%::@++@%+=.++#%*:.-|
  |      #####  #####      | |      #####  #####      | |.*..@#+%:+*%--:.-##*@+#*|
  |      ############      | |      ############      | |=:=@%#-+:-#@@.+%#.+:=@--|
  |                        | |                        | |-*%++*:%@#%:#%++%#+:%+++|
  ```

- ***Blocks can also be cut and pasted.*** Swapping two ciphertext blocks swaps the matching plaintext blocks, and decryption raises no error (`AesEcbTest`).
- ***Watch the JDK default:*** `Cipher.getInstance("AES")` means `AES/ECB/PKCS5Padding`. Always spell out the full transformation.

<a id="cbc-padding-oracle"></a>
### <span style="color:hsl(45,80%,50%)">9.5 How does a padding oracle decrypt CBC without the key?</span>

- ***How CBC works:*** `Cᵢ = AES(K, Pᵢ ⊕ Cᵢ₋₁)`, with `C₀ = IV`. Decryption is `Pᵢ = AES⁻¹(K, Cᵢ) ⊕ Cᵢ₋₁`.
- ***PKCS#7 padding:*** append N bytes of value N, where 1 ≤ N ≤ 16. If the data already fills whole blocks, a full block of `0x10` is added. Java's `"AES/CBC/PKCS5Padding"` really means PKCS#7 on 16-byte blocks (`Pkcs7Padding` and its test).
- ***The oracle*** is any visible difference between "bad padding" and "bad data": an error code, an exception message or a timing difference.
- ***The attack (Vaudenay, 2002),*** for each byte of block Cᵢ:
  1. Send `C'ᵢ₋₁ ‖ Cᵢ`, where `C'ᵢ₋₁` is a forged previous block, and try all 256 values `g` for its last byte.
  2. Valid padding means the last decrypted byte is `0x01`. So `AES⁻¹(Cᵢ)[15] = g ⊕ 0x01`, and the real plaintext byte is that value ⊕ the real `Cᵢ₋₁[15]`.
  3. Set that byte to produce `0x02` and attack the next byte. Repeat for all 16 bytes of every block.

The attack works because the attacker controls `Cᵢ₋₁`, and CBC decryption XORs it straight into the plaintext whose padding the server checks:

```mermaid
flowchart LR
    c1["C₁: the attacker's forged block"] --> x2(("⊕"))
    c2["C₂"] --> d2["AES⁻¹(K)"] --> x2
    x2 --> p2["P₂ = AES⁻¹(K, C₂) ⊕ C₁<br/>the server checks its padding"]
```

```mermaid
sequenceDiagram
    actor A as Attacker
    participant S as Server
    loop each byte of C₂, last byte first
        loop guess g = 0 … 255
            A->>S: forged C₁ with byte g, then C₂
            alt padding valid
                S-->>A: "bad data" (or a different timing)
                Note over A: plaintext byte = g ⊕ padding value ⊕ real C₁ byte
            else padding invalid
                S-->>A: "bad padding"
            end
        end
    end
    Note over A,S: about 128 queries per byte, and the key never leaves the server
```

- ***Cost:*** at most 256 queries per byte, about 128 on average. The tour recovers a 43-byte message in about 6,000 queries; the exact count varies by run.
- ***`PaddingOracleAttack.decrypt(message, oracle)` implements it.*** It double-checks each block's last byte, to rule out an accidental `0x02 0x02` padding.
- ***History:*** ASP.NET (2010), Lucky Thirteen (2013, using timing), POODLE (2014, SSL 3.0).
- ***CBC is also malleable.*** Flipping IV bits rewrites block 1 exactly: `AesCbcTest` turns `role=user` into `role=root`.
- ***Fix:*** use an AEAD. If you must keep CBC, use encrypt-then-MAC: an HMAC over `IV ‖ ciphertext`, checked in constant time before decrypting anything.

<a id="stream-modes"></a>
### <span style="color:hsl(260,60%,65%)">9.6 What goes wrong with the stream modes CFB, OFB and CTR?</span>

- ***They turn AES into a keystream generator:*** `C = P ⊕ keystream`. There is no padding, so the ciphertext is as long as the plaintext.
- ***They are malleable:*** flipping ciphertext bit i flips plaintext bit i.
  - The tour turns `pay amount=100 to bob` into `pay amount=900 to bob` without the key.
  - `SymmetricCipherContractTest` does the same to CTR, OFB, CFB and RC4, using `'1' ⊕ '9' = 0x08`.
- ***Reusing a nonce makes a two-time pad.*** The same key and IV give the same keystream, so `C₁ ⊕ C₂ = P₁ ⊕ P₂`, and one known plaintext reveals the other (`AesCtrTest`, `AesOfbTest`).
- ***`CtrFromScratch` treats the counter as a 128-bit big-endian integer*** that carries across bytes. The test checks it against the JDK at the `…ffffff` → `…01000000` carry.
- ***CTR is the encryption inside GCM.*** Use GCM rather than CTR on its own.

```mermaid
flowchart LR
    n1["nonce ‖ counter"] --> e1["AES(K)"] --> x1(("⊕")) --> c1["C₁"]
    p1["P₁"] --> x1
    n2["nonce ‖ counter + 1"] --> e2["AES(K)"] --> x2(("⊕")) --> c2["C₂"]
    p2["P₂"] --> x2
```

The keystream depends only on the key, the nonce and the counter, never on the data. That is why a flipped ciphertext bit flips exactly one plaintext bit, and why a repeated nonce repeats the whole keystream.

<a id="gcm"></a>
### <span style="color:hsl(120,60%,45%)">9.7 What do GCM, CCM and GCM-SIV add?</span>

- ***AES-GCM = CTR encryption + GHASH***, a polynomial MAC over GF(2¹²⁸) keyed with `H = AES(K, 0¹²⁸)`. It works in one pass, runs in parallel and has hardware support (PCLMULQDQ). It is TLS 1.3's default.

```mermaid
flowchart LR
    n["nonce ‖ 2, 3, …"] --> ctr["AES(K): CTR keystream"] --> x(("⊕")) --> c["ciphertext"]
    p["plaintext"] --> x
    aad["AAD"] --> gh["GHASH, keyed with H = AES(K, 0¹²⁸),<br/>over AAD, ciphertext and both lengths"]
    c --> gh
    j0["nonce ‖ 1"] --> ej["AES(K)"]
    gh --> xt(("⊕"))
    ej --> xt
    xt --> tag(["16-byte tag"])
```

- ***In Java:***
  - Use `AES/GCM/NoPadding` with `GCMParameterSpec(128, nonce12)`.
  - Decryption throws `AEADBadTagException` if anything changed.
  - `AesGcm` wraps that exception in a `CryptoException`, keeping it as the cause, and sends messages as `nonce ‖ ciphertext ‖ tag`.
- ***Limits:***
  - A 12-byte nonce must never repeat under one key.
  - With random nonces, NIST SP 800-38D caps a key at 2³² messages.
  - A single message can be at most about 64 GiB.
- ***Nonce reuse is catastrophic:***
  - The CTR part leaks `P₁ ⊕ P₂`. `AesGcmTest` uses a known request to recover a secret cookie.
  - Two tags under one nonce let an attacker solve for H and forge any message (Joux's "forbidden attack", 2006). Böck et al. found HTTPS servers repeating GCM nonces in 2016.
- ***AES-GCM-SIV (RFC 8452, 2019) tolerates nonce reuse.***
  - It derives a fresh key for each nonce and computes a synthetic IV from the plaintext, so a repeated nonce only reveals whether the same message was sent twice (`AesGcmSivTest`).
  - The cost is two passes over the data.
  - It is not in the JDK (as of JDK 27), so `AesGcmSiv` uses Bouncy Castle.
- ***AES-CCM (NIST SP 800-38C, RFC 3610) is the other standard AEAD mode.*** It computes a CBC-MAC over the nonce, the lengths, the AAD and the plaintext, then encrypts the plaintext and the tag with CTR.
  - Two passes, and a MAC that can't run in parallel, make it slower than GCM in software. In exchange it needs only the AES encryption function, which suits small hardware.
  - Where you meet it: Wi-Fi (CCMP in WPA2 and WPA3), Bluetooth LE, IEEE 802.15.4 networks such as Zigbee and Thread (as CCM*), and TLS 1.3's `TLS_AES_128_CCM_SHA256`.
  - The JDK has no CCM (as of JDK 27), so `AesCcm` uses Bouncy Castle's `CCMBlockCipher`, with a 12-byte nonce and a 16-byte tag by default; tags of 4 to 16 bytes, even lengths only, are allowed. `AesCcmTest` matches NIST SP 800-38C Appendix C, examples 1–3, in both directions.
- ***The AAD binds context*** (`encrypt(plaintext, aad)`): a record ID, a user ID or a header version. A ciphertext then can't be moved to another record (`AesGcmTest.associatedDataIsAuthenticatedButNotEncrypted`).

<a id="chacha20"></a>
### <span style="color:hsl(30,80%,55%)">9.8 How does ChaCha20-Poly1305 work, and when do I want XChaCha20?</span>

- ***ChaCha20*** (Bernstein, 2008) starts from a 4×4 matrix of 32-bit words: 4 constants (`"expand 32-byte k"`), 8 key words, a 32-bit block counter and 3 nonce words. Twenty rounds of the ARX quarter round scramble it:

  ```text
  a += b; d ^= a; d <<<= 16;    c += d; b ^= c; b <<<= 12;
  a += b; d ^= a; d <<<= 8;     c += d; b ^= c; b <<<= 7;
  ```

  The result is added to the input (feed-forward) and written out little-endian as 64 bytes of keystream. It uses only add, rotate and XOR, so it is ***constant-time in plain software*** and fast without AES hardware.
- ***The AEAD construction (RFC 8439 §2.8):***
  - The one-time Poly1305 key is the first 32 bytes of ChaCha20 block 0.
  - The data is encrypted starting at counter 1.
  - The tag covers `AAD ‖ padding ‖ ciphertext ‖ padding ‖ len(AAD) ‖ len(ciphertext)`.

  `ChaCha20Poly1305FromScratch` builds exactly this from `ChaCha20FromScratch` and `Poly1305FromScratch`. It matches both the RFC vector and the JDK's `ChaCha20-Poly1305` (Java 11+).

```mermaid
flowchart LR
    kn["key, nonce"] --> b0["ChaCha20 block 0"] --> pk["one-time Poly1305 key<br/>(the first 32 bytes)"]
    kn --> bs["ChaCha20 blocks 1, 2, …"] --> x(("⊕")) --> c["ciphertext"]
    p["plaintext"] --> x
    aad["AAD"] --> poly["Poly1305 over<br/>AAD ‖ pad ‖ C ‖ pad ‖ lengths"]
    c --> poly
    pk --> poly
    poly --> tag(["16-byte tag"])
```

- ***Where you meet it:*** TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256`), WireGuard and SSH (`chacha20-poly1305@openssh.com`).
- ***The nonce rule is the same as GCM's:*** 96-bit nonces must be unique. `ChaCha20Poly1305Test` shows the XOR leak on reuse. The 32-bit counter limits one (key, nonce) pair to 256 GiB.
- ***XChaCha20-Poly1305:***
  - HChaCha20(key, nonce[0..16]) derives a subkey.
  - The inner ChaCha20-Poly1305 runs under that subkey with the nonce `0x00000000 ‖ nonce[16..24]`.
  - ***A 24-byte nonce is big enough to choose at random*** for any realistic number of messages, so no counter has to be coordinated across servers.
  - It is specified in draft-irtf-cfrg-xchacha and shipped by libsodium, but it is not in the JDK (as of JDK 27).
  - `XChaCha20Poly1305` combines the from-scratch HChaCha20 with the JDK's ChaCha20-Poly1305, and passes the draft's test vector.

```mermaid
flowchart LR
    n["24-byte nonce"] -->|"bytes 0–15"| h["HChaCha20(key, ·)"] --> sk["subkey"]
    n -->|"bytes 16–23"| n12["0x00000000 ‖ bytes 16–23"]
    sk --> aead["ChaCha20-Poly1305"]
    n12 --> aead
    aead --> out(["nonce ‖ ciphertext ‖ tag"])
```

<a id="aes-xts"></a>
### <span style="color:hsl(340,70%,60%)">9.9 How does AES-XTS encrypt a disk?</span>

- ***A disk leaves no room for extras.*** A 4,096-byte sector must stay 4,096 bytes, with no IV or tag stored next to it, and any sector must be readable on its own.
- ***XTS (IEEE 1619, NIST SP 800-38E) uses two AES keys and the sector number as a tweak:***
  1. `T = AES(K₂, sector number as 16 little-endian bytes)`.
  2. Block j is masked with `Tⱼ = T · αʲ`, which is one doubling in GF(2¹²⁸) per block.
  3. `Cⱼ = AES(K₁, Pⱼ ⊕ Tⱼ) ⊕ Tⱼ`.

```mermaid
flowchart LR
    sec["sector number"] --> e2["AES(K₂)"] --> t0["T"]
    p0["P₀"] --> m0(("⊕"))
    t0 --> m0 --> e1["AES(K₁)"] --> m1(("⊕")) --> c0["C₀"]
    t0 --> m1
    t0 -->|"· α"| t1["T · α"]
    p1["P₁"] --> n0(("⊕"))
    t1 --> n0 --> f1["AES(K₁)"] --> n1(("⊕")) --> c1["C₁"]
    t1 --> n1
```

- ***Ciphertext stealing*** handles a length that isn't a multiple of 16. The last full block's ciphertext lends its tail to pad the short final block, and its head becomes the short final ciphertext block, so the output is exactly as long as the input. `AesXtsTest` checks IEEE 1619 vectors 15–18, for 17- to 20-byte inputs.
- ***The tweak hides patterns:*** the same data in another sector, or at another position in the sector, encrypts differently. That removes ECB's penguin without an IV.
- ***What XTS doesn't give you:***
  - ***integrity:*** a flipped bit silently garbles one 16-byte block and leaves the rest of the sector intact (`AesXtsTest`);
  - ***protection against replay:*** someone who can write to the disk can put back an older copy of a sector;
  - ***privacy across snapshots:*** rewriting a sector with the same data gives the same ciphertext, so anyone who sees several copies of the disk learns which blocks changed.

  If you need integrity, add it at another layer, such as dm-integrity, or with an AEAD at the file level.
- ***The two key halves must differ.*** `AesXts` takes a 32- or 64-byte key and refuses equal halves, as FIPS 140 guidance and OpenSSL do.
- ***Where you meet it:*** BitLocker, FileVault 2, LUKS and dm-crypt (`aes-xts-plain64`), and VeraCrypt. The JDK has no XTS (as of JDK 27), so `AesXts` is written from scratch on `AesBlock`.

<a id="aes-siv"></a>
### <span style="color:hsl(0,70%,60%)">9.10 What is AES-SIV, and when is deterministic encryption what I want?</span>

- ***SIV (Rogaway and Shrimpton, 2006; RFC 5297) derives the IV from the message itself:***
  1. `V = S2V(K₁, AD₁, …, ADₙ, plaintext)`, a CMAC-based function over every input.
  2. `C = AES-CTR(K₂, plaintext)`, with the counter starting from `V`.
  3. Send `V ‖ C`. `V` is both the IV and the tag: decryption recomputes it and compares.

```mermaid
flowchart LR
    ad["AD₁ … ADₙ<br/>(a nonce is optional)"] --> s2v["S2V on AES-CMAC(K₁)"]
    p["plaintext"] --> s2v
    s2v --> v["V: 16 bytes,<br/>the synthetic IV and the tag"]
    v --> ctr["AES-CTR(K₂), counter from V<br/>with bits 63 and 31 cleared"]
    p --> ctr
    ctr --> c["ciphertext"]
    v --> out(["V ‖ ciphertext"])
    c --> out
```

- ***Without a nonce it is deterministic:*** the same key, AD and plaintext always give the same output (RFC 5297 A.1). That leaks which messages are equal, but sometimes it is exactly what you need:
  - wrapping keys, where there is no natural nonce, which is the problem SIV was designed for;
  - an encrypted column that must stay searchable by equality, such as an e-mail address used to look up a login (`AesSivTest`);
  - deduplicating encrypted data.
- ***With a nonce, given as the last AD component, it is a nonce-misuse-resistant AEAD*** (RFC 5297 A.2): a repeated nonce reveals only whether the same message was sent twice, like AES-GCM-SIV ([§9.7](#gcm)).
- ***How `AesSiv` is built:***
  - S2V runs on `AesCmac` ([§7.5](#cmac)), and the CTR part on the JDK's AES/CTR.
  - The counter is `V` with bits 63 and 31 cleared, so implementations that keep 32- or 64-bit counters agree.
  - A 32-byte key gives AES-SIV-256 (two AES-128 keys), 48 bytes AES-SIV-384, and 64 bytes AES-SIV-512 (two AES-256 keys).
- ***Where you meet it:*** Google Tink's deterministic AEAD primitive.

<a id="key-wrap"></a>
### <span style="color:hsl(20,80%,58%)">9.11 How do I wrap one key with another (AES-KW)?</span>

- ***Key wrapping encrypts a key under a key-encryption key (KEK)***, with integrity and without a nonce, because the key being wrapped is random and short. It is the step at the heart of envelope encryption ([§10.2](#key-storage)).
- ***AES-KW (RFC 3394, NIST SP 800-38F)*** works on 8-byte halves of AES blocks. It starts from the fixed value `A = A6A6A6A6A6A6A6A6`, makes six passes over the key (6n AES calls for n 8-byte blocks), and outputs 8 bytes more than it was given. Unwrapping runs the steps backwards. If `A` doesn't come back as `A6A6…`, the wrapped key was changed or the KEK is wrong:

```mermaid
flowchart TD
    start(["A = A6A6A6A6A6A6A6A6<br/>R₁ … Rₙ = the key in 8-byte blocks"]) --> passes{"pass j = 0 … 5"}
    passes --> blocks{"block i = 1 … n"}
    blocks --> b["B = AES(KEK, A ‖ Rᵢ)"]
    b --> a["A = first 8 bytes of B ⊕ (n·j + i)"]
    a --> r["Rᵢ = last 8 bytes of B"]
    r -->|"next block"| blocks
    blocks -->|"all n blocks done"| passes
    passes -->|"six passes done"| out(["wrapped key = A ‖ R₁ … Rₙ"])
```

- ***AES-KWP (RFC 5649) adds padding***, so it wraps keys of any length, such as a 20-byte HMAC key. Its initial value is `A65959A6` followed by the key's length.
- ***The JDK has both*** as `AES/KW/NoPadding` and `AES/KWP/NoPadding` (since JDK 17). `AesKeyWrap` uses them, and `AesKeyWrapFromScratch` writes RFC 3394 out on `AesBlock`. `AesKeyWrapTest` matches RFC 3394 §4.1 and §4.6 and RFC 5649, and shows a changed wrapped key or a wrong KEK failing the integrity check.
- ***Where you meet it:*** JWE's `A128KW` and `A256KW` (RFC 7518), PKCS#11's `CKM_AES_KEY_WRAP`, and cloud KMS key-import schemes that wrap your key with AES-KWP under a one-time AES key, itself encrypted with RSA-OAEP.

<a id="xsalsa20"></a>
### <span style="color:hsl(80,80%,50%)">9.12 What is NaCl's secretbox (XSalsa20-Poly1305)?</span>

- ***Salsa20 (Bernstein, 2005) is ChaCha20's predecessor:*** the same 64-byte add-rotate-XOR design with a different quarter round. Its 12-round version is in the eSTREAM portfolio (2008).
- ***XSalsa20 extends the nonce to 24 bytes***, the way XChaCha20 later did: HSalsa20 turns the key and the first 16 nonce bytes into a subkey, and Salsa20 runs under that subkey with the last 8 bytes.
- ***`crypto_secretbox`, from NaCl and libsodium, is XSalsa20 + Poly1305:***
  - the first 32 bytes of keystream become the one-time Poly1305 key;
  - the rest of the keystream encrypts the message;
  - Poly1305 authenticates the ciphertext. There is no associated data.

```mermaid
flowchart LR
    key["key (32 bytes)"] --> xs["XSalsa20(key, nonce)"]
    nonce["random nonce (24 bytes)"] --> xs
    xs -->|"keystream bytes 0–31"| pk["one-time Poly1305 key"]
    xs -->|"keystream from byte 32"| x(("⊕"))
    p["plaintext"] --> x --> c["ciphertext"]
    c --> poly["Poly1305"]
    pk --> poly --> t["tag (16 bytes)"]
    nonce --> out(["nonce ‖ tag ‖ ciphertext"])
    t --> out
    c --> out
```

- `XSalsa20Poly1305` uses Bouncy Castle's `XSalsa20Engine` and `Poly1305`, and sends `nonce ‖ tag ‖ ciphertext`: libsodium's `crypto_secretbox_easy` layout with the nonce in front. It matches NaCl's own test vector.
- ***Use it to talk to systems built on NaCl or libsodium.*** For new Java code, XChaCha20-Poly1305 ([§9.8](#chacha20)) gives the same random-nonce safety, plus associated data and an IETF specification.

<a id="ascon"></a>
### <span style="color:hsl(300,70%,60%)">9.13 What is Ascon, NIST's lightweight AEAD?</span>

- ***Ascon*** (Dobraunig, Eichlseder, Mendel and Schläffer) won NIST's Lightweight Cryptography competition in February 2023. NIST SP 800-232 (August 2025) standardises it as Ascon-AEAD128, next to Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128. It was already the first choice for lightweight use in the CAESAR portfolio (2019).
- ***It is a sponge (strictly, a duplex) over a 320-bit state***, with a 128-bit key, a 128-bit nonce and a 128-bit tag:

```mermaid
flowchart LR
    init["Initialization<br/>IV ‖ K ‖ N, p¹², then ⊕ K"] --> ad["Associated data<br/>absorb 16-byte blocks, p⁸ after each"]
    ad --> sep["flip one domain-separation bit"]
    sep --> pt["Plaintext<br/>C = P ⊕ state, p⁸ between blocks"]
    pt --> fin["Finalization<br/>⊕ K, p¹², ⊕ K"]
    fin --> tag(["128-bit tag"])
```

  The key goes in at the start and again at the end, so recovering one internal state doesn't directly give away the key.
- ***Why small devices like it:*** the 320-bit state and the 5-bit S-box fit in very little hardware, and the S-box is computed with bit operations rather than table lookups, so there are no cache-timing leaks.
- `AsconAead128` uses Bouncy Castle's `AsconAEAD128` and matches the official known-answer tests (counts 1, 2, 34, 545 and 1089). The final standard differs from the competition versions, Ascon-128 and Ascon-128a, in details such as the byte order and the initial value, so their old test vectors don't match.

<a id="other-block-ciphers"></a>
### <span style="color:hsl(165,80%,45%)">9.14 Why do Camellia, SM4 and Twofish exist next to AES?</span>

| Cipher | Origin | Block / key | Rounds | Where you meet it | Test vectors |
|---|---|---|---|---|---|
| Camellia | NTT and Mitsubishi Electric, Japan (2000) | 128-bit / 128, 192 or 256-bit | 18 or 24 (Feistel) | Japan's CRYPTREC list, ISO/IEC 18033-3, TLS suites (RFC 5932, RFC 6367), OpenSSL and GnuPG | RFC 3713 |
| SM4 | China (published 2006; GB/T 32907-2016) | 128-bit / 128-bit | 32 (unbalanced Feistel) | Chinese commercial cryptography: WAPI Wi-Fi, TLCP, the RFC 8998 TLS 1.3 suites. ARMv8.2 has SM4 instructions | the standard's examples 1 and 2 |
| Twofish | Schneier, Kelsey, Whiting, Wagner, Hall and Ferguson (1998) | 128-bit / 128, 192 or 256-bit | 16 (Feistel) | AES finalist; VeraCrypt, KeePassXC, GnuPG | the Twofish paper's chained table |

- ***Why they exist:*** national standards (Camellia in Japan and the EU's NESSIE portfolio, SM4 in China), and a hedge against a single point of failure. None of the three has a practical attack (as of 2026). AES stays the default because nearly every CPU accelerates it.
- ***All three have 128-bit blocks, so they slot into GCM.*** `BlockCipherGcm` runs Bouncy Castle's GCM over any `BlockCipher` engine, and `Camellia`, `Sm4` and `Twofish` only supply their engine. Each validates its key before calling `super(key)`, which Java 25's flexible constructor bodies (JEP 513) allow.

```mermaid
classDiagram
    direction LR
    class AeadCipher {
        <<interface>>
        +encrypt(byte[] plaintext, byte[] associatedData) byte[]
        +decrypt(byte[] message, byte[] associatedData) byte[]
    }
    class BlockCipherGcm {
        <<abstract>>
        +int NONCE_LENGTH$
        +int TAG_BITS$
        #newEngine() BlockCipher
    }
    class Camellia {
        +encryptBlock(byte[] key, byte[] block) byte[]$
        #newEngine() BlockCipher
    }
    class Sm4 {
        +encryptBlock(byte[] key, byte[] block) byte[]$
        #newEngine() BlockCipher
    }
    class Twofish {
        +encryptBlock(byte[] key, byte[] block) byte[]$
        #newEngine() BlockCipher
    }
    AeadCipher <|.. BlockCipherGcm
    BlockCipherGcm <|-- Camellia
    BlockCipherGcm <|-- Sm4
    BlockCipherGcm <|-- Twofish
```

- ***Each class also exposes `encryptBlock(key, block)`***, the raw cipher on one block, which is what the published test vectors describe: RFC 3713 for Camellia, the standard's examples (including one block encrypted 1,000,000 times) for SM4, and the Twofish paper's table for Twofish.

<a id="legacy-ciphers"></a>
### <span style="color:hsl(45,80%,50%)">9.15 Why are RC4, DES, 3DES and Blowfish legacy?</span>

| Cipher | Block / key | Broken by | Status (as of 2026) | What the tests show |
|---|---|---|---|---|
| RC4 (1987) | stream / 40–2048-bit key | Keystream biases: the 2nd byte is 0 with probability 2/256 (Mantin–Shamir, 2001). WEP key recovery (Fluhrer–Mantin–Shamir, 2001). TLS cookie recovery (RC4 NOMORE, 2015) | Prohibited in TLS (RFC 7465, 2015). The JDK still ships `ARCFOUR` but disables it for TLS | The bias over 65,536 keys (~500 zeros where 256 are expected); with no IV, a reused key is a two-time pad; the RFC 6229 keystream |
| DES (1977) | 64-bit / 56-bit (+ 8 parity bits) | Brute force: EFF's Deep Crack took 56 hours (1998), then 22 hours with distributed.net (1999) | Withdrawn (FIPS 46-3, in 2005) | Flipping all 8 parity bits gives the same ciphertext; the weak key `0101010101010101` is its own inverse |
| 3DES / TDEA | 64-bit / 168-bit (112-bit effective) | The Sweet32 birthday attack on its 64-bit block (2016); also slow | NIST disallowed it for encryption after 2023 (SP 800-131A Rev 2) | The SP 800-67 example; `K1 = K2 = K3` collapses to single DES, which is EDE's compatibility trick |
| Blowfish (1993) | 64-bit / 32–448-bit | Sweet32, because of its 64-bit block | Legacy. Its deliberately expensive key setup lives on in bcrypt | Eric Young's test vectors; the 8-byte IV and 8-byte padding |

- ***Sweet32 in numbers:***
  - With a 64-bit block, a collision is expected after about 2³² blocks, which is 32 GiB under one key.
  - In CBC mode, a collision reveals the XOR of two plaintext blocks.
  - The researchers recovered an HTTP cookie from 3DES-encrypted HTTPS after about 785 GB of traffic.
  - AES's 128-bit block pushes the same bound out to 2⁶⁴ blocks.
- ***Keep these ciphers only to decrypt and migrate old data.***

<a id="cipher-usage"></a>
### <span style="color:hsl(260,60%,65%)">9.16 How do I use the ciphers?</span>

```java
AesGcm gcm = new AesGcm(AesKeys.generate(256));
byte[] message = gcm.encrypt(plaintext, Bytes.utf8("order-42"));   // nonce ‖ ciphertext ‖ tag
byte[] back    = gcm.decrypt(message,   Bytes.utf8("order-42"));   // CryptoException if anything changed

AeadCipher xchacha = new XChaCha20Poly1305(Bytes.random(32));      // random 24-byte nonces are safe
AesSiv siv = new AesSiv(Bytes.random(64));
byte[] column = siv.seal(Bytes.utf8(email));                       // equal e-mails, equal ciphertexts
AesXts disk = new AesXts(Bytes.random(64));                        // two AES-256 keys
byte[] sector = disk.encryptSector(42L, sectorBytes);              // exactly as long as sectorBytes
byte[] wrapped = AesKeyWrap.wrap(kek, dataKey);                    // 8 bytes longer than dataKey
SymmetricCipher legacy = new TripleDes(oldKey);                    // decrypt-and-migrate only
```

<a id="keys"></a>
## <span style="color:hsl(120,60%,45%)">10. 🗝️ <a name="h-10-keys-and-keystores"><img src="images/icons/heading/README/10-keys-and-keystores.svg" height="36" align="middle" alt="Keys and keystores"></a></span>

<a id="key-sources"></a>
### <span style="color:hsl(20,80%,58%)">10.1 Where should a key come from?</span>

- ***Random:*** `AesKeys.generate(256)` uses a `KeyGenerator` backed by `SecureRandom`. Never use `java.util.Random`, `Math.random`, timestamps or the bytes of a string.
- ***From a password:*** `AesKeys.fromPassword(password, salt, iterations, 256)` runs PBKDF2-HMAC-SHA256.
  - Use a random 16-byte salt, stored next to the ciphertext.
  - Use at least 600,000 iterations.
  - `Argon2id.derive` also works, if you take its raw output as the key.
- ***Sizes:***
  - AES accepts only 128, 192 or 256-bit keys. `AesKeysTest` rejects 2048, because numbers like that are RSA key sizes.
  - ChaCha20 uses 256 bits.
  - An HMAC key should be at least as long as the hash output.
- ***Use one key per purpose:*** don't reuse the encryption key as the MAC key. Derive subkeys from one master secret instead, with either:
  - HKDF: `Hkdf.derive(salt, secret, info, length)` writes it out by hand, and `Hkdf.withJdk` calls `javax.crypto.KDF.getInstance("HKDF-SHA256")`, final since JDK 25 ([§7.8](#hkdf));
  - `Blake3.deriveKey(context, material)`.

```mermaid
flowchart LR
    master[("master secret<br/>from a KMS or secret manager")] --> h1["HKDF, info = 'orders/encryption'"] --> k1(["AES-256 key"])
    master --> h2["HKDF, info = 'orders/mac'"] --> k2(["HMAC key"])
    master --> h3["HKDF, info = 'audit/encryption'"] --> k3(["another AES-256 key"])
```

<a id="key-storage"></a>
### <span style="color:hsl(80,80%,50%)">10.2 How do I store a secret key in Java?</span>

- ***`SecretKeyStore.save(path, storePassword, alias, key)` and `load(...)`*** use a ***PKCS12*** keystore (`KeyStore.SecretKeyEntry`). Saving again adds entries to the existing file.
- ***PKCS12 has been the default keystore type since Java 9.*** JCEKS is legacy and protects entries with the weak `PBEWithMD5AndTripleDES`. See the TLS note's [KeyStore section](https://github.com/himnay/learning/blob/main/learning-security-tls.md#8-keystore-and-truststore-in-java).
- ***The keystore password comes from a secret manager or the environment***, never from source code.
- ***In production, prefer a KMS or HSM with envelope encryption:***
  - a data key encrypts the data;
  - a key-encryption key (KEK), held by the KMS, encrypts the data key; with an HSM or a local KEK, that step is AES key wrap ([§9.11](#key-wrap));
  - you store only the wrapped data key next to the ciphertext.

  Rotation then re-wraps data keys instead of re-encrypting everything.

The three tiers this implies — a data encryption key (DEK) per file or user, a key-encryption key (KEK) that wraps DEKs and never touches raw data, and a master encryption key (MEK) rooted in tamper-resistant hardware that protects every KEK:

![Key hierarchy: many DEKs encrypt the actual data and are stored wrapped in app storage or a DB; multiple KEKs, one per tenant or department, wrap DEKs and live in a KMS or Vault; a single MEK embedded in the HSM's tamper-resistant silicon wraps every KEK and is never exported](images/diagrams/key-hierarchy-dek-kek-mek.jpg)

```java
SecretKeyStore.save(Path.of("keys.p12"), storePassword, "orders-aes", AesKeys.generate(256));
SecretKey key = SecretKeyStore.load(Path.of("keys.p12"), storePassword, "orders-aes");
```

Envelope encryption as a data flow:

```mermaid
flowchart LR
    subgraph kms["KMS or HSM"]
        kek[("KEK, which never leaves")]
        wrap["wrap the data key"]
        kek --> wrap
    end
    subgraph app["Application"]
        gen["new data key<br/>AesKeys.generate(256)"]
        enc["AES-256-GCM"]
    end
    rec["plaintext record"] --> enc
    gen -->|"data key"| enc
    gen -->|"data key"| wrap
    enc -->|"nonce ‖ ciphertext ‖ tag"| db[("database row")]
    wrap -->|"wrapped data key"| db
```

Reading a record back:

```mermaid
sequenceDiagram
    participant App as Application
    participant DB as Database
    participant KMS as KMS or HSM
    App->>DB: read the row
    DB-->>App: wrapped data key, then nonce ‖ ciphertext ‖ tag
    App->>KMS: unwrap(wrapped data key)
    Note over KMS: checks the caller's permissions,<br/>logs the request, unwraps with the KEK
    KMS-->>App: data key
    App->>App: AES-256-GCM decrypt, then wipe the data key
    Note over App,KMS: Rotating the KEK re-wraps data keys and never touches the ciphertext
```

<a id="self-describing-ciphertext"></a>
### <span style="color:hsl(300,70%,60%)">10.3 How can a ciphertext carry everything needed to decrypt it?</span>

- ***Write the key's ID into the ciphertext, and keep old keys able to decrypt.*** The caller stores one opaque string and never tracks keys. On decrypt, the service reads which key made the string and uses that key. So a key rotation never breaks old data: the new key encrypts, and the old one keeps decrypting until the data has moved on.
- ***JWE ([RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)) is the standard shape for such a string.*** Its compact form is five base64url parts joined by dots:

  ```text
  BASE64URL(protected header) . BASE64URL(encrypted key) . BASE64URL(IV) . BASE64URL(ciphertext) . BASE64URL(tag)
  ```

- ***The design below gives every message its own random data key***, the content encryption key (CEK). The message is encrypted with AES-256-GCM under the CEK, and the CEK is wrapped with AES Key Wrap under a long-lived key named by `kid`. In JWE terms that's `alg: A256KW` with `enc: A256GCM` ([RFC 7518](https://www.rfc-editor.org/rfc/rfc7518)). It's also the token format of this repo's crypto-as-a-service app ([§14](#caas)).
- ***A real token***, made by the snippet below with a throwaway key, encrypting the 17-byte message `order 42: 3 books`:

  ```text
  eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiMjAyNjEyMTAxNTEyMDAzNDUiLCJ0eXAiOiJjYWFzLWNpcGhlcnRleHQifQ.96bRgZVVZi6lTnBTGEicTAOp9pw5mto55gyEeTuMm0RmJ9ootKJ9qg.lpoYlRXu7gVoOuTo.Dd7MmrudpfzWSHEl9PoOLFo.TOnz2Q-kJq8ttS8ChdhQKQ
  ```

  The same token decoded part by part. None of it is secret: without the key named by `kid`, nothing here opens.

  ```json
  {
    "decoded": [
      { "alg": "A256KW", "enc": "A256GCM", "kid": "20261210151200345", "typ": "caas-ciphertext" },
      "hex:f7a6d1819555662ea54e705318489c4c03a9f69c399ada39e60c84793b8c9b446627da28b4a27daa",
      "hex:969a189515eeee05683ae4e8",
      "hex:0ddecc9abb9da5fcd6487125f4fa0e2c5a",
      "hex:4ce9f3d90fa426af2db52f0285d85029"
    ]
  }
  ```

| # | Part | What it holds | Made by | Size |
|---|---|---|---|---|
| ① | Protected header | `alg`, `enc`, `kid` and `typ`: public, but authenticated | JSON, then base64url | 110 characters here |
| ② | Encrypted key | the fresh 256-bit CEK, wrapped by the key named in `kid` | AES Key Wrap, `AesKeyWrap` ([§9.11](#key-wrap)) | 40 bytes |
| ③ | IV | the GCM nonce | random, picked inside `AesGcm` | 12 bytes |
| ④ | Ciphertext | the message | AES-256-GCM under the CEK | as long as the message |
| ⑤ | Tag | proof that ①, ③ and ④ are unchanged | AES-256-GCM, with the text of ① as associated data | 16 bytes |

The token as a concept map, drawn with [graphify](https://github.com/Graphify-Labs/graphify) from a one-page description of the format. The colours are the groups graphify found, a bigger circle has more links, and a dashed line is a link graphify inferred rather than read in the text:

![Concept map of a JWE token: the five parts, the keys and the algorithms that make each part](images/diagrams/jwe-token-graph.svg)

How the five parts are made:

```mermaid
flowchart LR
    hdr["header JSON<br/>alg · enc · kid · typ"] -->|"base64url"| p1["① protected header"]
    cek(["fresh 256-bit CEK<br/>one message only"]) --> kw["AES Key Wrap"]
    kek[("long-lived key<br/>named by kid")] --> kw
    kw --> p2["② encrypted key"]
    cek --> gcm["AES-256-GCM"]
    msg["plaintext"] --> gcm
    p1 -->|"text of ① as<br/>associated data"| gcm
    gcm --> p3["③ IV"]
    gcm --> p4["④ ciphertext"]
    gcm --> p5["⑤ tag"]
```

How a token is opened, before and after a rotation:

```mermaid
sequenceDiagram
    participant C as Caller
    participant S as Crypto service
    participant K as Key store
    C->>S: decrypt(token)
    S->>S: size cap, 5 parts, strict base64url, part sizes 40, 12 and 16 bytes
    S->>S: header has exactly alg, enc, kid and typ, and typ is caas-ciphertext
    S->>K: key named by kid
    K-->>S: the key, rotated or not
    S->>S: the caller owns the key, or the answer is the same as for an unknown kid
    S->>S: it's an encryption key, its status still allows decrypt,<br/>and alg and enc match what its settings produce
    S->>S: AES Key Wrap unwrap of ② gives the CEK
    S->>S: AES-256-GCM opens ④ with ③, ⑤ and the text of ① as associated data
    S-->>C: plaintext
    Note over S,K: After a rotation, encrypt writes the new kid. Old tokens keep theirs,<br/>so they still decrypt until the old key retires, and re-encrypting moves them forward.
```

Building and opening the token with this library's classes. `b64` is `Base64.getUrlEncoder().withoutPadding().encodeToString` and `unb64` is `Base64.getUrlDecoder().decode`:

```java
byte[] cek = Bytes.random(32);                                                // fresh data key, one message only
String header = b64(Bytes.utf8("{\"alg\":\"A256KW\",\"enc\":\"A256GCM\",\"kid\":\"" + kid + "\",\"typ\":\"caas-ciphertext\"}"));
byte[] sealed = new AesGcm(new SecretKeySpec(cek, "AES"))
        .encrypt(plaintext, header.getBytes(StandardCharsets.US_ASCII));      // nonce ‖ ciphertext ‖ tag
String token = String.join(".",
        header,                                                               // ① also the associated data
        b64(AesKeyWrap.wrap(kek, cek)),                                       // ② CEK wrapped by the key named in kid
        b64(Arrays.copyOfRange(sealed, 0, 12)),                               // ③ IV
        b64(Arrays.copyOfRange(sealed, 12, sealed.length - 16)),              // ④ ciphertext
        b64(Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length)));  // ⑤ tag
Arrays.fill(cek, (byte) 0);

// Opening it, after the checks in the sequence above
String[] part = token.split("\\.", -1);
byte[] dataKey = AesKeyWrap.unwrap(kek, unb64(part[1]));
byte[] opened = new AesGcm(new SecretKeySpec(dataKey, "AES"))
        .decrypt(Bytes.concat(unb64(part[2]), unb64(part[3]), unb64(part[4])), part[0].getBytes(StandardCharsets.US_ASCII));
```

The rules that make the pattern safe:

- ***The header is public, and never trusted.*** Its exact base64url text is the GCM associated data, so changing one byte of it fails the tag. That's also why the token needs no signature: only a holder of the key can produce a valid tag, and a JWS signature adds nothing when one service holds every key.
- ***The header never chooses the algorithm or the key.*** Load the key by `kid`, take the algorithm from that key's own settings, and refuse a header that disagrees. Accept exactly the four members you write, and refuse `zip`, `crit`, `jku`, `jwk`, `x5u`, `x5c` and anything unknown. Most JWT and JWE breaches came from trusting the header: `alg: none`, attacker keys passed in `jwk` or `jku`, and compression leaks through `zip` ([RFC 8725](https://www.rfc-editor.org/rfc/rfc8725)).
- ***One CEK per token.*** Each CEK encrypts exactly one message, so a repeated GCM nonce can't hurt, and a leaked CEK exposes only that message.
- ***Wrap with AES Key Wrap, not GCM.*** Key Wrap uses no nonce, so the long-lived key never meets GCM's limit of about 2^32 messages with random nonces, and the header carries no IV or tag for the wrap. The other standard choice, `A256GCMKW`, would add both.
- ***Name the token's kind in `typ`.*** RFC 8725 calls this explicit typing: `caas-ciphertext` for messages and `caas-dek` for encrypted data keys. Each operation accepts only its own kind, so one kind can't be replayed as the other.
- ***Check in a fixed order, and fail the same way.*** An unknown `kid` and another application's `kid` get the same error, so nobody can probe for keys. Ownership is checked before the key's status, so another application's expired or disabled key looks unknown too, instead of answering "expired". A failed unwrap and a failed tag also get one generic error, so there's no oracle to learn from.
- ***Rotation doesn't mean keeping old keys forever.*** The old key decrypts while the data moves to the new one, by decrypting and re-encrypting inside the service, and then it retires. Destroying a key makes everything under it unreadable for good, which is also a way to delete data on purpose (crypto-shredding).

<a id="vendor-ciphertexts"></a>
### <span style="color:hsl(165,80%,45%)">10.4 How do Vault, Google Cloud KMS, Tink and AWS KMS do it?</span>

- ***Each one stores a key reference in or next to the ciphertext, and keeps old key versions able to decrypt.*** They differ in where the reference sits, whether it's authenticated, and who moves old data to the new key. The details below were checked against each vendor's docs in December 2026.

| Product | What travels with the ciphertext | After a rotation | Moving old data to the new key |
|---|---|---|---|
| HashiCorp Vault Transit | A text prefix `vault:v<N>:`, where N is the key version, then base64 of the IV and ciphertext | `rotate` adds a new key to the key ring. Old versions still decrypt, down to `min_decryption_version` | `rewrap` decrypts and re-encrypts with the newest key inside Vault, and "does not reveal the plaintext data" |
| Google Cloud KMS | An opaque ciphertext. Decrypt takes only the key name, because Cloud KMS "automatically infers the key version" | The new primary version encrypts. Old versions decrypt until they're disabled, scheduled for destruction or destroyed | No re-encrypt call: "You need to re-encrypt the data yourself" |
| Google Tink | A 5-byte prefix: the version byte `0x01`, then the 4-byte ID of the key in the keyset. Then IV ‖ ciphertext ‖ tag | Add a key and make it primary. Old keys stay in the keyset and still decrypt | Re-encrypt yourself |
| AWS KMS | An opaque ciphertext blob. KMS finds the key "from metadata that it adds to the symmetric ciphertext blob", so `Decrypt` needs no `KeyId` | New key material under the same key ID and ARN. KMS keeps the old material and picks the right version | `ReEncrypt` decrypts and re-encrypts "entirely within AWS KMS" |
| AWS Encryption SDK | A message header: algorithm ID, message ID, encryption context, then each encrypted data key with its key provider ID and provider info (the KMS key ARN), closed by a header authentication tag | Every message has its own data key, wrapped by one or more KMS keys | Decrypt and encrypt the message again |
| Azure Key Vault | Nothing: decrypt needs the key version in its URL, and encrypt returns the versioned key ID (`kid`) | Each version keeps its own `kid` | Store the `kid` next to the ciphertext yourself, for example in a JWE header |
| JWE, as in [§10.3](#self-describing-ciphertext) | The protected header: `alg`, `enc`, `kid` and `typ`, authenticated as associated data | `kid` still finds the old key | Decrypt and re-encrypt inside the service |

The layouts side by side:

```mermaid
flowchart LR
    vn(["HashiCorp Vault Transit"]) --- v1["vault:"] --- v2["v3:"] --- v3["base64 of IV and ciphertext"]
    tn(["Google Tink"]) --- t1["0x01"] --- t2["key ID, 4 bytes"] --- t3["IV"] --- t4["ciphertext"] --- t5["tag"]
    an(["AWS Encryption SDK"]) --- a1["header: algorithm, message ID,<br/>encryption context, encrypted data keys"] --- a2["header tag"] --- a3["frames: sequence number,<br/>IV, ciphertext, tag"] --- a4["signature, signing suites only"]
    jn(["JWE compact"]) --- j1["① header"] --- j2["② encrypted key"] --- j3["③ IV"] --- j4["④ ciphertext"] --- j5["⑤ tag"]
```

- ***Vault writes the version in plain text***, so anyone can see which key version a ciphertext needs. `min_decryption_version` retires old versions once `rewrap` has moved the data, and `min_encryption_version` stops old versions from encrypting.
- ***Tink's prefix is only a hint.*** Its wire-format page says the prefixes "are not authenticated and cannot be relied on for security purposes". Tink uses the ID to find candidate keys, and the AEAD tag does the real check. JWE goes one step further and authenticates its whole header. Tink's envelope encryption writes the encrypted DEK's length (4 bytes, big-endian), then the encrypted DEK, then the ciphertext.
- ***Google Cloud KMS and AWS KMS hide the reference inside an opaque blob.*** You can't read the version, and you don't need to. AWS still recommends passing `KeyId`: the call then fails with `IncorrectKeyException` if the ciphertext came from another key. That's the same "is this my key?" check as JWE's `kid` ownership check.
- ***Old versions decrypt until you retire them.*** AWS KMS keeps all key material until the KMS key itself is deleted. Google keeps old versions until you disable or destroy them, and warns: "Destroying a key version that is still in use can cause permanent data loss."
- ***The AWS Encryption SDK is JWE's closest relative:*** a self-describing header (the algorithm, the encryption context as associated data, the wrapped data keys) protected by a header tag, then framed ciphertext, then an optional signature.
- ***Azure Key Vault leaves the bookkeeping to you:*** keep the versioned `kid` with the ciphertext. That's exactly the job a JWE header does.

<a id="attacks"></a>
## <span style="color:hsl(30,80%,55%)">11. 💥 <a name="h-11-attack-demo-index"><img src="images/icons/heading/README/11-attack-demo-index.svg" height="36" align="middle" alt="Attack demo index"></a></span>

| Attack | What it breaks | Demo code | Test | Fix |
|---|---|---|---|---|
| Length extension | `SHA-256(secret ‖ msg)` used as a MAC | `LengthExtensionAttack` | `LengthExtensionAttackTest` | HMAC, SHA-3, BLAKE2/3 |
| CBC-MAC forgery | raw CBC-MAC on messages of different lengths | `CbcMacForgery` | `AesCmacTest` | AES-CMAC |
| Collision | MD5 used for integrity or signatures | the Wang pair | `Md5Test` | SHA-256 or stronger |
| CRC forgery | CRC-32 used as an integrity check against an attacker | `CrcForgery` | `CrcForgeryTest` | a MAC, such as HMAC |
| Precomputed table | unsalted fast password hashes | `DictionaryAttack` | `DictionaryAttackTest` | a salt + Argon2id |
| 72-byte truncation | bcrypt with long input | the `Bcrypt` guard | `BcryptTest` | reject, pre-hash, or use Argon2id |
| Pattern leak (the penguin) | ECB | `EcbPatternLeak` | `AesEcbTest` | any IV-based mode, ideally an AEAD |
| Block cut-and-paste | ECB | — | `AesEcbTest` | AEAD |
| IV bit flipping | CBC without a MAC | — | `AesCbcTest` | AEAD, or encrypt-then-MAC |
| Padding oracle | CBC without a MAC | `PaddingOracle`, `PaddingOracleAttack` | `PaddingOracleAttackTest` | AEAD |
| Ciphertext bit flipping | CTR, OFB, CFB, RC4 | `CryptoTour` | `SymmetricCipherContractTest` | AEAD |
| Keystream reuse | CTR or OFB with a repeated IV; RC4 with a reused key | — | `AesCtrTest`, `AesOfbTest`, `Rc4Test` | unique nonces |
| Nonce reuse | AES-GCM, ChaCha20-Poly1305 | — | `AesGcmTest`, `ChaCha20Poly1305Test` | AES-GCM-SIV, AES-SIV or XChaCha20 |
| Silent block corruption | AES-XTS, which has no tag | — | `AesXtsTest` | an integrity layer such as dm-integrity, or an AEAD at the file level |
| Equality leak | deterministic AES-SIV: equal plaintexts give equal ciphertexts | — | `AesSivTest` | a nonce as the last AD input, unless equality search is the point |
| Keystream bias | RC4 | `CryptoTour` | `Rc4Test` | don't use RC4 |
| Weak keys, ignored parity bits | DES | — | `DesTest` | AES |
| Tag-comparison timing | MACs compared with `equals` | `MacFunction.verify` does it safely | — | `MessageDigest.isEqual` |

<a id="testing"></a>
## <span style="color:hsl(340,70%,60%)">12. 🧪 <a name="h-12-testing-and-test-vectors"><img src="images/icons/heading/README/12-testing-and-test-vectors.svg" height="36" align="middle" alt="Testing and test vectors"></a></span>

- ***514 tests in 66 classes***, written with JUnit Jupiter 6 and AssertJ. They follow a given/when/then layout, and `@DisplayName` names the standard and section each test follows.
- ***There are three kinds of test:***
  1. ***Known-answer tests*** against published vectors (table below), for the wrappers and the from-scratch classes alike.
  2. ***Cross-checks:*** every `*FromScratch` class is compared with the JDK or Bouncy Castle on random inputs, across block and padding boundaries.
  3. ***Contract tests:***
     - `HashFunctionContractTest` checks 22 hash configurations for determinism, fixed length, avalanche and near-identical inputs.
     - `MacFunctionContractTest` checks 12 MACs: each verifies its own tag, rejects a one-bit change to the message or to the tag, rejects a tag made with another key, and gives the same tag twice (except GMAC, which picks a fresh nonce for every tag).
     - `SymmetricCipherContractTest` checks 20 ciphers for round trips at 11 lengths, randomization, AEAD tamper and AAD rejection, and stream-mode malleability.
- ***The statistical tests are reproducible.*** The avalanche, diffusion and RC4-bias tests use a seeded `java.util.Random`. Real keys always come from `SecureRandom`.
- ***The password tests use cheap parameters*** (bcrypt cost 4, 1 MiB Argon2id, scrypt N = 1024), except the tests that check the defaults.
- ***Values that aren't printed in a standard were checked outside Java first.*** The 512-byte XTS sector's digest, for example, was reproduced with an independent implementation (Python's `hashlib` and `cryptography`, OpenSSL 3.5, libsodium, libgcrypt or Guava) before it went into a test.

How the three kinds fit together:

```mermaid
flowchart LR
    std[("standards and papers:<br/>RFC, FIPS, NIST SP, IEEE, KAT files")] -->|"known answers"| kat["known-answer tests"]
    ref[("JDK, Bouncy Castle,<br/>values from Guava")] -->|"same output on random input"| cross["cross-checks"]
    ifc["HashFunction, MacFunction,<br/>SymmetricCipher"] -->|"every implementation"| ct["contract tests"]
    kat --> ci(["mvn verify, locally and in CI"])
    cross --> ci
    ct --> ci
```

| Source | What it covers | Test class |
|---|---|---|
| RFC 1321 | the MD5 test suite | `Md5Test` |
| Wang, Feng, Lai and Yu (2004) | an MD5 collision pair | `Md5Test` |
| FIPS 180-4 examples | SHA-1, SHA-2 (including SHA-512/224) | `Sha1Test`, `Sha2Test`, `Sha256FromScratchTest` |
| FIPS 202 examples; NIST's SHA-3 example values | SHA-3, SHAKE, the from-scratch sponge | `Sha3Test`, `ShakeTest`, `KeccakTest` |
| Ethereum's empty-input hash; the Solidity ABI specification | Keccak-256, function selectors | `KeccakTest` |
| RFC 7693 + the BLAKE2 reference KATs | BLAKE2b/2s, keyed BLAKE2b | `Blake2Test`, `Blake2MacTest` |
| BLAKE3 `test_vectors.json` | hash, keyed and derive-key modes | `Blake3Test`, `Blake3MacTest` |
| The RIPEMD-160 authors' examples; the Bitcoin wiki's address example | RIPEMD-160, HASH160, Base58Check | `Ripemd160Test` |
| GB/T 32905-2016 examples | SM3 | `Sm3Test` |
| The CRC catalogue's check values (`"123456789"`) | CRC-32, CRC-32C | `CrcForgeryTest` |
| Values computed with Guava's `Hashing.murmur3_32_fixed` | MurmurHash3 x86_32 | `MurmurHash3Test` |
| `git hash-object` | Git blob IDs | `GitObjectIdTest` |
| RFC 4231 | HMAC-SHA-256/512 | `HmacTest`, `HmacFromScratchTest` |
| GitHub, "Validating webhook deliveries" | `X-Hub-Signature-256` | `WebhookSignatureTest` |
| RFC 4493 §4 | AES-CMAC and its subkeys | `AesCmacTest` |
| NIST CAVP `gcmEncryptExtIV128`; GCM specification test case 1 | AES-GMAC | `AesGmacTest` |
| NIST SP 800-185 KMAC samples 1–6 | KMAC128, KMAC256 | `KmacTest` |
| The SipHash paper's Appendix A, and its reference vectors | SipHash-2-4 | `SipHashTest` |
| RFC 5869 Appendix A.1 and A.3 | HKDF-SHA256 | `HkdfTest` |
| RFC 8439 §2.1.1, §2.3.2, §2.4.2, §2.5.2, §2.8.2 | ChaCha20, Poly1305, the AEAD | `ChaCha20FromScratchTest`, `Poly1305FromScratchTest`, `ChaCha20Poly1305FromScratchTest`, `ChaCha20Poly1305Test` |
| draft-irtf-cfrg-xchacha-03 §2.2.1, A.3.1 | HChaCha20, XChaCha20-Poly1305 | `ChaCha20FromScratchTest`, `XChaCha20Poly1305Test` |
| RFC 7914 §11–12 | PBKDF2-HMAC-SHA256, scrypt | `Pbkdf2Test`, `ScryptTest` |
| RFC 9106 §5.3 | Argon2id | `Argon2idTest` |
| The OpenBSD/Openwall bcrypt vector; strings made by Python `bcrypt` 5.0 and `cryptography` 46 (OpenSSL Argon2id) | interoperability | `BcryptTest`, `Argon2idTest` |
| FIPS 197 Appendices A.1, B, C | AES key expansion, round trace, AES-128/192/256 | `AesFromScratchTest` |
| NIST SP 800-38A Appendix F | ECB, CBC, CFB128, OFB, CTR | `AesEcbTest`, `AesCbcTest`, `AesCfbTest`, `AesOfbTest`, `AesCtrTest`, `CbcFromScratchTest`, `CtrFromScratchTest` |
| McGrew and Viega, GCM specification, test cases 1–2 | AES-GCM | `AesGcmTest` |
| RFC 8452 Appendix C.1 | AES-GCM-SIV | `AesGcmSivTest` |
| NIST SP 800-38C Appendix C, examples 1–3 | AES-CCM | `AesCcmTest` |
| IEEE 1619 vectors 2 and 15–18 | AES-XTS, including ciphertext stealing | `AesXtsTest` |
| RFC 5297 Appendix A.1 and A.2 | AES-SIV | `AesSivTest` |
| RFC 3394 §4.1 and §4.6; RFC 5649 §6 | AES-KW, AES-KWP | `AesKeyWrapTest` |
| NaCl's `secretbox` test vector | XSalsa20-Poly1305 | `XSalsa20Poly1305Test` |
| `LWC_AEAD_KAT_128_128.txt` from the Ascon reference implementation | Ascon-AEAD128 | `AsconAead128Test` |
| RFC 3713 Appendix A | Camellia | `CamelliaTest` |
| GB/T 32907-2016 examples 1 and 2 | SM4 | `Sm4Test` |
| The Twofish paper's chained 128-bit table | Twofish | `TwofishTest` |
| RFC 6229 + the classic RC4 examples | RC4 | `Rc4Test` |
| Eric Young's Blowfish test vectors | Blowfish | `BlowfishTest` |
| Grabbe, "The DES Algorithm Illustrated" | DES | `DesTest`, `TripleDesTest` |
| NIST SP 800-67 example | 3DES | `TripleDesTest` |

<a id="project-structure"></a>
## <span style="color:hsl(212,80%,58%)">13. 📁 <a name="h-13-project-structure"><img src="images/icons/heading/README/13-project-structure.svg" height="36" align="middle" alt="Project structure"></a></span>

```text
learning-crypto/
├── pom.xml                         parent: modules, shared properties, plugin versions, enforcer
├── .github/workflows/ci.yml        mvn -B verify on Temurin 27
├── docs/superpowers/               design specs and implementation plans
├── docker-compose.yml              Postgres for running CaaS locally, on port 5437
├── caas-server/                    CaaS REST API (Spring Boot): tokens, keys, Swagger UI, Flyway, Postgres
│   └── src/main/java/com/org/learning/caas/server/
│       ├── api/                    the crypto and admin controllers
│       ├── domain/                 key profiles and lifecycle, aliases, JWE and JWS tokens
│       ├── service/  persistence/  security/  keystore/  error/  config/
│       └── dev/                    demo applications and keys for the dev profile
├── caas-console/                   CaaS admin console (Spring Boot, Thymeleaf), on localhost:8081
│   └── src/main/
│       ├── java/…/console/         client/ for the admin API, web/ for the pages
│       └── resources/templates/    Key inventory, key detail, rotation, applications
└── crypto-core/                    the library (Spring-free; CaaS builds on it)
    ├── pom.xml                     Bouncy Castle 1.87, JUnit 6, AssertJ, exec plugin (the tour)
    └── src/
        ├── main/java/com/org/learning/crypto/
        │   ├── CryptoTour.java     the runnable tour (mvn -q -pl crypto-core compile exec:java)
        │   ├── common/             Bytes, CryptoException
        │   ├── hash/
        │   │   ├── nonkeyed/       HashFunction
        │   │   │   └── md5/  sha1/  sha2/  sha3/  keccak/  blake2/  blake3/  ripemd160/  sm3/  crc32/  murmur3/
        │   │   ├── keyed/          MacFunction
        │   │   │   └── hmac/  poly1305/  blake2/  blake3/  cmac/  gmac/  kmac/  siphash/  hkdf/
        │   │   └── password/       PasswordHasher, PhcString, DictionaryAttack
        │   │   └── argon2/  scrypt/  bcrypt/  pbkdf2/
        │   └── symmetric/          SymmetricCipher, AeadCipher, BlockCipherGcm, SecretKeyStore
        │   ├── aes/                AesKeys, AesFromScratch, AesBlock
        │   │   └── ecb/  cbc/  cfb/  ofb/  ctr/  gcm/  gcmsiv/  ccm/  xts/  siv/  kw/
        │   ├── chacha20/           ChaCha20, Poly1305 AEAD, XChaCha20
        │   ├── salsa20/            XSalsa20-Poly1305, NaCl's secretbox
        │   ├── ascon/  camellia/  sm4/  twofish/
        │   └── rc4/  des/  tripledes/  blowfish/
        └── test/java/com/org/learning/crypto/
            └── …                   mirrors main: a test class per class, plus three contract tests
```

<a id="caas"></a>
## <span style="color:hsl(240,70%,65%)">14. 🏦 <a name="h-14-crypto-as-a-service"><img src="images/icons/heading/README/14-crypto-as-a-service.svg" height="36" align="middle" alt="Crypto-as-a-Service (CaaS)"></a></span>

Two Spring Boot apps turn the library into a small key service. `caas-server` keeps every key and does the cryptography behind a REST API. `caas-console` is a web page where an operator registers applications and creates, rotates, disables and enables their keys.

<a id="caas-why"></a>
### <span style="color:hsl(20,80%,58%)">14.1 What is CaaS, and why don't services hold their keys?</span>

- ***A key held by every service ends up in every service's heap dumps, config files and backups.*** With CaaS, keys stay in one place. Each service gets an API key of its own and asks CaaS to `encrypt`, `decrypt`, `sign`, `verify`, `hash` or make a data key, naming the key by its alias. It never sees key material.
- ***What comes back is a token the service stores as it is.*** A ciphertext names the key that made it, so the service tracks no keys, and a key can be rotated without changing any caller. [§10.3](#self-describing-ciphertext) explains the idea.
- ***Two secrets leave CaaS, by design.*** `datakey` returns a plaintext data key next to its encrypted form, for envelope encryption: the service encrypts large data locally and stores only the encrypted key. And registering an application shows its API key once. No other response, and no log line, contains key material, a plaintext or a full API key.
- ***It has limits.*** The master key is in a Vault on the same machine, which a script unseals with a key kept in a Docker volume: no HSM or cloud KMS stands behind it. "Sign" means HMAC: there is no asymmetric cryptography. The console has no login, so it listens on localhost only.

<a id="caas-architecture"></a>
### <span style="color:hsl(80,80%,50%)">14.2 How is it put together?</span>

```mermaid
flowchart LR
    svc(["Your services"]) -- "crypto API<br/>application API key" --> server
    op(["Operator"]) --> console(["caas-console<br/>localhost:8081"])
    console -- "admin API<br/>admin API key" --> server(["caas-server<br/>localhost:8080, Swagger UI"])
    server --> pg[("PostgreSQL<br/>applications and wrapped keys")]
    server -- "AppRole login" --> vault(["HashiCorp Vault<br/>localhost:8200, web UI<br/>master key, admin API key"])
    server --> core(["crypto-core<br/>AesGcm, AesKeyWrap, Hmac, hashes"])
```

- ***Keys are stored wrapped.*** A key's material goes to Vault Transit, which encrypts it with the master key `caas-master` and returns `vault:v1:…`. Postgres stores only that, and the master key never leaves Vault. The material is unwrapped only for one operation, then zeroed. [caas-server's README](caas-server/README.md#where-does-vault-come-in) has the details.
- ***API keys are stored as a SHA-256 hash and a 12-character prefix.*** So the database can't give them away, and the console can still tell them apart.
- ***crypto-core is unchanged and still Spring-free.*** caas-server uses its `AesGcm`, `AesKeyWrap`, `Hmac` and hash classes.

<a id="caas-api"></a>
### <span style="color:hsl(300,70%,60%)">14.3 What does the API offer?</span>

The **crypto API** takes an application's API key in the `X-API-Key` header. Binary fields are standard base64. Another application's alias answers 404, the same as an unknown alias, so aliases can't be probed.

| Call | Body | Result |
|---|---|---|
| `POST /api/v1/crypto/encrypt` | `keyAlias`, `plaintext`, `aad?` | `keyAlias`, `ciphertext` (a JWE) |
| `POST /api/v1/crypto/decrypt` | `ciphertext`, `aad?` | `keyAlias`, `plaintext` |
| `POST /api/v1/crypto/reencrypt` | `ciphertext`, `aad?`, `targetKeyAlias?` | `keyAlias`, `ciphertext` |
| `POST /api/v1/crypto/sign` | `keyAlias`, `message` | `keyAlias`, `signature` (a detached JWS) |
| `POST /api/v1/crypto/verify` | `message`, `signature` | `keyAlias`, `valid` (a mismatch is `valid: false`, not an error) |
| `POST /api/v1/crypto/resign` | `message`, `signature`, `targetKeyAlias?` | `keyAlias`, `signature` (a mismatch is 422 `SIGNATURE_INVALID`) |
| `POST /api/v1/crypto/datakey` | `keyAlias` (an `AES256-KW` key), `keyBits?` (128 or 256) | `keyAlias`, `plaintextKey`, `encryptedKey` |
| `POST /api/v1/crypto/datakey/decrypt` | `encryptedKey` | `keyAlias`, `plaintextKey` |
| `POST /api/v1/crypto/datakey/rewrap` | `encryptedKey`, `targetKeyAlias?` | `keyAlias`, `encryptedKey` |
| `POST /api/v1/crypto/hash` | `algorithm` (SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512, BLAKE2b-512 or BLAKE3-256), `data` | `algorithm`, `digest` (hex) |
| `POST /api/v1/crypto/decode` | `token` (a JWE) | its five parts; no key is used |
| `GET /api/v1/keys`, `GET /api/v1/keys/{alias}` | | the caller's own keys, with their status and `rotatedTo` |

The **admin API** takes the admin API key. The console uses it:

| Call | Purpose |
|---|---|
| `POST /api/v1/admin/apps` | Register an application (`name`, `owner`, `description?`). The answer holds its API key, once |
| `GET /api/v1/admin/apps`, `GET /api/v1/admin/apps/{appId}` | Applications, with key counts by status |
| `POST /api/v1/admin/apps/{appId}/keys` | Create a key (`profile`, `environment`, `validityYears`, `description?`) |
| `GET /api/v1/admin/apps/{appId}/keys?environment=&status=&profile=` | The key inventory, most recently changed first |
| `GET /api/v1/admin/keys/{alias}` | One key, with its rotation chain |
| `POST /api/v1/admin/keys/{alias}/rotate` | Rotate (`validityYears?`, `oldKeyExpiresAt?`). The answer is the new key |
| `POST /api/v1/admin/keys/{alias}/disable`, `/enable` | Emergency stop, and its undo |

A key's profile fixes what it does:

| Profile | Format | Usage | Token |
|---|---|---|---|
| `JWE-A128KW`, `JWE-A256KW` | AES 128, AES 256 | Encrypt, Decrypt | JWE with `typ` `caas-ciphertext` |
| `HMAC-SHA256`, `HMAC-SHA384`, `HMAC-SHA512` | HMAC 256, 384, 512 | Sign, Verify | detached JWS with `typ` `caas-sig` |
| `AES256-KW` | AES 256 | Wrap key, Unwrap key | JWE with `typ` `caas-dek`, for data keys |

A key also has an environment (`DEV`, `SIT`, `UAT` or `PROD`) and a validity of 1 or 2 years. Its alias is its creation time in UTC, `yyyyMMddHHmmssSSS`, such as `20261210202518498`.

<a id="caas-tokens"></a>
### <span style="color:hsl(165,80%,45%)">14.4 What does a CaaS token look like?</span>

- ***A ciphertext is a standard JWE*** ([RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)) in compact form: five base64url parts. This one came from a run of the stack, encrypting the 5 bytes `hello`:

  ```text
  eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiMjAyNjEyMTAyMDI1MTg0OTgiLCJ0eXAiOiJjYWFzLWNpcGhlcnRleHQifQ.6-6D7Fm5Pu90smyxTkFIMlrYgjJgOBYCkL37gWti1m3CBmtR80QRiA.TSXIfehJXw0sPsZL.54BYUy8.DvOo5T5652zx3_i5GOBiMA
  ```

  `POST /api/v1/crypto/decode` takes it apart without any key, because nothing in a token is secret:

  ```json
  {"decoded":[{"alg":"A256KW","enc":"A256GCM","kid":"20261210202518498","typ":"caas-ciphertext"},
    "hex:ebee83ec59b93eef74b26cb14e4148325ad882326038160290bdfb816b62d66dc2066b51f3441188",
    "hex:4d25c87de8495f0d2c3ec64b",
    "hex:e78058532f",
    "hex:0ef3a8e53e7ae76cf1dff8b918e06230"]}
  ```

  In order, the parts are:
  - the protected header;
  - the wrapped content-encryption key (40 bytes);
  - the IV (12 bytes);
  - the ciphertext (5 bytes, as long as `hello`);
  - the GCM tag (16 bytes).

  The header holds exactly `alg`, `enc`, `kid` and `typ`, and a token whose header holds anything else is refused.
- ***Every token gets a key of its own.*** CaaS makes a fresh random 256-bit content-encryption key (CEK) for each token and encrypts the data under it with AES-256-GCM (`enc` `A256GCM`). It then wraps the CEK with AES Key Wrap under the key that `kid` names (`alg` `A256KW`, or `A128KW` for a 128-bit key). Key Wrap uses no nonce, so a long-lived key never meets AES-GCM's limit on random nonces. And each CEK encrypts exactly one message.
- ***Decrypting checks the token in a fixed order.*** The header never chooses the algorithm: `alg` and `enc` must equal what the key's stored profile produces.
  1. the size cap
  2. exactly five segments
  3. strict base64url, without padding
  4. the segment sizes
  5. the header, exactly as CaaS writes it
  6. `typ` matches the call
  7. the key that `kid` names exists and belongs to the caller; otherwise it's the same 404 as for an unknown alias
  8. the key's usage
  9. the key's status allows decrypting
  10. `alg` and `enc` match the key's profile
  11. unwrap the CEK
  12. decrypt with AES-GCM

  A failed unwrap and a failed tag give the same `DECRYPTION_FAILED`.
- ***A signature is a detached JWS*** ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), Appendix F): a header, an empty payload and the HMAC. The HMAC covers the header and the message, so it binds `kid` and `alg`. `verify` takes the message and the token:

  ```text
  eyJhbGciOiJIUzI1NiIsImtpZCI6IjIwMjYxMjEwMjAyNTE4ODU4IiwidHlwIjoiY2Fhcy1zaWcifQ..ccjaGK0uIfvHBCGubTT5EX2j0dIfD27lKT-4tP7psM4
  header: {"alg":"HS256","kid":"20261210202518858","typ":"caas-sig"}
  ```

- ***A data key is a JWE too***, with `typ` `caas-dek`, under an `AES256-KW` key. Each call accepts only its own `typ`. So an encrypted data key can't be passed to `decrypt`, and a ciphertext can't be passed to `datakey/decrypt`.
- ***Rotation works through `kid`.*** An old token names its old key, which keeps decrypting until its own expiry date ([§14.5](#caas-rotation)). Vault, Cloud KMS, Tink and AWS KMS solve the same problem in their own ways ([§10.4](#vendor-ciphertexts)).
- ***The tokens are standard.*** A test decrypts a CaaS JWE with [Nimbus JOSE+JWT](https://connect2id.com/products/nimbus-jose-jwt), given the key.

<a id="caas-rotation"></a>
### <span style="color:hsl(45,80%,50%)">14.5 How do rotation and grace work?</span>

- ***Rotating makes a new alias.*** The new key gets the same application, profile and environment, and it becomes Active. The old key goes into Grace until its own expiry date, or an earlier one you choose, so several aliases can exist side by side. The console shows the old key's row as `Grace → 20261210202543466`, naming its successor.
- ***You can end the old key early.*** Rotate takes `oldKeyExpiresAt`; in the console it is **Last day of the old key**, and that whole day counts. It can't be later than the key's own expiry, and it can't be changed after rotating.
- ***Status is worked out from the key and the clock***, and never stored, so nothing has to run on a schedule. Expired wins over Disabled, Disabled over Grace, and Grace over Active:

  | Status | encrypt, sign, `datakey` | decrypt, verify, `datakey/decrypt` | source of `reencrypt`, `rewrap`, `resign` | target of `reencrypt`, `rewrap`, `resign` |
  |---|---|---|---|---|
  | Active | yes | yes | yes | yes |
  | Grace | **no**: `KEY_ROTATED`, naming the new alias | yes | yes | no |
  | Expired | no | no | no | no |
  | Disabled | no | no | no | no |

- ***A caller of a rotated key learns its successor from the error.*** This answer came from a run of the stack:

  ```json
  {"status":409,"code":"KEY_ROTATED","detail":"key 20261210202518498 was rotated; use 20261210202543466","replacementAlias":"20261210202543466"}
  ```

- ***Rotation due*** marks an Active key with 90 days or fewer left. The console shows it as a badge, and the API as `rotationDue`.

> [!WARNING]
> Data still encrypted under a key on that key's expiry day can never be decrypted again. Move it before then: `reencrypt` moves ciphertexts to the newest key, and `datakey/rewrap` does the same for encrypted data keys. `resign` does it for signatures: it needs the message, and refuses a signature that doesn't match. All three follow the `rotatedTo` chain, and `reencrypt` never shows the plaintext outside CaaS. The console shows the date each Grace key stops working.

> [!WARNING]
> Every key in the database is wrapped by the master key `caas-master`, which exists only in Vault. Vault keeps its data in the Docker volume `learning-crypto_caas-vault-data`, and its unseal key and root token in `learning-crypto_caas-vault-init`. If you lose either, you lose every key, and with them all the data encrypted under them. Back them up, away from the database backups. Outside the dev profile, caas-server won't start without its Vault login, `CAAS_VAULT_ROLE_ID` and `CAAS_VAULT_SECRET_ID`.

<a id="caas-run"></a>
### <span style="color:hsl(260,60%,65%)">14.6 How do I run it?</span>

You need Docker, as well as JDK 27 and Maven. From the repository root:

```bash
docker compose up -d --wait                # PostgreSQL on localhost:5437, Vault on localhost:8200
mvn -q -DskipTests package
java -jar caas-server/target/caas-server.jar --spring.profiles.active=dev &
java -jar caas-console/target/caas-console.jar --spring.profiles.active=dev &
```

From an IDE, run `CaasServerApplication` and then `CaasConsoleApplication`, both with the active profile `dev`.

- ***The console is at http://localhost:8081.*** It opens on the Key inventory of the application you used last, or else of the newest one. **Switch application ▾**, beside the tabs, leads to the others. **Applications**, in the header, lists them all and has **Register application**.
- ***Swagger UI is at http://localhost:8080/swagger-ui.html***, where you can try every call.
- ***The dev profile*** signs caas-server in to Vault with the login `vault/init.sh` creates. The server takes the admin API key, `dev-admin-key`, from Vault too.
- ***Vault's web UI is at http://localhost:8200/ui.*** Sign in with the method **Username**, user `admin` and password `admin`. Under **transit**, `caas-master` is the master key, with its versions and **Rotate**. After a rotation, the next start of caas-server rewraps every key with the new version.
- ***Vault's UI follows your desktop's dark mode.*** Vault 2.2.2 Community hides the **Appearance** switch that Enterprise has. For a light UI, paste this into the browser console (F12) on the Vault tab:
  ```js
  localStorage.setItem("vault:prefs:theme", JSON.stringify("light")); location.reload();
  ```
  The browser keeps it for that address only: `localhost` and `127.0.0.1` count as two sites. Firefox asks you to type `allow pasting` first. `localStorage.removeItem("vault:prefs:theme")` goes back to following the desktop.
- ***Keys from before Vault move on the first start.*** If the database has keys wrapped by `~/.caas/master-key.p12`, caas-server wraps them by Vault and logs how many it moved. After that it no longer needs the file.
- ***It also fills an empty database with demo data.***
  - The applications are demo-orders, with 2 keys, and trading-partner, with 9 keys across DEV, SIT, UAT and PROD, dated over the last six weeks. One key is in Grace and one is disabled.
  - trading-partner's API key is `caas_dev-demo-key`. To call `encrypt` from Swagger UI, choose **Authorize**, enter that key, and use one of trading-partner's Active keys.
  - A database that already has applications gets no demo data.
  - The demo data stays in the database after you switch the profile off, but the key no longer works: outside the dev profile, caas-server refuses `caas_dev-demo-key`, because anyone can read it here.

> [!CAUTION]
> Keep the dev profile on your own machine. Its admin key, demo API key, Vault logins and old keystore password are all in this repository. That's why, under it, caas-server listens on 127.0.0.1 only, as the console and Vault always do. Don't override `server.address` while the dev profile is on.

The same story with curl (it needs [jq](https://jqlang.org/)):

```bash
A='-H X-API-Key:dev-admin-key -H Content-Type:application/json'
APP=$(curl -s $A -d '{"name":"smoke","owner":"me"}' localhost:8080/api/v1/admin/apps)
KEY=$(echo "$APP" | jq -r .apiKey); ID=$(echo "$APP" | jq -r .id)
ALIAS=$(curl -s $A -d '{"profile":"JWE-A256KW","environment":"DEV","validityYears":1}' localhost:8080/api/v1/admin/apps/$ID/keys | jq -r .alias)
TOKEN=$(curl -s -H "X-API-Key: $KEY" -H Content-Type:application/json -d "{\"keyAlias\":\"$ALIAS\",\"plaintext\":\"aGVsbG8=\"}" localhost:8080/api/v1/crypto/encrypt | jq -r .ciphertext)
curl -s -H "X-API-Key: $KEY" -H Content-Type:application/json -d "{\"ciphertext\":\"$TOKEN\"}" localhost:8080/api/v1/crypto/decrypt | jq -r .plaintext   # aGVsbG8=
```

To stop the apps, run `kill %1 %2`. `docker compose down` stops Postgres and Vault and keeps their data. `docker compose down -v` also deletes the database and Vault's data, and with them every key. `mvn verify` doesn't use either: the CaaS tests start their own Postgres and Vault with Testcontainers.

<a id="references"></a>
## <span style="color:hsl(285,80%,58%)">15. 📚 <a name="h-15-references"><img src="images/icons/heading/README/15-references.svg" height="36" align="middle" alt="References"></a></span>

Standards:

- NIST [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) (SHA-1, SHA-2) · [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) (SHA-3) · [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) (AES) · [SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final) (modes) · [SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final) (CMAC) · [SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final) (CCM) · [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) (GCM) · [SP 800-38E](https://csrc.nist.gov/pubs/sp/800/38/e/final) (XTS) · [SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final) (key wrap) · [SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) (algorithm transitions) · [SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) (KMAC) · [SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final) (Ascon)
- IETF [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321) (MD5) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) (HMAC) · [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394) (AES key wrap) · [RFC 3713](https://www.rfc-editor.org/rfc/rfc3713) (Camellia) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) (HMAC-SHA-2 vectors) · [RFC 4493](https://www.rfc-editor.org/rfc/rfc4493) (AES-CMAC) · [RFC 5297](https://www.rfc-editor.org/rfc/rfc5297) (AES-SIV) · [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649) (key wrap with padding) · [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) (HKDF) · [RFC 6229](https://www.rfc-editor.org/rfc/rfc6229) (RC4 vectors) · [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465) (no RC4 in TLS) · [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) (JWS) · [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516) (JWE) · [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) (JWA: A256KW, A256GCM) · [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) (BLAKE2) · [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914) (scrypt) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) (PBKDF2) · [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) (ChaCha20-Poly1305) · [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452) (AES-GCM-SIV) · [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) (JWT best current practices) · [RFC 8998](https://www.rfc-editor.org/rfc/rfc8998) (SM cipher suites for TLS 1.3) · [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) (Argon2) · [draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) (XChaCha20)
- Other standards, without free links: IEEE Std 1619 (XTS-AES) · GB/T 32905-2016 (SM3) · GB/T 32907-2016 (SM4) · ISO/IEC 10118-3 (RIPEMD-160, SM3)
- [BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs) · [PHC string format](https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md) · [RIPEMD-160](https://homes.esat.kuleuven.be/~bosselae/ripemd160.html) · [Keccak team](https://keccak.team/) · [SipHash paper](https://cr.yp.to/siphash/siphash-20120918.pdf) · [Ascon](https://ascon.isec.tugraz.at/) · [Twofish](https://www.schneier.com/academic/twofish/) · [NaCl secretbox](https://nacl.cr.yp.to/secretbox.html) · [JEP 510: Key Derivation Function API](https://openjdk.org/jeps/510) · [CRC catalogue](https://reveng.sourceforge.io/crc-catalogue/) · [Solidity ABI specification](https://docs.soliditylang.org/en/latest/abi-spec.html) · [Bitcoin wiki: version 1 addresses](https://en.bitcoin.it/wiki/Technical_background_of_version_1_Bitcoin_addresses)

Guidance and advisories:

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) · [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [GitHub: Validating webhook deliveries](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
- [Spring Security CVE-2025-22228](https://spring.io/security/cve-2025-22228) · Okta security advisory on AD/LDAP delegated authentication with usernames of 52 or more characters (30 October 2024)

Vendor documentation, checked in December 2026:

- [HashiCorp Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit) · [Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit) · [Tink wire format](https://developers.google.com/tink/wire-format)
- Google Cloud KMS: [re-encrypting data](https://docs.cloud.google.com/kms/docs/re-encrypt-data) · [key rotation](https://docs.cloud.google.com/kms/docs/key-rotation)
- AWS: [KMS Decrypt](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html) · [KMS key rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html) · [KMS ReEncrypt](https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html) · [Encryption SDK message format](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/message-format.html)
- [Azure Key Vault Decrypt](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/decrypt/decrypt)

Attacks and papers:

- Wang and Yu, "How to Break MD5 and Other Hash Functions" (EUROCRYPT 2005) · [SHAttered](https://shattered.io/) (2017) · [SHA-1 is a Shambles](https://sha-mbles.github.io/) (2020)
- Vaudenay, "Security Flaws Induced by CBC Padding" (EUROCRYPT 2002) · Joux, "Authentication Failures in NIST version of GCM" (2006) · Böck, Zauner, Devlin, Somorovsky and Jovanovic, "Nonce-Disrespecting Adversaries" (2016)
- Mantin and Shamir, "A Practical Attack on Broadcast RC4" (FSE 2001) · Fluhrer, Mantin and Shamir, "Weaknesses in the Key Scheduling Algorithm of RC4" (SAC 2001) · [Sweet32](https://sweet32.info/) (Bhargavan and Leurent, 2016)
- Duong and Rizzo, "Flickr's API Signature Forgery Vulnerability" (2009)
- [Crosby and Wallach, "Denial of Service via Algorithmic Complexity Attacks"](https://www.usenix.org/legacy/events/sec03/tech/full_papers/crosby/crosby.pdf) (USENIX Security 2003) · Klink and Wälde, "Efficient Denial of Service Attacks on Web Application Platforms" (28C3, 2011) · Aumasson, Bernstein and Boßlet, "Hash-flooding DoS reloaded" (29C3, 2012)
- Borisov, Goldberg and Wagner, "Intercepting Mobile Communications: The Insecurity of 802.11" (MobiCom 2001) · Rogaway and Shrimpton, "Deterministic Authenticated-Encryption: A Provable-Security Treatment of the Key-Wrap Problem" (EUROCRYPT 2006)

Related notes and repos:

- Crypto note: [§1 Hashing](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#1-hashing) · [§2 Symmetric encryption](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#2-symmetric-encryption) · [§5 Post-quantum cryptography](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#5-what-is-post-quantum-cryptography) · [§6 AES rounds](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#6-how-do-aes-rounds-and-diffie-hellman-key-agreement-work-internally)
- TLS note: [§8 KeyStore and TrustStore](https://github.com/himnay/learning/blob/main/learning-security-tls.md#8-keystore-and-truststore-in-java)
- [learning-mtls](https://github.com/himnay/learning-mtls): mutual TLS and OAuth 2.0 between Spring Boot services · [learning-totp](https://github.com/himnay/learning-totp): HMAC-based one-time passwords
