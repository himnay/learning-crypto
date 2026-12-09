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
    - 6.9 [How do I use the hashes?](#hash-usage)
7. 🔏 [Keyed hashes (MACs)](#keyed-hashes)
    - 7.1 [Why not just hash the key together with the message?](#why-not-hash-key)
    - 7.2 [How does HMAC work?](#hmac)
    - 7.3 [How do I verify a tag safely?](#verify-tags)
    - 7.4 [What other MACs are there?](#other-macs)
    - 7.5 [How do I use the MACs?](#mac-usage)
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
    - 9.7 [What do GCM and GCM-SIV add?](#gcm)
    - 9.8 [How does ChaCha20-Poly1305 work, and when do I want XChaCha20?](#chacha20)
    - 9.9 [Why are RC4, DES, 3DES and Blowfish legacy?](#legacy-ciphers)
    - 9.10 [How do I use the ciphers?](#cipher-usage)
10. 🗝️ [Keys and keystores](#keys)
    - 10.1 [Where should a key come from?](#key-sources)
    - 10.2 [How do I store a secret key in Java?](#key-storage)
11. 💥 [Attack demo index](#attacks)
12. 🧪 [Testing and test vectors](#testing)
13. 📁 [Project structure](#project-structure)
14. 📚 [References](#references)

<a id="overview"></a>
## <span style="color:hsl(278,80%,58%)">1. 🎯 <a name="h-01-overview"><img src="images/icons/heading/README/01-overview.svg" height="36" align="middle" alt="Overview"></a></span>

- ***What's here (December 2026):*** 54 production classes in four families, plus 44 test classes holding 294 tests. The full suite runs in about 3 seconds.
- ***Each algorithm is shown up to three ways:***

  | Layer | Purpose | Examples |
  |---|---|---|
  | Wrapper | The right way to call the JDK or Bouncy Castle API: algorithm names, IV and nonce handling, constant-time verify, message format | `AesGcm`, `Hmac`, `Argon2id` |
  | From scratch | The algorithm written out by hand, checked against the standard's test vectors and against the JDK | `Sha256FromScratch`, `AesFromScratch`, `ChaCha20FromScratch` |
  | Attack | The failure behind the rule: run it and watch it break | `LengthExtensionAttack`, `PaddingOracleAttack`, `EcbPatternLeak` |

- ***`CryptoTour` prints all of it in one run*** (`mvn -q compile exec:java`): hashes, MACs, timed password hashes, every cipher, the AES round trace and five attacks.

<a id="four-families"></a>
### <span style="color:hsl(20,80%,58%)">1.1 Four families at a glance</span>

| Family | Key | What it gives you | Reversible? | Speed goal | Examples here |
|---|---|---|---|---|---|
| Non-keyed hash | none | detects accidental change; gives content an identity | no | fast | SHA-256, SHA-3, BLAKE3 |
| Keyed hash (MAC) | shared secret | integrity ***and*** authenticity | no | fast | HMAC-SHA256, keyed BLAKE2/3, Poly1305 |
| Password hash | per-user salt, optional pepper | a verifier for low-entropy secrets that is expensive to brute-force | no | ***deliberately slow***, memory-hard | Argon2id, scrypt, bcrypt, PBKDF2 |
| Symmetric cipher | shared secret | confidentiality, plus integrity if it is an AEAD | yes, with the key | fast | AES-GCM, ChaCha20-Poly1305 |

<a id="tech-stack"></a>
## <span style="color:hsl(193,80%,58%)">2. 🧰 <a name="h-02-tech-stack"><img src="images/icons/heading/README/02-tech-stack.svg" height="36" align="middle" alt="Tech stack"></a></span>

| Tool | Version (as of 2026) | Role |
|---|---|---|
| Java (OpenJDK) | 27 | JCA/JCE providers: SHA-2, SHA-3, HMAC, PBKDF2, AES modes, ChaCha20-Poly1305, legacy ciphers, PKCS12 |
| Bouncy Castle | `bcprov-jdk18on` 1.87 | What the JDK lacks: BLAKE2/BLAKE3, SHAKE of any length, Argon2, bcrypt, scrypt, AES-GCM-SIV, a reference Poly1305 |
| Maven | 3.9.16 | Build. The enforcer plugin requires Java ≥ 27 and Maven ≥ 3.9 |
| JUnit Jupiter | 6.1.3 | Tests, including parameterized known-answer tests |
| AssertJ | 3.27.7 | Fluent assertions |
| GitHub Actions | `.github/workflows/ci.yml` | Runs `mvn -B verify` on Temurin 27 |

Which algorithms the JDK covers, and where Bouncy Castle fills in (as of JDK 27):

| Need | JDK 27 | Used here |
|---|---|---|
| MD5, SHA-1, SHA-2, SHA-3 | ✅ `MessageDigest` | JDK |
| SHAKE128 / SHAKE256 | only fixed lengths: `SHAKE128-256`, `SHAKE256-512` | Bouncy Castle `SHAKEDigest` (any length) |
| BLAKE2, BLAKE3 | ❌ | Bouncy Castle |
| HMAC | ✅ `Mac` | JDK |
| PBKDF2 | ✅ `PBKDF2WithHmacSHA256` | JDK |
| scrypt, bcrypt, Argon2 | ❌ | Bouncy Castle |
| AES in ECB/CBC/CFB/OFB/CTR/GCM | ✅ `Cipher` | JDK |
| AES-GCM-SIV | ❌ | Bouncy Castle `GCMSIVBlockCipher` |
| ChaCha20, ChaCha20-Poly1305 | ✅ (since Java 11) | JDK |
| XChaCha20-Poly1305 | ❌ | Built here: HChaCha20 from scratch + the JDK's ChaCha20-Poly1305 |
| Poly1305 on its own | ❌ (used only inside ChaCha20-Poly1305) | From scratch, checked against Bouncy Castle |
| RC4, DES, 3DES, Blowfish | ✅ (legacy) | JDK |
| HKDF | ✅ `javax.crypto.KDF` (final since JDK 25) | Not used; see [§10.1](#key-sources) |

<a id="quick-start"></a>
## <span style="color:hsl(331,80%,58%)">3. 🚀 <a name="h-03-quick-start"><img src="images/icons/heading/README/03-quick-start.svg" height="36" align="middle" alt="Quick start"></a></span>

You need JDK 27 or later and Maven 3.9 or later.

```bash
git clone https://github.com/himnay/learning-crypto.git && cd learning-crypto
mvn verify                                   # compile with -Xlint:all, run all 294 tests (~3 s)
mvn -q compile exec:java                     # CryptoTour: every algorithm and attack, printed
mvn -q test -Dtest=PaddingOracleAttackTest   # one test class
mvn -q test -Dtest='Aes*Test'                # one family
```

An excerpt of what the tour prints. Salts, IVs, timings and query counts change on every run:

```text
1. Non-keyed hashes of "The quick brown fox jumps over the lazy dog"
  MD5          9e107d9d372bb6826bd81d3542a419d6
  SHA-256      d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592
  BLAKE3       2f1514181aadccd913abd94cfa592701a5686ab23f8df1dff1b74710febc6d4a
  Avalanche: "dog" → "cog" changes 123 of 256 SHA-256 output bits

3. Password hashing: slow, salted, self-describing (default parameters, timed)
  PBKDF2     153 ms  $pbkdf2-sha256$i=600000$qhzNoHATeXHGmaT8W1dh2g$1sNPQk1wU7tW4+SKjuE8QcNc5XOi3l0eXdt5k4dDmao
  bcrypt      51 ms  $2b$10$qXejhlb79HGka6SPoNBBtOurw2AVb.gkF3hSOyy2/0SRcum0Tnh7K
  scrypt     229 ms  $scrypt$ln=17,r=8,p=1$4Xe9fmz9aJpHLkvIxAIVVg$vaVKwBTSVDAwNKqxrAMH2E1HNhp63hQqysGBoFGHgig
  Argon2id    62 ms  $argon2id$v=19$m=19456,t=2,p=1$rKrwDRhgrXz4KvWt908Mpg$9anOnJ/MGKNVyBLxmBzc315pYH95z96IUU2P7PbcBmI

5. Attacks
  Padding oracle: recovered "PIN=4921; transfer 950 GBP to acct 12-34-56" with 5760 yes/no queries and no key
  CTR malleability: attacker flips bits, receiver decrypts "pay amount=900 to bob" without any error
  RC4 bias: second keystream byte was 0 for 500 of 65536 random keys (uniform would be ~256, Mantin–Shamir predicts ~512)
```

<a id="package-map"></a>
## <span style="color:hsl(56,80%,50%)">4. 🗺️ <a name="h-04-package-map"><img src="images/icons/heading/README/04-package-map.svg" height="36" align="middle" alt="Package map"></a></span>

All packages sit under `com.org.learning.crypto`:

| Package | Classes | What it shows |
|---|---|---|
| `common` | `Bytes`, `CryptoException` | Hex, UTF-8, XOR and bit-flip helpers; one unchecked exception for every failure |
| `hash` | `HashFunction` | The contract every hash implements |
| `hash.md5` | `Md5` | MD5, which is broken; the tests include a collision pair |
| `hash.sha1` | `Sha1`, `GitObjectId` | SHA-1, and how Git names a blob |
| `hash.sha2` | `Sha2`, `Sha256FromScratch`, `LengthExtensionAttack` | SHA-224/256/384/512/512-256 with file streaming; SHA-256 by hand; forging `SHA-256(secret ‖ msg)` |
| `hash.sha3` | `Sha3`, `Shake` | SHA3-224 to SHA3-512; SHAKE128/256 with output of any length |
| `hash.blake2` | `Blake2b`, `Blake2s` | BLAKE2 with any digest length; keyed mode as a MAC |
| `hash.blake3` | `Blake3` | Hash, keyed hash, key derivation, output of any length |
| `mac` | `MacFunction` | `tag` plus a constant-time `verify` |
| `mac.hmac` | `Hmac`, `HmacFromScratch`, `WebhookSignature` | HMAC-SHA1/256/384/512; ipad/opad by hand; a GitHub-style `X-Hub-Signature-256` |
| `mac.poly1305` | `Poly1305FromScratch` | The one-time MAC inside ChaCha20-Poly1305 (arithmetic mod 2¹³⁰ − 5) |
| `password` | `PasswordHasher`, `PhcString`, `DictionaryAttack` | The hash/verify/needsRehash contract; a PHC string parser; table lookups vs salted guessing |
| `password.argon2` | `Argon2id` | OWASP's first choice; PHC format; optional pepper |
| `password.scrypt` | `Scrypt` | Memory-hard; stored as `$scrypt$ln=…` |
| `password.bcrypt` | `Bcrypt` | Cost factor; refuses passwords over 72 bytes |
| `password.pbkdf2` | `Pbkdf2` | 600,000 rounds of HMAC-SHA256; works under FIPS |
| `symmetric` | `SymmetricCipher`, `AeadCipher`, `SecretKeyStore` | The cipher contracts; a PKCS12 keystore for secret keys |
| `symmetric.aes` | `AesKeys`, `AesFromScratch` | Generating and deriving keys; AES-128/192/256 by hand, with a round-by-round trace |
| `symmetric.aes.ecb` | `AesEcb`, `EcbPatternLeak` | ECB and the penguin |
| `symmetric.aes.cbc` | `AesCbc`, `CbcFromScratch`, `Pkcs7Padding`, `PaddingOracle`, `PaddingOracleAttack` | CBC, PKCS#7 padding and Vaudenay's attack |
| `symmetric.aes.cfb` | `AesCfb` | CFB128 |
| `symmetric.aes.ofb` | `AesOfb` | OFB |
| `symmetric.aes.ctr` | `AesCtr`, `CtrFromScratch` | CTR, with the counter increment written by hand |
| `symmetric.aes.gcm` | `AesGcm` | AES-GCM, the default AEAD |
| `symmetric.aes.gcmsiv` | `AesGcmSiv` | Nonce-misuse-resistant AEAD (RFC 8452) |
| `symmetric.chacha20` | `ChaCha20FromScratch`, `ChaCha20Poly1305FromScratch`, `ChaCha20Poly1305`, `XChaCha20Poly1305` | The ARX stream cipher; the RFC 8439 AEAD by hand and through the JDK; the 192-bit-nonce variant |
| `symmetric.rc4` | `Rc4`, `Rc4FromScratch` | RC4 and its keystream bias |
| `symmetric.des` | `Des` | DES: parity bits, weak keys |
| `symmetric.tripledes` | `TripleDes` | 3DES (encrypt-decrypt-encrypt) |
| `symmetric.blowfish` | `Blowfish` | Blowfish and its 64-bit block |
| (root) | `CryptoTour` | A runnable tour of everything above |

<a id="which-algorithm"></a>
## <span style="color:hsl(0,75%,60%)">5. 🧭 <a name="h-05-which-algorithm-should-i-use"><img src="images/icons/heading/README/05-which-algorithm-should-i-use.svg" height="36" align="middle" alt="Which algorithm should I use?"></a></span>

Choices current as of 2026:

| I need to… | Use | Avoid | Here |
|---|---|---|---|
| Check that a download or file is unchanged | SHA-256, or BLAKE3 for speed | MD5, SHA-1 | `Sha2`, `Blake3` |
| Content-address or deduplicate at high speed | BLAKE3 | MD5: collisions let an attacker plant fake duplicates | `Blake3` |
| Prove a message came from a holder of a shared secret | HMAC-SHA256 | `SHA-256(secret ‖ message)` | `Hmac` |
| Verify a webhook | HMAC-SHA256 over the raw body, compared in constant time | `String.equals` on the hex | `WebhookSignature` |
| Store passwords | Argon2id (m ≥ 19 MiB, t ≥ 2); scrypt; bcrypt (≤ 72 bytes); PBKDF2 only when FIPS requires it | any fast hash; no salt; encryption | `Argon2id` |
| Turn a password into an encryption key | PBKDF2 or Argon2id with a random salt | the password's raw bytes | `AesKeys.fromPassword` |
| Get several keys from one secret | HKDF (JDK `KDF` API) or BLAKE3 `derive_key` | one key reused for everything | `Blake3.deriveKey` |
| Encrypt data at rest or in transit | AES-256-GCM with unique 96-bit nonces | ECB; CBC or CTR without a MAC | `AesGcm` |
| Encrypt on devices without AES hardware | ChaCha20-Poly1305 | RC4 | `ChaCha20Poly1305` |
| Encrypt with random nonces at large scale, or when nonces can't be tracked | XChaCha20-Poly1305 or AES-GCM-SIV | AES-GCM with random nonces past 2³² messages per key | `XChaCha20Poly1305`, `AesGcmSiv` |
| Read data from a legacy system | DES, 3DES, Blowfish or RC4, only to decrypt and migrate | encrypting new data with them | `Des`, `TripleDes`, `Blowfish`, `Rc4` |

Rules that hold in every row:

- ***Never use ECB.***
- ***Never reuse a nonce with the same key.***
- ***Prefer AEAD***, so tampering is detected rather than silently decrypted.
- ***Compare tags with `MessageDigest.isEqual`***, never with `equals`.
- ***Get keys from `SecureRandom` or `KeyGenerator`.*** A password becomes a key only through a salted KDF.
- ***Don't ship hand-written primitives***, including this repo's `*FromScratch` classes.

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
- ***Avalanche effect:*** flipping one input bit should flip about half of the output bits. `HashFunctionContractTest` measures this for all 16 hash configurations in the repo. The average must fall between 45 % and 55 %.
- ***A plain hash proves integrity only against accidents.*** Anyone can recompute it, so it says nothing about who produced the data. For that you need a key ([§7](#keyed-hashes)).

<a id="hash-comparison"></a>
### <span style="color:hsl(80,80%,50%)">6.2 How do the hash algorithms compare?</span>

Status as of 2026:

| Algorithm | Digest | Design | Status | Where you meet it | Class |
|---|---|---|---|---|---|
| MD5 | 128 bits | Merkle–Damgård | ❌ Broken. Collisions take seconds (Wang, 2004). Flame (2012) used a chosen-prefix collision to forge a Microsoft code-signing certificate | legacy checksums, ETags | `Md5` |
| SHA-1 | 160 bits | Merkle–Damgård | ❌ Broken for collisions: SHAttered (2017), then the chosen-prefix "Shambles" attack (2020). NIST retires SHA-1 by the end of 2030 | Git object IDs, old certificates | `Sha1`, `GitObjectId` |
| SHA-224 / SHA-256 | 224 / 256 bits | Merkle–Damgård, 32-bit words, 64 rounds | ✅ | TLS certificates, JWT, Bitcoin, package checksums | `Sha2`, `Sha256FromScratch` |
| SHA-384 / SHA-512 | 384 / 512 bits | Merkle–Damgård, 64-bit words, 80 rounds | ✅ Faster than SHA-256 on 64-bit CPUs without SHA instructions | TLS 1.3 `TLS_AES_256_GCM_SHA384`, ECDSA P-384 certificates | `Sha2` |
| SHA-512/256 | 256 bits | SHA-512 with its own IV, truncated | ✅ Resists length extension | where SHA-256's length extension matters | `Sha2` |
| SHA3-224 to SHA3-512 | 224–512 bits | sponge over Keccak-f[1600] | ✅ FIPS 202 (2015) | a structurally different backup to SHA-2 | `Sha3` |
| SHAKE128 / SHAKE256 | any length | sponge, used as an XOF (extendable-output function) | ✅ | inside ML-KEM and ML-DSA (FIPS 203/204, 2024) | `Shake` |
| BLAKE2b / BLAKE2s | 1–64 / 1–32 bytes | HAIFA structure with ChaCha-derived rounds | ✅ RFC 7693 | Argon2 internals, WireGuard (BLAKE2s), libsodium `crypto_generichash`, `b2sum` | `Blake2b`, `Blake2s` |
| BLAKE3 | any length (32 bytes by default) | Merkle tree over 1 KiB chunks, 7 rounds | ✅ Not FIPS-approved | build caches, deduplication, content addressing, `b3sum` | `Blake3` |

<a id="hash-constructions"></a>
### <span style="color:hsl(300,70%,60%)">6.3 How are they built: Merkle–Damgård, sponge, tree?</span>

```text
Merkle–Damgård (MD5, SHA-1, SHA-2)
  pad(m)  = m ‖ 0x80 ‖ 0x00… ‖ bit length of m       → whole 64- or 128-byte blocks
  state₀  = IV
  stateᵢ  = compress(stateᵢ₋₁, blockᵢ)
  digest  = last state                                ← the digest IS the internal state

Sponge (SHA-3, SHAKE)
  state   = 1600 bits = rate r (touched by input/output) + capacity c (never output)
  absorb  : state ^= next r bits of input; state = Keccak-f(state)
  squeeze : output r bits; state = Keccak-f(state); repeat   ← output of any length

Tree (BLAKE3)
  1 KiB chunks hashed independently (SIMD lanes, threads) → parents combine pairs → root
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

  `Sha3Test` checks both. In Ethereum code, a function called "SHA3" usually means Keccak-256.

<a id="blake"></a>
### <span style="color:hsl(30,80%,55%)">6.8 What do BLAKE2 and BLAKE3 add?</span>

- ***Speed with a large security margin:*** in software BLAKE2b is faster than MD5. BLAKE3 is faster again, and its tree structure lets it hash in parallel across SIMD lanes and threads.
- ***The digest length is a parameter, not a truncation:*** BLAKE2b-256 is not the first half of BLAKE2b-512, because the length is mixed into the initial state (`Blake2Test`).
- ***A built-in keyed mode:*** `new Blake2b().keyed(key)` and `new Blake3().keyed(key32)` are MACs without an HMAC wrapper, and they are immune to length extension. They are checked against the BLAKE2 reference KAT and the official BLAKE3 vectors.
- ***BLAKE3 has three modes in one function:***
  - `hash`;
  - `keyed`, which takes a 32-byte key;
  - `deriveKey(context, material)`, where distinct context strings such as `"app 2026 encryption key"` give independent keys from one secret.

  The output can be any length.
- ***Neither is FIPS-approved.*** If you need FIPS 140-3, stay with SHA-2 or SHA-3.

<a id="hash-usage"></a>
### <span style="color:hsl(340,70%,60%)">6.9 How do I use the hashes?</span>

```java
byte[] digest = Sha2.SHA_256.hash(Bytes.utf8("hello"));
String hex    = Sha2.SHA_256.hex(Bytes.utf8("hello"));           // 2cf24dba5fb0a30e…
byte[] file   = Sha2.SHA_256.hash(Path.of("release.tar.gz"));    // streamed in 8 KiB chunks
byte[] xof    = Shake.SHAKE256.hash(message, 64);                // any output length
byte[] b3     = new Blake3().hash(message);
String blobId = GitObjectId.blob(Files.readAllBytes(path));      // same as `git hash-object`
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
| Keyed BLAKE2 / BLAKE3 | The key goes into the hash's own parameters, so no nesting is needed | `Blake2b.keyed`, `Blake3.keyed` |
| Poly1305 | A polynomial mod 2¹³⁰ − 5, evaluated at a secret, clamped `r`, plus `s`. ***One-time only:*** two messages under one key reveal the key | `Poly1305FromScratch`: RFC 8439 §2.5.2, cross-checked against Bouncy Castle |
| GMAC / GHASH | A polynomial MAC over GF(2¹²⁸) | Inside `AesGcm` |
| CMAC (SP 800-38B), KMAC (SP 800-185) | A block-cipher MAC; a SHA-3-based MAC | Not implemented |

<a id="mac-usage"></a>
### <span style="color:hsl(45,80%,50%)">7.5 How do I use the MACs?</span>

```java
Hmac hmac = new Hmac(Hmac.Algorithm.HMAC_SHA256, Hmac.newKey(Hmac.Algorithm.HMAC_SHA256));
byte[] tag = hmac.tag(message);
boolean authentic = hmac.verify(message, tag);                  // constant-time comparison

String header = WebhookSignature.sign(secret, rawBody);         // "sha256=…"
boolean fromGitHub = WebhookSignature.verify(secret, rawBody, request.getHeader(WebhookSignature.HEADER));

MacFunction blake3Mac = new Blake3().keyed(key32);              // same MacFunction interface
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

***Every cipher here uses the same message layout:*** `IV or nonce ‖ ciphertext ‖ tag`. Only AEADs have a tag. RC4 and ECB have no IV.

<a id="aes-internals"></a>
### <span style="color:hsl(80,80%,50%)">9.2 How does AES work inside?</span>

```text
AES-128: the 16-byte block is a 4×4 byte state; 10 rounds (12 for AES-192, 14 for AES-256)

AddRoundKey(k0)                                        ← key whitening
rounds 1–9 : SubBytes → ShiftRows → MixColumns → AddRoundKey(kᵢ)
round 10   : SubBytes → ShiftRows →              AddRoundKey(k10)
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

- ***Each row is pinned to NIST SP 800-38A or RFC test vectors*** in its own test class.
- ***`SymmetricCipherContractTest` runs all 13 ciphers through the same checks:***
  - round trip at 11 message lengths;
  - fresh randomness on every encryption;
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

<a id="gcm"></a>
### <span style="color:hsl(120,60%,45%)">9.7 What do GCM and GCM-SIV add?</span>

- ***AES-GCM = CTR encryption + GHASH***, a polynomial MAC over GF(2¹²⁸) keyed with `H = AES(K, 0¹²⁸)`. It works in one pass, runs in parallel and has hardware support (PCLMULQDQ). It is TLS 1.3's default.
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
- ***Where you meet it:*** TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256`), WireGuard and SSH (`chacha20-poly1305@openssh.com`).
- ***The nonce rule is the same as GCM's:*** 96-bit nonces must be unique. `ChaCha20Poly1305Test` shows the XOR leak on reuse. The 32-bit counter limits one (key, nonce) pair to 256 GiB.
- ***XChaCha20-Poly1305:***
  - HChaCha20(key, nonce[0..16]) derives a subkey.
  - The inner ChaCha20-Poly1305 runs under that subkey with the nonce `0x00000000 ‖ nonce[16..24]`.
  - ***A 24-byte nonce is big enough to choose at random*** for any realistic number of messages, so no counter has to be coordinated across servers.
  - It is specified in draft-irtf-cfrg-xchacha and shipped by libsodium, but it is not in the JDK (as of JDK 27).
  - `XChaCha20Poly1305` combines the from-scratch HChaCha20 with the JDK's ChaCha20-Poly1305, and passes the draft's test vector.

<a id="legacy-ciphers"></a>
### <span style="color:hsl(340,70%,60%)">9.9 Why are RC4, DES, 3DES and Blowfish legacy?</span>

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
### <span style="color:hsl(0,70%,60%)">9.10 How do I use the ciphers?</span>

```java
AesGcm gcm = new AesGcm(AesKeys.generate(256));
byte[] message = gcm.encrypt(plaintext, Bytes.utf8("order-42"));   // nonce ‖ ciphertext ‖ tag
byte[] back    = gcm.decrypt(message,   Bytes.utf8("order-42"));   // CryptoException if anything changed

AeadCipher xchacha = new XChaCha20Poly1305(Bytes.random(32));      // random 24-byte nonces are safe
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
  - HKDF: `javax.crypto.KDF.getInstance("HKDF-SHA256")`, final since JDK 25;
  - `Blake3.deriveKey(context, material)`.

<a id="key-storage"></a>
### <span style="color:hsl(80,80%,50%)">10.2 How do I store a secret key in Java?</span>

- ***`SecretKeyStore.save(path, storePassword, alias, key)` and `load(...)`*** use a ***PKCS12*** keystore (`KeyStore.SecretKeyEntry`). Saving again adds entries to the existing file.
- ***PKCS12 has been the default keystore type since Java 9.*** JCEKS is legacy and protects entries with the weak `PBEWithMD5AndTripleDES`. See the TLS note's [KeyStore section](https://github.com/himnay/learning/blob/main/learning-security-tls.md#8-keystore-and-truststore-in-java).
- ***The keystore password comes from a secret manager or the environment***, never from source code.
- ***In production, prefer a KMS or HSM with envelope encryption:***
  - a data key encrypts the data;
  - a key-encryption key, held by the KMS, encrypts the data key;
  - you store only the wrapped data key next to the ciphertext.

  Rotation then re-wraps data keys instead of re-encrypting everything.

```java
SecretKeyStore.save(Path.of("keys.p12"), storePassword, "orders-aes", AesKeys.generate(256));
SecretKey key = SecretKeyStore.load(Path.of("keys.p12"), storePassword, "orders-aes");
```

<a id="attacks"></a>
## <span style="color:hsl(30,80%,55%)">11. 💥 <a name="h-11-attack-demo-index"><img src="images/icons/heading/README/11-attack-demo-index.svg" height="36" align="middle" alt="Attack demo index"></a></span>

| Attack | What it breaks | Demo code | Test | Fix |
|---|---|---|---|---|
| Length extension | `SHA-256(secret ‖ msg)` used as a MAC | `LengthExtensionAttack` | `LengthExtensionAttackTest` | HMAC, SHA-3, BLAKE2/3 |
| Collision | MD5 used for integrity or signatures | the Wang pair | `Md5Test` | SHA-256 or stronger |
| Precomputed table | unsalted fast password hashes | `DictionaryAttack` | `DictionaryAttackTest` | a salt + Argon2id |
| 72-byte truncation | bcrypt with long input | the `Bcrypt` guard | `BcryptTest` | reject, pre-hash, or use Argon2id |
| Pattern leak (the penguin) | ECB | `EcbPatternLeak` | `AesEcbTest` | any IV-based mode, ideally an AEAD |
| Block cut-and-paste | ECB | — | `AesEcbTest` | AEAD |
| IV bit flipping | CBC without a MAC | — | `AesCbcTest` | AEAD, or encrypt-then-MAC |
| Padding oracle | CBC without a MAC | `PaddingOracle`, `PaddingOracleAttack` | `PaddingOracleAttackTest` | AEAD |
| Ciphertext bit flipping | CTR, OFB, CFB, RC4 | `CryptoTour` | `SymmetricCipherContractTest` | AEAD |
| Keystream reuse | CTR or OFB with a repeated IV; RC4 with a reused key | — | `AesCtrTest`, `AesOfbTest`, `Rc4Test` | unique nonces |
| Nonce reuse | AES-GCM, ChaCha20-Poly1305 | — | `AesGcmTest`, `ChaCha20Poly1305Test` | AES-GCM-SIV or XChaCha20 |
| Keystream bias | RC4 | `CryptoTour` | `Rc4Test` | don't use RC4 |
| Weak keys, ignored parity bits | DES | — | `DesTest` | AES |
| Tag-comparison timing | MACs compared with `equals` | `MacFunction.verify` does it safely | — | `MessageDigest.isEqual` |

<a id="testing"></a>
## <span style="color:hsl(340,70%,60%)">12. 🧪 <a name="h-12-testing-and-test-vectors"><img src="images/icons/heading/README/12-testing-and-test-vectors.svg" height="36" align="middle" alt="Testing and test vectors"></a></span>

- ***294 tests in 44 classes***, written with JUnit Jupiter 6 and AssertJ. They follow a given/when/then layout, and `@DisplayName` names the standard and section each test follows.
- ***There are three kinds of test:***
  1. ***Known-answer tests*** against published vectors (table below), for the wrappers and the from-scratch classes alike.
  2. ***Cross-checks:*** every `*FromScratch` class is compared with the JDK or Bouncy Castle on random inputs, across block and padding boundaries.
  3. ***Contract tests:***
     - `HashFunctionContractTest` checks 16 hash configurations for determinism, fixed length, avalanche and near-identical inputs.
     - `SymmetricCipherContractTest` checks 13 ciphers for round trips at 11 lengths, randomization, AEAD tamper and AAD rejection, and stream-mode malleability.
- ***The statistical tests are reproducible.*** The avalanche, diffusion and RC4-bias tests use a seeded `java.util.Random`. Real keys always come from `SecureRandom`.
- ***The password tests use cheap parameters*** (bcrypt cost 4, 1 MiB Argon2id, scrypt N = 1024), except the tests that check the defaults.

| Source | What it covers | Test class |
|---|---|---|
| RFC 1321 | the MD5 test suite | `Md5Test` |
| Wang, Feng, Lai and Yu (2004) | an MD5 collision pair | `Md5Test` |
| FIPS 180-4 examples | SHA-1, SHA-2 | `Sha1Test`, `Sha2Test`, `Sha256FromScratchTest` |
| FIPS 202 examples | SHA-3, SHAKE | `Sha3Test`, `ShakeTest` |
| RFC 7693 + the BLAKE2 reference KATs | BLAKE2b/2s, keyed BLAKE2b | `Blake2Test` |
| BLAKE3 `test_vectors.json` | hash, keyed and derive-key modes | `Blake3Test` |
| `git hash-object` | Git blob IDs | `GitObjectIdTest` |
| RFC 4231 | HMAC-SHA-256/512 | `HmacTest`, `HmacFromScratchTest` |
| GitHub, "Validating webhook deliveries" | `X-Hub-Signature-256` | `WebhookSignatureTest` |
| RFC 8439 §2.1.1, §2.3.2, §2.4.2, §2.5.2, §2.8.2 | ChaCha20, Poly1305, the AEAD | `ChaCha20FromScratchTest`, `Poly1305FromScratchTest`, `ChaCha20Poly1305FromScratchTest`, `ChaCha20Poly1305Test` |
| draft-irtf-cfrg-xchacha-03 §2.2.1, A.3.1 | HChaCha20, XChaCha20-Poly1305 | `ChaCha20FromScratchTest`, `XChaCha20Poly1305Test` |
| RFC 7914 §11–12 | PBKDF2-HMAC-SHA256, scrypt | `Pbkdf2Test`, `ScryptTest` |
| RFC 9106 §5.3 | Argon2id | `Argon2idTest` |
| The OpenBSD/Openwall bcrypt vector; strings made by Python `bcrypt` 5.0 and `cryptography` 46 (OpenSSL Argon2id) | interoperability | `BcryptTest`, `Argon2idTest` |
| FIPS 197 Appendices A.1, B, C | AES key expansion, round trace, AES-128/192/256 | `AesFromScratchTest` |
| NIST SP 800-38A Appendix F | ECB, CBC, CFB128, OFB, CTR | `AesEcbTest`, `AesCbcTest`, `AesCfbTest`, `AesOfbTest`, `AesCtrTest`, `CbcFromScratchTest`, `CtrFromScratchTest` |
| McGrew and Viega, GCM specification, test cases 1–2 | AES-GCM | `AesGcmTest` |
| RFC 8452 Appendix C.1 | AES-GCM-SIV | `AesGcmSivTest` |
| RFC 6229 + the classic RC4 examples | RC4 | `Rc4Test` |
| Eric Young's Blowfish test vectors | Blowfish | `BlowfishTest` |
| Grabbe, "The DES Algorithm Illustrated" | DES | `DesTest`, `TripleDesTest` |
| NIST SP 800-67 example | 3DES | `TripleDesTest` |

<a id="project-structure"></a>
## <span style="color:hsl(212,80%,58%)">13. 📁 <a name="h-13-project-structure"><img src="images/icons/heading/README/13-project-structure.svg" height="36" align="middle" alt="Project structure"></a></span>

```text
learning-crypto/
├── pom.xml                         Java 27, Bouncy Castle 1.87, JUnit 6, AssertJ, enforcer, exec plugin
├── .github/workflows/ci.yml        mvn -B verify on Temurin 27
└── src/
    ├── main/java/com/org/learning/crypto/
    │   ├── CryptoTour.java         the runnable tour (mvn -q compile exec:java)
    │   ├── common/                 Bytes, CryptoException
    │   ├── hash/                   HashFunction
    │   │   ├── md5/  sha1/  sha2/  sha3/  blake2/  blake3/
    │   ├── mac/                    MacFunction
    │   │   ├── hmac/  poly1305/
    │   ├── password/               PasswordHasher, PhcString, DictionaryAttack
    │   │   ├── argon2/  scrypt/  bcrypt/  pbkdf2/
    │   └── symmetric/              SymmetricCipher, AeadCipher, SecretKeyStore
    │       ├── aes/                AesKeys, AesFromScratch
    │       │   ├── ecb/  cbc/  cfb/  ofb/  ctr/  gcm/  gcmsiv/
    │       ├── chacha20/           ChaCha20, Poly1305 AEAD, XChaCha20
    │       └── rc4/  des/  tripledes/  blowfish/
    └── test/java/com/org/learning/crypto/
        └── …                       mirrors main: a test class per class, plus the two contract tests
```

<a id="references"></a>
## <span style="color:hsl(285,80%,58%)">14. 📚 <a name="h-14-references"><img src="images/icons/heading/README/14-references.svg" height="36" align="middle" alt="References"></a></span>

Standards:

- NIST [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) (SHA-1, SHA-2) · [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) (SHA-3) · [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) (AES) · [SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final) (modes) · [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) (GCM) · [SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) (algorithm transitions)
- IETF [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321) (MD5) · [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) (HMAC) · [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) (HMAC-SHA-2 vectors) · [RFC 6229](https://www.rfc-editor.org/rfc/rfc6229) (RC4 vectors) · [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465) (no RC4 in TLS) · [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693) (BLAKE2) · [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914) (scrypt) · [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) (PBKDF2) · [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) (ChaCha20-Poly1305) · [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452) (AES-GCM-SIV) · [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) (Argon2) · [draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) (XChaCha20)
- [BLAKE3 specification](https://github.com/BLAKE3-team/BLAKE3-specs) · [PHC string format](https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md)

Guidance and advisories:

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) · [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [GitHub: Validating webhook deliveries](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
- [Spring Security CVE-2025-22228](https://spring.io/security/cve-2025-22228) · Okta security advisory on AD/LDAP delegated authentication with usernames of 52 or more characters (30 October 2024)

Attacks and papers:

- Wang and Yu, "How to Break MD5 and Other Hash Functions" (EUROCRYPT 2005) · [SHAttered](https://shattered.io/) (2017) · [SHA-1 is a Shambles](https://sha-mbles.github.io/) (2020)
- Vaudenay, "Security Flaws Induced by CBC Padding" (EUROCRYPT 2002) · Joux, "Authentication Failures in NIST version of GCM" (2006) · Böck, Zauner, Devlin, Somorovsky and Jovanovic, "Nonce-Disrespecting Adversaries" (2016)
- Mantin and Shamir, "A Practical Attack on Broadcast RC4" (FSE 2001) · Fluhrer, Mantin and Shamir, "Weaknesses in the Key Scheduling Algorithm of RC4" (SAC 2001) · [Sweet32](https://sweet32.info/) (Bhargavan and Leurent, 2016)
- Duong and Rizzo, "Flickr's API Signature Forgery Vulnerability" (2009)

Related notes and repos:

- Crypto note: [§1 Hashing](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#1-hashing) · [§2 Symmetric encryption](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#2-symmetric-encryption) · [§5 Post-quantum cryptography](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#5-what-is-post-quantum-cryptography) · [§6 AES rounds](https://github.com/himnay/learning/blob/main/learning-security-crypto.md#6-how-do-aes-rounds-and-diffie-hellman-key-agreement-work-internally)
- TLS note: [§8 KeyStore and TrustStore](https://github.com/himnay/learning/blob/main/learning-security-tls.md#8-keystore-and-truststore-in-java)
- [learning-mtls](https://github.com/himnay/learning-mtls): mutual TLS and OAuth 2.0 between Spring Boot services · [learning-totp](https://github.com/himnay/learning-totp): HMAC-based one-time passwords
