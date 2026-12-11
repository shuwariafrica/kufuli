# kufuli

Cryptography for Scala 3 over each platform's own engine: JCA on the JVM (JDK 25+), `node:crypto`
on Node.js, and aws-lc on Scala Native. One API on every platform; a capability a platform lacks is
a compile error naming it.

> **Status:** pre-release and under active development. The API is not yet stable.

Keys are the back end's own key objects, typed by their algorithm, so an AEAD key cannot sign and a
P-256 key cannot verify a P-384 signature. Failures that depend on data are typed values; misuse of
a key after it is destroyed is an exception.

## Adding it to a build

```scala
libraryDependencies += "africa.shuwari" %%% "kufuli" % "<version>"
```

| Artifact          | Holds                                                                    |
| ----------------- | ------------------------------------------------------------------------ |
| `kufuli`          | Every primitive and the recipes, as direct (synchronous) operations.     |
| `kufuli-effect`   | The same operations returning `boilerplate.effect.Eff`, on cats-effect.  |
| `kufuli-jose`     | JWT and JWS, JWK sets, COSE, and signed update metadata.                 |
| `kufuli-password` | Argon2id password hashing in the PHC string format.                      |
| `kufuli-x509`     | Certificate path validation and stapled-OCSP verification.               |
| `kufuli-testkit`  | A seeded `Random` that makes kufuli's output reproducible in tests.      |
| `kufuli-tpm`      | Keys sealed to the host's TPM 2.0, on Scala Native on Linux.             |

The Scala Native artifacts link aws-lc, and `kufuli-password` libargon2, provisioned with sbt-snx.
`kufuli-tpm` links the system's tpm2-tss 4 by soname (`libtss2-esys.so.0`, `libtss2-mu.so.0`,
`libtss2-tctildr.so.0`), so the host needs its runtime libraries and the TCTI it opens: the device
TCTI for `TPM.open()`.

## Sealing data at rest

A sealed box draws its nonce and authenticates the caller's identity for the record with it:

```scala
import boilerplate.Slice
import kufuli.*

val aad = Slice.of("user-42".getBytes)
val key = AES256GCM.generate()             // SecretKey.of(AES256GCM)(raw) reads a stored key
val box = key.seal(Slice.of(accountNumber), aad)
val plain = key.open(box, aad)             // Either[AuthFailed.type, Slice[Write]]
```

`box.toSlice` is the stored form, and `SealedBox.parse(AES256GCM)` reads it back. A `Keyring` seals
under its primary key and opens a box any key it holds sealed, so rotation is a value:

```scala
val ring = Keyring.of(KeyId(1) -> key2025).flatMap(_.rotated(KeyId(2) -> key2026))
```

Content larger than memory seals in segments, each opening only in order and under the stream's
identity; the sealer's key ends with the final segment, and the opener's `finish` refuses a stream
cut short:

```scala
val writer = Segments.sealer(key, Slice.of("backup 42".getBytes))   // writer.header is stored first
val first  = writer.seal(Slice.of(chunk1), last = false)
val second = writer.seal(Slice.of(chunk2), last = true)
```

## Sealing to a named reader

HPKE (RFC 9180, base mode) seals to the holder of an X25519 or a P-256 public key, the suite naming the KEM:

```scala
val box = HPKE.seal(HPKE.Suite.X25519ChaCha20Poly1305, reader, info, aad, Slice.of(message))
HPKE.open(HPKE.Suite.X25519ChaCha20Poly1305, readerPair, box, info, aad)   // Either[AuthFailed.type | InvalidKey, ...]
HPKE.seal(HPKE.Suite.P256AES128GCM, p256Reader, info, aad, Slice.of(message))
```

## Recovering a root from two shares

`Escrow.split(root, keeper, organisation)` wraps a root under a key only two shares derive together: the keeper's, an
HMAC key drawn at random or derived from the keeper's words with `Argon2.deriveKey`, and the organisation's, sealed to
the organisation's X25519 or P-256 key. `Escrow.openShare(record, organisation)` opens that share with the
organisation's key pair, and under `kufuli.effect.given` with a holder that keeps the key;
`Escrow.recover(record, keeper, organisationShare, AES256GCM)` gives the root back, and either share alone is
`AuthFailed`.

## Signing and verifying

```scala
val pair = Ed25519.generate()
val sig = pair.privateKey.sign(Slice.of(message))
pair.publicKey.verify(Slice.of(message), sig)   // Either[SignatureRejected.type, Unit]
```

RSA names its size and its padding: `RSA.generate(RSA.bits(3072))`,
`key.sign(data, Scheme.RSAPSS(SHA256))`. Keys enter through doors named by the format in hand -
`PublicKey.parse(P256)(spki)`, `PublicKey.parse(Ed25519)(raw)`, `PrivateKey.parse(RSA)(pkcs8)`, and
`PrivateKey.of(Ed25519)(seed)` for a key a seed determines. A curve key's raw form is its SEC 1 point:
`PublicKey.parse(P256)(raw)` reads it compressed or uncompressed, `key.raw` writes it uncompressed and
`key.point(PointForm.Compressed)` compressed.

## Meeting a counterparty's format

What a counterparty mandates and a design would not choose is reached only by naming an `interop`
value, and no recipe accepts one:

```scala
val key = SecretKey.of(interop.AES256CBC)(Slice.of(keyBytes))
key.encrypt(iv, Slice.of(payload))                      // Either[codec.Malformed, Bytes]: an IV of another length is refused
publicKey.encrypt(Slice.of(password), interop.PKCS1v15) // to the counterparty's key; kufuli has no PKCS#1 v1.5 decryption
privateKey.sign(Slice.of(invoice), interop.SHA1withRSA)
```

ECB keys (`AES128ECB`, `AES256ECB`, `TDEA`) take no IV and CBC and CFB keys need one, each as its
type says. `OAEP(SHA256)`, `interop.OAEPSHA1` and `OAEP.Split(SHA256, SHA1)` name OAEP's hashes.

## Running a record protocol

A record cipher is one prepared context per key, with the nonce explicit both ways and the key's usage limits counted:

```scala
val cipher = key.cipher()                                  // key.cipher(AeadLimits.of(...)) to set the limits
Nonce.xorInto(iv, sequence, nonce)                         // RFC 9846 5.3
cipher.encrypt(out, record, header, nonce)                 // Either[BudgetExhausted.type, Int]
```

A record that repeats the previous record's nonce is refused on every platform. QUIC's header protection is prepared
once per key, `hpKey.headerProtector()`, and a traffic secret handed over by a TLS library enters as
`PRK.of(SHA256)(secret)`.

## Sealing database pages from C

On Scala Native, `PageSealer.prepare(key)` seals pages in place with XChaCha20-Poly1305 under a fresh nonce each,
reserving 40 bytes at each page's end, and `transfer()` hands the prepared context to an engine's C layer, which
calls `kufuli_page_seal`, `kufuli_page_open` and `kufuli_pages_free` from `kufuli_pages.h` with no managed code per
page. `PageSealer.transient()` seals temporary files under a key that is never stored.

## Running in cats-effect

`import kufuli.effect.given` selects the effect form of every operation under the same name, with
its typed error in the channel and work that holds a thread, such as RSA generation or PBKDF2, off the thread that
serves the program: cats-effect's blocking pool on the JVM and Native, libuv's pool on Node, so the event loop keeps
serving:

```scala
import kufuli.effect.given

for
  pair <- Ed25519.generate()
  sig  <- pair.privateKey.sign(Slice.of(message))
  _    <- pair.publicKey.verify(Slice.of(message), sig)   // Eff[SignatureRejected.type, Unit]
yield ()
```

What a back end holds - a record cipher, a header protector, a page sealer, a hasher - is an `EffResource` there.
`SHA256.digest(next, progress)` digests a source of any length chunk by chunk, reporting the bytes read, and stops
between chunks when its fibre is cancelled. A key held where the program cannot read it - a hardware token, a cloud
KMS - enters as a holder: `HeldSigning`, `HeldAgreement`, `HeldDecryption` or `Sealing`, each typed by its own error,
and `HeldSigning.local` and `HeldAgreement.local` serve a key kufuli holds.

## Issuing and checking JWTs

The `alg` fixes the key type, the audience and the algorithm allowlist are required, and a token
with no `exp` is refused unless the policy opts out by name. Nothing reads a clock: the instant comes
from the caller.

```scala
import kufuli.jose.*

val claims = JWT.Claims.empty.subject("user-1").audience("api").expiresIn(1.hour)
val policy = JWT.Policy("api", ES256, EdDSA)

for
  token <- JWT.sign(claims, ES256, "key-1", now)(p256.privateKey)
  who   <- JWT.verify(token.compact, jwks, policy, now)   // Eff[JWT.Rejected, JWT.Verified]
yield who
```

An HMAC key under its hash's length is refused for HS256, HS384 and HS512 (RFC 7518 3.2).

## Verifying signed updates

`Update` verifies update metadata on TUF's model: a root names keys, each with the COSE algorithm it
signs under, and roles, each a threshold of those keys. A program ships its first root and persists
`Trusted.bytes` after each rotation:

```scala
import kufuli.jose.*

for
  trusted <- Update.trust(Slice.of(shippedRoot))
  rotated <- trusted.rotate(Slice.of(nextRoot))                // signed by both roots' thresholds
  release <- rotated.admit(Slice.of(offered), "release", installed, now)
yield release.payload                                          // the role's content, the program's to read
```

`admit` takes only a set newer than the one installed, unexpired under an unexpired root; `load`
verifies the installed set at start under today's keys, with no expiry gate. Metadata is COSE_Sign
over deterministic CBOR, signed in two phases: `Update.prepare` gives each key's `input`, and
`complete` takes each holder's signature.

`CoseSign1.prepare(alg, claim, x5chain)` writes C2PA 2.4's claim signature: COSE_Sign1, the claim
detached and the certificate chain protected. `complete(signature, unprotected, reserved)` adds the
time-stamp and the OCSP responses and fills the space reserved for it exactly, and
`CoseSign1.placeholder(reserved)` is the structure that holds that space before the claim is signed.

## Hashing passwords

`Password.hash` stores Argon2id as a PHC string; verification takes the current policy and says when
a stored hash should be recomputed:

```scala
import kufuli.password.*

val column = Password.hash(Slice.of(password), Argon2Params.default).value   // the text to store

PasswordHash.parse(column).map(Password.verify(Slice.of(attempt), _, Argon2Params.default)) match
  case Left(MalformedHash)                        => // the stored column is corrupt
  case Right(PasswordCheck.Rejected)              => // refuse the login
  case Right(PasswordCheck.Verified(Some(newer))) => // accept, then rehash under `newer`
  case Right(PasswordCheck.Verified(None))        => // accept
```

`Argon2Params.of(Measure.Mebibyte(64), 3, 4)`, with world-quantity's `Measure`, names a cost, up to
4 GiB of memory and 1,024 passes; a stored hash's text chooses what its verification costs, so it is
read only through `parse`.
`Argon2.deriveKey(AES256KW)(words, salt, params)` derives a key from a person's words, with a salt of
at least 8 bytes stored beside what the key protects.

A hash imported from another system is verified once and replaced: `ImportedHash.parse(stored)` reads
Django's PBKDF2 on every platform and bcrypt on the JVM; elsewhere a bcrypt hash verifies as
`UnsupportedHash`. Every match names the policy to rehash under. `import
kufuli.password.effect.given` selects the effect form of each operation.

## Reproducing output in tests

Every draw kufuli makes - a symmetric key, a nonce, a salt, an escrow share, HPKE's X25519 ephemeral key -
comes from the `Random` in scope, so a test that supplies the testkit's source gets the same bytes on
every platform for the same seed and the same order of draws:

```scala
libraryDependencies += "africa.shuwari" %%% "kufuli-testkit" % "<version>" % Test
```

```scala
import kufuli.testkit.DRBG

given Random = DRBG(Slice.of("fixture".getBytes))
val box = key.seal(Slice.of(record), aad)   // the same box on every run
```

A key pair is the back end's own, a P-256 seal's ephemeral pair included, and the page sealer draws its nonces in C,
so neither draws from it; a fixed pair comes from `PrivateKey.of(alg)(seed)`.

## Platform capabilities

| Capability                                                     | JVM | Node | Native |
| -------------------------------------------------------------- | :-: | :--: | :----: |
| AES-GCM, ChaCha20-Poly1305, HMAC, HKDF, PBKDF2, AES-KW/KWP     | yes | yes  |  yes   |
| SHA-2, SHA3-256, MD5 (`interop.MD5`)                           | yes | yes  |  yes   |
| Ed25519, X25519, ECDSA and ECDH on P-256/384/521, RSA          | yes | yes  |  yes   |
| ML-DSA-44/65/87, ML-KEM-768/1024, HPKE                         | yes | yes  |  yes   |
| Record ciphers and QUIC header protection                      | yes | yes  |  yes   |
| ECDSA and ECDH on secp256k1, Keccak-256, AES-256-GCM-SIV       | no  | yes  |  yes   |
| A public key derived from its private key                      | no  | yes  |  yes   |
| OAEP with a separate MGF1 hash (`OAEP.Split`)                  | yes |  no  |  yes   |
| XChaCha20-Poly1305, the page sealer                            | no  |  no  |  yes   |
| Argon2id                                                       | yes | yes  |  yes   |
| bcrypt, for imported password hashes                           | yes |  no  |   no   |

## Requirements

- Scala 3.9.
- JVM: JDK 25 or later.
- Node.js: 24.7 or later.
- Scala Native: 0.5.13 with a C toolchain.

## Licence

MIT. Third-party components vendored as git submodules under `vendor/` keep their licences and are
acknowledged in [`NOTICE`](NOTICE).
