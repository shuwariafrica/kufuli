/*
 * Copyright (c) 2026 Ali Rashid.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
 * IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package kufuli.effect

import scala.annotation.targetName

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write
import boilerplate.effect.Eff
import boilerplate.effect.EffResource
import boilerplate.effect.UEff

import kufuli.*

// The effect tier: every back-end operation of every direct receiver, under the same name, returning
// `Eff` with its typed errors in the channel, or `EffResource` for what a back end holds. A given in
// lexical scope is searched for extensions before the receiver's companion, so importing this given
// selects these forms over the direct ones, and binds no term name: a consumer's own `open`, `parse`
// or `digest` stays theirs. Each form wraps its direct form: `Eff.suspend` or `Eff.delay` for work measured in
// microseconds, and work that holds a thread (RSA generation, PBKDF2) off the thread that serves the program - on the
// JVM and Native cats-effect's blocking pool, on Node libuv's pool through node:crypto's asynchronous forms.

// Where work that holds a thread runs: each platform's `OffloadPlatform` - the blocking pool over
// the direct form on the JVM and Native (`OffloadBlocking`), libuv's pool through the capability's
// asynchronous form on Node. Each form validates before it hands the work over.
private[effect] object Offload extends OffloadPlatform:
  def pbkdf2(hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, length: Int)(using
    KDF
  ): UEff[Array[Byte]] =
    Eff.suspend(PBKDF2.check(hash, iterations, length)).flatMap(_ => octets(hash, password, salt, iterations, length))

// The blocking pool's forms: the JVM's and Native's `OffloadPlatform`.
private[effect] trait OffloadBlocking:
  def generate[A <: Algorithm](bits: Int)(using k: Keys[A]): UEff[(PublicHandle, PrivateHandle)] = Eff.suspendBlocking(k.generate(bits))
  protected def octets(hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, length: Int)(using
    k: KDF
  ): UEff[Array[Byte]] =
    Eff.suspendBlocking(k.pbkdf2(hash, password, salt, iterations, length))

/** The effect tier, as one given: `import kufuli.effect.given`. */
sealed trait EffectTier
given tier: EffectTier:
  extension (n: Nonce.type)
    @targetName("randomNonce") def random[A <: AeadAlgorithm](spec: AeadSpec[A])(using Random): UEff[Nonce[A]] =
      Eff.suspend(Nonce.random(Nonce)(spec))
  extension (r: Random.type)
    def bytes(n: Int)(using source: Random): UEff[Bytes] = Eff.suspend(Random.bytes(Random)(n))
    def fill(dst: Slice[Write])(using source: Random): UEff[Unit] = Eff.suspend(Random.fill(Random)(dst))

  extension [D <: HashAlgorithm](h: HashSpec[D])
    /** One message's digest, on the calling thread - Node's event loop included - for time
      * proportional to its length; data of any size goes through the streamed `digest`.
      */
    def digest(data: Slice[Read])(using Hashing[D]): UEff[Digest[D]] = Eff.suspend(HashSpec.digest(h)(data))
    def hasher()(using Hashing[D]): EffResource[Nothing, Hasher[D]] =
      EffResource.make(Eff.suspend(HashSpec.hasher(h)()))(x => Eff.suspend(x.close()))

    /** Digests a source of any length: `next` yields chunks until `None`, `progress` hears the
      * running byte count, and cancelling the fibre stops between chunks. The thread is handed back
      * between chunks, so data of any size holds the thread that serves the program - on Node the
      * event loop - one chunk at a time.
      */
    def digest[E <: Throwable](next: Eff[E, Option[Slice[Read]]], progress: Long => UEff[Unit])(using Hashing[D]): Eff[E, Digest[D]] =
      hasher().use { x =>
        def loop(total: Long): Eff[E, Digest[D]] =
          next.flatMap {
            case None        => Eff.suspend(x.digest)
            case Some(chunk) =>
              Eff
                .suspend(x.update(chunk))
                .flatMap(_ => progress(total + chunk.length))
                .flatMap(_ => Eff.cede)
                .flatMap(_ => loop(total + chunk.length))
          }
        loop(0)
      }
  end extension

  extension [A <: Algorithm](t: KeyType[A])
    def generate()(using Keys[A], KeyType.Unparameterised[A]): UEff[KeyPair[A]] = Eff.suspend(KeyType.generate(t)())
  extension (r: RSA.type)
    @targetName("generateRSA") def generate(size: RSA.Size)(using Keys[RSA]): UEff[KeyPair[RSA]] =
      Offload.generate[RSA](size.bits).map(KeyPair.held)
  extension [A <: AeadAlgorithm](spec: AeadSpec[A])
    @targetName("generateAead") def generate()(using Random): UEff[SecretKey[A]] = Eff.suspend(AeadSpec.generate(spec)())
  extension [W <: WrapAlgorithm](spec: WrapSpec[W])
    @targetName("generateWrap") def generate()(using Random): UEff[SecretKey[W]] = Eff.suspend(WrapSpec.generate(spec)())
  extension [H <: HashAlgorithm](spec: MacSpec[H])
    @targetName("generateMac") def generate()(using Random): UEff[SecretKey[HMAC[H]]] = Eff.suspend(MacSpec.generate(spec)())

  extension (door: PublicKey.type)
    def parse[A <: Algorithm](alg: KeyType[A])(der: SPKI)(using Keys[A]): Eff[InvalidKey, PublicKey[A]] =
      Eff.delay(PublicKey.parse(PublicKey)(alg)(der))
    @targetName("parseRaw")
    def parse[A <: Algorithm](alg: KeyType[A])(raw: Raw)(using RawKeys[A]): Eff[InvalidKey, PublicKey[A]] =
      Eff.delay(PublicKey.parse(PublicKey)(alg)(raw))
    def of(alg: RSA.type)(components: RSA.Components)(using Keys[RSA]): Eff[InvalidKey, PublicKey[RSA]] =
      Eff.delay(PublicKey.of(PublicKey)(alg)(components))
  extension (door: PrivateKey.type)
    def parse[A <: Algorithm](alg: KeyType[A])(der: PKCS8)(using Keys[A]): Eff[InvalidKey, PrivateKey[A]] =
      Eff.delay(PrivateKey.parse(PrivateKey)(alg)(der))
    def of[A <: Algorithm](alg: KeyType[A])(seed: Slice[Read])(using Keys[A], KeyType.Seeded[A]): Eff[InvalidKey, PrivateKey[A]] =
      Eff.delay(PrivateKey.of(PrivateKey)(alg)(seed))
  extension (door: ImportedPublicKey.type)
    def parse(der: SPKI): Eff[InvalidKey, ImportedPublicKey] = Eff.delay(ImportedPublicKey.parse(ImportedPublicKey)(der))
  extension (door: SecretKey.type)
    def of[A <: AeadAlgorithm](spec: AeadSpec[A])(bytes: Slice[Read]): Eff[InvalidKey, SecretKey[A]] =
      Eff.delay(SecretKey.of(SecretKey)(spec)(bytes))
    @targetName("ofMac")
    def of[H <: HashAlgorithm](spec: MacSpec[H])(bytes: Slice[Read]): Eff[InvalidKey, SecretKey[HMAC[H]]] =
      Eff.delay(SecretKey.of(SecretKey)(spec)(bytes))
    @targetName("ofWrap")
    def of[W <: WrapAlgorithm](spec: WrapSpec[W])(bytes: Slice[Read]): Eff[InvalidKey, SecretKey[W]] =
      Eff.delay(SecretKey.of(SecretKey)(spec)(bytes))

  extension [A <: Algorithm](k: PublicKey[A])
    def spki(using Keys[A]): UEff[SPKI] = Eff.suspend(PublicKey.spki(k))
    def raw(using RawKeys[A]): UEff[Raw] = Eff.suspend(PublicKey.raw(k))
  extension [C <: Curve](k: PublicKey[C]) def point(form: PointForm)(using RawKeys[C]): UEff[Raw] = Eff.suspend(PublicKey.point(k)(form))
  extension [A <: Algorithm](k: PrivateKey[A])
    def pkcs8(using Keys[A]): Eff[KeyNotExportable.type, PKCS8] = Eff.delay(PrivateKey.pkcs8(k))
    def publicKey()(using DerivesPublic[A]): UEff[PublicKey[A]] = Eff.suspend(PrivateKey.publicKey(k)())
    @targetName("destroyPrivate") def destroy(): UEff[Unit] = Eff.suspend(PrivateKey.destroy(k)())

  extension [A <: SignatureAlgorithm](k: PrivateKey[A])
    def sign(data: Slice[Read])(using Signing[A], Scheme.Default[A]): UEff[Signature[A]] = Eff.suspend(PrivateKey.sign(k)(data))
    def sign(data: Slice[Read], scheme: Scheme[A])(using Signing[A]): UEff[Signature[A]] = Eff.suspend(PrivateKey.sign(k)(data, scheme))
    def signer()(using Signing[A], Scheme.Default[A]): UEff[Signer[A]] = Eff.suspend(PrivateKey.signer(k)())
    def signer(scheme: Scheme[A])(using Signing[A]): UEff[Signer[A]] = Eff.suspend(PrivateKey.signer(k)(scheme))
  extension [A <: SignatureAlgorithm](k: PublicKey[A])
    def verify(data: Slice[Read], signature: Signature[A])(using Signing[A], Scheme.Default[A]): Eff[SignatureRejected.type, Unit] =
      Eff.delay(PublicKey.verify(k)(data, signature))
    def verify(data: Slice[Read], signature: Signature[A], scheme: Scheme[A])(using Signing[A]): Eff[SignatureRejected.type, Unit] =
      Eff.delay(PublicKey.verify(k)(data, signature, scheme))
    def verifier()(using Signing[A], Scheme.Default[A]): UEff[Verifier[A]] = Eff.suspend(PublicKey.verifier(k)())
    def verifier(scheme: Scheme[A])(using Signing[A]): UEff[Verifier[A]] = Eff.suspend(PublicKey.verifier(k)(scheme))

  extension (k: PublicKey[RSA])
    def encrypt(plaintext: Slice[Read], scheme: OAEP)(using RSACrypt): UEff[Bytes] = Eff.suspend(PublicKey.encrypt(k)(plaintext, scheme))
  extension (k: PrivateKey[RSA])
    def decrypt(ciphertext: Slice[Read], scheme: OAEP)(using RSACrypt): Eff[AuthFailed.type, Slice[Write]] =
      Eff.delay(PrivateKey.decrypt(k)(ciphertext, scheme))
  extension [A <: AgreementAlgorithm](k: PrivateKey[A])
    def agree(peer: PublicKey[A])(using Agreement[A]): UEff[SharedSecret] = Eff.suspend(PrivateKey.agree(k)(peer))
  extension [K <: KemAlgorithm](k: PublicKey[K])
    def encapsulate()(using KEM[K]): UEff[Encapsulated[K]] = Eff.suspend(PublicKey.encapsulate(k)())
  extension [K <: KemAlgorithm](k: PrivateKey[K])
    def decapsulate(ciphertext: KemCiphertext[K])(using KEM[K]): UEff[SharedSecret] = Eff.suspend(PrivateKey.decapsulate(k)(ciphertext))

  extension [A <: AeadAlgorithm](k: SecretKey[A])
    /** One message, on the calling thread - Node's event loop included - for time proportional to
      * its length; data of any size goes through `Segments`.
      */
    def encrypt(nonce: Nonce[A], aad: Slice[Read], plaintext: Slice[Read])(using AEAD[A]): UEff[Bytes] =
      Eff.suspend(SecretKey.encrypt(k)(nonce, aad, plaintext))

    /** One message, on the calling thread - Node's event loop included - for time proportional to
      * its length; data of any size goes through `Segments`.
      */
    def decrypt(nonce: Nonce[A], aad: Slice[Read], ciphertext: Slice[Read])(using AEAD[A]): Eff[AuthFailed.type, Slice[Write]] =
      Eff.delay(SecretKey.decrypt(k)(nonce, aad, ciphertext))

    /** One message, on the calling thread - Node's event loop included - for time proportional to
      * its length; data of any size goes through `Segments`.
      */
    def seal(plaintext: Slice[Read], aad: Slice[Read])(using AEAD[A], Random, AeadSpec[A]): UEff[SealedBox[A]] =
      Eff.suspend(SecretKey.seal(k)(plaintext, aad))

    /** One message, on the calling thread - Node's event loop included - for time proportional to
      * its length; data of any size goes through `Segments`.
      */
    def open(box: SealedBox[A], aad: Slice[Read])(using AEAD[A], AeadSpec[A]): Eff[AuthFailed.type, Slice[Write]] =
      Eff.delay(SecretKey.open(k)(box, aad))
    def cipher()(using AEAD[A], AeadSpec[A]): EffResource[Nothing, Cipher[A]] =
      EffResource.make(Eff.suspend(SecretKey.cipher(k)()))(c => Eff.suspend(c.close()))
    def cipher(limits: AeadLimits)(using AEAD[A], AeadSpec[A]): EffResource[Nothing, Cipher[A]] =
      EffResource.make(Eff.suspend(SecretKey.cipher(k)(limits)))(c => Eff.suspend(c.close()))
    def headerProtector()(using HeaderProtection[A]): EffResource[Nothing, HeaderProtector[A]] =
      EffResource.make(Eff.suspend(SecretKey.headerProtector(k)()))(h => Eff.suspend(h.close()))
  end extension
  extension [H <: HashAlgorithm](k: SecretKey[HMAC[H]])
    def tag(data: Slice[Read])(using MAC[H]): UEff[Tag[HMAC[H]]] = Eff.suspend(SecretKey.tag(k)(data))
    @targetName("verifyTag") def verify(data: Slice[Read], tag: Tag[HMAC[H]])(using MAC[H]): Eff[SignatureRejected.type, Unit] =
      Eff.delay(SecretKey.verify(k)(data, tag))
    def authenticator()(using MAC[H]): UEff[Authenticator[H]] = Eff.suspend(SecretKey.authenticator(k)())
  extension [W <: WrapAlgorithm](kek: SecretKey[W])
    def wrap[A <: SymmetricAlgorithm](target: SecretKey[A])(using Wrap[W], WrapSpec[W]): Eff[NotWrappable.type, Bytes] =
      Eff.delay(SecretKey.wrap(kek)(target))
    def unwrap[A <: AeadAlgorithm](wrapped: Slice[Read], as: AeadSpec[A])(using Wrap[W]): Eff[AuthFailed.type | InvalidKey, SecretKey[A]] =
      Eff.delay(SecretKey.unwrap(kek)(wrapped, as))
  extension [A <: SymmetricAlgorithm](k: SecretKey[A])
    @targetName("destroySecret") def destroy(): UEff[Unit] = Eff.suspend(SecretKey.destroy(k)())

  extension [A <: AeadAlgorithm](ring: Keyring[A])
    /** One message, on the calling thread - Node's event loop included - for time proportional to
      * its length; data of any size goes through `Segments`.
      */
    @targetName("ringSeal")
    def seal(plaintext: Slice[Read], aad: Slice[Read])(using AEAD[A], Random, AeadSpec[A]): UEff[SealedBox[A]] =
      Eff.suspend(Keyring.seal(ring)(plaintext, aad))

    /** One message, on the calling thread - Node's event loop included - for time proportional to
      * its length; data of any size goes through `Segments`.
      */
    @targetName("ringOpen")
    def open(box: SealedBox[A], aad: Slice[Read])(using AEAD[A], AeadSpec[A]): Eff[AuthFailed.type, Slice[Write]] =
      Eff.delay(Keyring.open(ring)(box, aad))
  end extension
  extension [H <: HashAlgorithm](ring: Keyring[HMAC[H]])
    @targetName("ringTag")
    def tag(data: Slice[Read])(using MAC[H]): UEff[Tag[HMAC[H]]] = Eff.suspend(Keyring.tag(ring)(data))
    @targetName("ringVerify")
    def verify(data: Slice[Read], tag: Tag[HMAC[H]])(using MAC[H]): Eff[SignatureRejected.type, Unit] =
      Eff.delay(Keyring.verify(ring)(data, tag))

  extension (door: PRK.type)
    @targetName("prkOf") def of(hash: HashSpec[? <: SHA2])(bytes: Slice[Read]): Eff[InvalidKey, PRK] = Eff.delay(PRK.of(PRK)(hash)(bytes))
  extension (h: HKDF.type)
    def extract(hash: HashSpec[? <: SHA2], salt: Slice[Read], ikm: Slice[Read])(using KDF): UEff[PRK] =
      Eff.suspend(HKDF.extract(HKDF)(hash, salt, ikm))
    def expand(hash: HashSpec[? <: SHA2], prk: PRK, info: Slice[Read], length: Int)(using KDF): UEff[Slice[Write]] =
      Eff.suspend(HKDF.expand(HKDF)(hash, prk, info, length))
    def expandLabel(hash: HashSpec[? <: SHA2], prk: PRK, label: String, context: Slice[Read], length: Int)(using KDF): UEff[Slice[Write]] =
      Eff.suspend(HKDF.expandLabel(HKDF)(hash, prk, label, context, length))
  extension (p: PBKDF2.type)
    def derive(hash: HashSpec[? <: SHA2 | SHA1], password: Slice[Read], salt: Slice[Read], iterations: Int, length: Int)(using
      KDF
    ): UEff[Slice[Write]] =
      Offload.pbkdf2(hash, password, salt, iterations, length).map(Slice.of)
    def derive[A <: AeadAlgorithm](
      hash: HashSpec[? <: SHA2 | SHA1],
      password: Slice[Read],
      salt: Slice[Read],
      iterations: Int,
      as: AeadSpec[A])(using
      KDF
    ): UEff[SecretKey[A]] =
      Offload.pbkdf2(hash, password, salt, iterations, as.keyLength).map(SecretKey.adopt[A])
    def derive[H <: HashAlgorithm](
      hash: HashSpec[? <: SHA2 | SHA1],
      password: Slice[Read],
      salt: Slice[Read],
      iterations: Int,
      as: MacSpec[H])(using
      KDF
    ): UEff[SecretKey[HMAC[H]]] =
      Offload.pbkdf2(hash, password, salt, iterations, as.hash.length).map(SecretKey.adopt[HMAC[H]])
    def derive[W <: WrapAlgorithm](
      hash: HashSpec[? <: SHA2 | SHA1],
      password: Slice[Read],
      salt: Slice[Read],
      iterations: Int,
      as: WrapSpec[W])(using
      KDF
    ): UEff[SecretKey[W]] =
      Offload.pbkdf2(hash, password, salt, iterations, as.keyLength).map(SecretKey.adopt[W])
  end extension
  extension (z: SharedSecret)
    def deriveKey[A <: AeadAlgorithm](hash: HashSpec[? <: SHA2], salt: Slice[Read], info: Slice[Read], as: AeadSpec[A])(using
      KDF): UEff[SecretKey[A]] =
      Eff.suspend(SharedSecret.deriveKey(z)(hash, salt, info, as))

  extension (h: HPKE.type)
    def seal[K <: AgreementAlgorithm, A <: AeadAlgorithm](
      suite: HPKE.Suite[K, A],
      to: PublicKey[K],
      info: Slice[Read],
      aad: Slice[Read],
      plaintext: Slice[Read])(using
      Keys[K],
      RawKeys[K],
      Agreement[K],
      AEAD[A],
      KDF,
      Random
    ): UEff[HPKE.Sealed] = Eff.suspend(HPKE.seal(HPKE)(suite, to, info, aad, plaintext))
    def open[K <: AgreementAlgorithm, A <: AeadAlgorithm](
      suite: HPKE.Suite[K, A],
      recipient: KeyPair[K],
      box: HPKE.Sealed,
      info: Slice[Read],
      aad: Slice[Read])(using
      RawKeys[K],
      Agreement[K],
      AEAD[A],
      KDF
    ): Eff[AuthFailed.type | InvalidKey, Slice[Write]] = Eff.delay(HPKE.open(HPKE)(suite, recipient, box, info, aad))

    /** Opens with a key a holder keeps: the holder computes the Diffie-Hellman output. */
    @targetName("openHeld")
    def open[E <: Throwable, K <: AgreementAlgorithm, A <: AeadAlgorithm](
      suite: HPKE.Suite[K, A],
      recipient: HeldAgreement[E, K],
      box: HPKE.Sealed,
      info: Slice[Read],
      aad: Slice[Read])(using
      RawKeys[K],
      AEAD[A],
      KDF
    ): Eff[E | AuthFailed.type | InvalidKey, Slice[Write]] =
      Eff.delay(suite.kem.deserialize(box.enc.toSlice)).flatMap { ephemeral =>
        recipient.agree(ephemeral).flatMap { shared =>
          Eff.delay {
            val dh = shared.use(_.toArray)
            shared.destroy()
            HPKE.openWith(suite, dh, PublicKey.raw(recipient.publicKey).toSlice.toArray, box, info, aad)
          }
        }
      }
  end extension
  extension (e: Escrow.type)
    def split[K <: AgreementAlgorithm, A <: AeadAlgorithm](root: SecretKey[A], keeper: SecretKey[HMAC[SHA256]], organisation: PublicKey[K])(
      using
      HPKE.Kem[K],
      Keys[K],
      RawKeys[K],
      Agreement[K],
      AEAD[ChaCha20Poly1305],
      KDF,
      MAC[SHA256],
      Wrap[AES256KWP],
      WrapSpec[AES256KWP],
      Random
    ): UEff[Escrow.Record] = Eff.suspend(Escrow.split(Escrow)(root, keeper, organisation))
    def openShare[K <: AgreementAlgorithm](record: Escrow.Record, organisation: KeyPair[K])(using
      HPKE.Kem[K],
      RawKeys[K],
      Agreement[K],
      AEAD[ChaCha20Poly1305],
      KDF
    ): Eff[AuthFailed.type | InvalidKey, Slice[Write]] = Eff.delay(Escrow.openShare(Escrow)(record, organisation))

    /** The organisation's share, opened by a holder that keeps the organisation's key: a P-256 key
      * an HSM, a TPM or a KMS keeps.
      */
    @targetName("openShareHeld")
    def openShare[E <: Throwable, K <: AgreementAlgorithm](record: Escrow.Record, organisation: HeldAgreement[E, K])(using
      kem: HPKE.Kem[K],
      raw: RawKeys[K],
      aead: AEAD[ChaCha20Poly1305],
      kdf: KDF
    ): Eff[E | AuthFailed.type | InvalidKey, Slice[Write]] =
      HPKE.open(HPKE.Suite.chacha(kem), organisation, record.organisationShare, Slice.of(Escrow.info), Slice.of(Escrow.info))
    def recover[A <: AeadAlgorithm](record: Escrow.Record, keeper: SecretKey[HMAC[SHA256]], organisationShare: Slice[Read], as: AeadSpec[A])(
      using
      KDF,
      MAC[SHA256],
      Wrap[AES256KWP]
    ): Eff[AuthFailed.type | InvalidKey, SecretKey[A]] = Eff.delay(Escrow.recover(Escrow)(record, keeper, organisationShare, as))
  end extension
  extension (s: Segments.type)
    def sealer[A <: AeadAlgorithm](
      key: SecretKey[A],
      identity: Slice[Read])(using AEAD[A], MAC[SHA256], Random, KDF, AeadSpec[A]): EffResource[Nothing, Segments.Sealer[A]] =
      EffResource.make(Eff.suspend(Segments.sealer(Segments)(key, identity)))(x => Eff.suspend(x.close()))
    def opener[A <: AeadAlgorithm](key: SecretKey[A], header: Slice[Read], identity: Slice[Read])(using
      AEAD[A],
      MAC[SHA256],
      KDF,
      AeadSpec[A]): EffResource[Nothing, Segments.Opener[A]] =
      EffResource.make(Eff.suspend(Segments.opener(Segments)(key, header, identity)))(x => Eff.suspend(x.close()))
  end extension
  extension (door: PageSealer.type)
    def prepare(key: SecretKey[XChaCha20Poly1305])(using PageSealer.Engines): EffResource[Nothing, PageSealer] =
      EffResource.make(Eff.suspend(PageSealer.prepare(PageSealer)(key)))(p => Eff.suspend(p.close()))
    def transient()(using PageSealer.Engines, Random): EffResource[Nothing, PageSealer] =
      EffResource.make(Eff.suspend(PageSealer.transient(PageSealer)()))(p => Eff.suspend(p.close()))
end tier

/** A key held where the program cannot read it - a TPM, a PKCS#11 token, a cloud KMS through the
  * developer's own client - typed by what its holder can do. Effect-tier only, since a holder's
  * operation may be a device call or a network call. kufuli ships no provider SDK: a developer
  * brings a holder by implementing the trait it serves.
  */
trait Holder[E <: Throwable]

/** Protects a root's bytes under the holder (TPM sealing, DPAPI, a KMS's encrypt) and recovers
  * them.
  */
trait Sealing[E <: Throwable] extends Holder[E]:
  def seal[A <: AeadAlgorithm](root: SecretKey[A]): Eff[E, Bytes]
  def unseal[A <: AeadAlgorithm](sealedRoot: Slice[Read], as: AeadSpec[A]): Eff[E | AuthFailed.type, SecretKey[A]]

/** Signs with a key the holder keeps, under a named scheme; the public key is ordinary. */
trait HeldSigning[E <: Throwable, A <: SignatureAlgorithm] extends Holder[E]:
  def publicKey: PublicKey[A]
  def sign(data: Slice[Read], scheme: Scheme[A]): Eff[E, Signature[A]]

/** Agrees with a key the holder keeps (TPM2_ECDH_ZGen, the Secure Enclave, a KMS's agreement). */
trait HeldAgreement[E <: Throwable, A <: AgreementAlgorithm] extends Holder[E]:
  def publicKey: PublicKey[A]
  def agree(peer: PublicKey[A]): Eff[E, SharedSecret]

/** Decrypts with an RSA key the holder keeps (TPM2_RSA_Decrypt, PKCS#11, a KMS). */
trait HeldDecryption[E <: Throwable] extends Holder[E]:
  def publicKey: PublicKey[RSA]
  def decrypt(ciphertext: Slice[Read], scheme: OAEP): Eff[E | AuthFailed.type, Slice[Write]]

/** On the JVM, a key store's AES key as a holder (`from`). */
object Sealing extends SealingPlatform

/** On the JVM, a key store's private key as a holder (`from`). */
object HeldSigning extends HeldSigningPlatform:
  /** A key kufuli holds is a holder too, so a recipe written over `HeldSigning` takes either. */
  def local[A <: SignatureAlgorithm](pair: KeyPair[A])(using s: Signing[A]): HeldSigning[Nothing, A] = new HeldSigning[Nothing, A]:
    def publicKey: PublicKey[A] = pair.publicKey
    def sign(data: Slice[Read], scheme: Scheme[A]): UEff[Signature[A]] = Eff.suspend(PrivateKey.sign(pair.privateKey)(data, scheme))
object HeldAgreement extends HeldAgreementPlatform:
  def local[A <: AgreementAlgorithm](pair: KeyPair[A])(using a: Agreement[A]): HeldAgreement[Nothing, A] = new HeldAgreement[Nothing, A]:
    def publicKey: PublicKey[A] = pair.publicKey
    def agree(peer: PublicKey[A]): UEff[SharedSecret] = Eff.suspend(PrivateKey.agree(pair.privateKey)(peer))
