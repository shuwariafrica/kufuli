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

import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Slice
import boilerplate.TypedError
import boilerplate.effect.Eff
import boilerplate.nullable.*
import cats.effect.IO

import kufuli.*

/** What a key a JCA provider keeps - a PKCS#11 token's or HSM's (SunPKCS11), a Windows store's or
  * smart card's (SunMSCAPI, CNG or CAPI) - reports when it cannot act, read from the provider's own
  * codes, so a program can tell its person what to do next.
  */
enum KeyStoreError(message: String) extends TypedError(message, None):
  /** The token, card or reader is not there: removed, not inserted, unplugged. A token that comes
    * back is a new token to its provider: the holder is opened again from its store (`from`).
    */
  case Absent extends KeyStoreError("the token or card holding the key is not present")

  /** The holder acts only once someone authenticates: not logged in, a wrong PIN, a prompt that
    * must be shown.
    */
  case Locked extends KeyStoreError("the holder needs its PIN")

  /** The PIN is blocked or expired: an administrator unblocks or resets it, and asking the person
    * again does not.
    */
  case Blocked extends KeyStoreError("the holder's PIN is blocked or expired")

  /** A person cancelled the holder's prompt. */
  case Cancelled extends KeyStoreError("a person cancelled the holder's prompt")

  /** The holder will not do this with this key: the key's usage forbids it, or access is denied. */
  case Refused extends KeyStoreError("the holder will not perform this operation with this key")

  /** The alias names no entry of the kind asked for, or the key is gone from the holder. */
  case NotFound extends KeyStoreError("no such key in the store")

  /** The entry's key is not of the family asked for, or the holder has no such mechanism or
    * operation for it.
    */
  case Unsupported extends KeyStoreError("the store's provider does not serve this operation for this key")

  /** Any other failure, with the provider's code. */
  case Failed(code: KeyStoreError.Code) extends KeyStoreError(s"the holder failed: ${String.valueOf(code)}")
end KeyStoreError
object KeyStoreError:
  given CanEqual[KeyStoreError, KeyStoreError] = CanEqual.derived

  /** A provider's code, in the space it was reported in. */
  enum Code derives CanEqual:
    /** A PKCS#11 return value, by its `CKR_` name, or `0x...` for one the JDK does not name. */
    case PKCS11(name: String)

    /** A Windows error: a smart card's `SCARD_` value or CNG's `NTE_`. */
    case Windows(code: Long)

    /** A failure the provider reported with no code: its exception's class. */
    case Provider(exception: String)

  // A provider's codes, from its own sources: SunPKCS11 raises its `PKCS11Exception`, whose message is the code's
  // `CKR_` name (PKCS11Exception.java:197-214, JDK 25), as the cause of a `ProviderException` (P11Signature.java:678-685,
  // P11KeyWrapCipher.java:645-657); SunMSCAPI raises with "error <the code in decimal>, <its text>" (security.cpp:153-166).
  private val pkcs11: Map[String, KeyStoreError] = Map(
    "CKR_DEVICE_REMOVED" -> Absent,
    "CKR_TOKEN_NOT_PRESENT" -> Absent,
    "CKR_TOKEN_NOT_RECOGNIZED" -> Absent,
    "CKR_SESSION_CLOSED" -> Absent,
    "CKR_SESSION_HANDLE_INVALID" -> Absent,
    "CKR_USER_NOT_LOGGED_IN" -> Locked,
    "CKR_PIN_INCORRECT" -> Locked,
    "CKR_PIN_LOCKED" -> Blocked,
    "CKR_PIN_EXPIRED" -> Blocked,
    "CKR_FUNCTION_CANCELED" -> Cancelled,
    "CKR_KEY_FUNCTION_NOT_PERMITTED" -> Refused,
    "CKR_KEY_TYPE_INCONSISTENT" -> Unsupported,
    "CKR_MECHANISM_INVALID" -> Unsupported,
    "CKR_MECHANISM_PARAM_INVALID" -> Unsupported,
    "CKR_FUNCTION_NOT_SUPPORTED" -> Unsupported,
    "CKR_KEY_HANDLE_INVALID" -> NotFound,
    "CKR_OBJECT_HANDLE_INVALID" -> NotFound
  )
  // Smart Card Return Values (learn.microsoft.com/windows/win32/secauthn/authentication-return-values) and CNG's NTE
  // values (learn.microsoft.com/windows/win32/com/com-error-codes-4; 0x80090036 from Windows Hello's PIN errors), read
  // 2026-12-11. Which code a given key storage provider returns for a cancelled PIN is not verified without Windows.
  private val windows: Map[Long, KeyStoreError] = Map(
    0x80100069L -> Absent,
    0x8010000cL -> Absent,
    0x8010002eL -> Absent,
    0x80100017L -> Absent,
    0x80100067L -> Absent,
    0x80090030L -> Absent,
    0x8010006bL -> Locked,
    0x8010006fL -> Locked,
    0x8010002aL -> Locked,
    0x80100032L -> Locked,
    0x80090033L -> Locked,
    0x80090022L -> Locked,
    0x8009002eL -> Locked,
    0x8010006cL -> Blocked,
    0x80090031L -> Blocked,
    0x8010006eL -> Cancelled,
    0x80090036L -> Cancelled,
    0x8010006aL -> Refused,
    0x80090010L -> Refused,
    0x80100022L -> Unsupported,
    0x80090029L -> Unsupported,
    0x80100030L -> NotFound,
    0x8010002cL -> NotFound,
    0x80090016L -> NotFound,
    0x8009000dL -> NotFound
  )
  // The PKCS#11 codes an unwrap reports for octets that are not a wrap under this key (CKM_AES_KEY_WRAP_KWP's check).
  private val unauthentic = Set("CKR_ENCRYPTED_DATA_INVALID", "CKR_ENCRYPTED_DATA_LEN_RANGE", "CKR_WRAPPED_KEY_INVALID")
  // SunPKCS11's own words once its presence check has found the token gone, raised with no PKCS#11 code
  // (Token.java:262-265, Session.java:85-88, JDK 25): fixed text, not the operating system's.
  private val removed = "Token has been removed"

  private def causes(t: Throwable): List[Throwable] = t :: t.getCause.fold(Nil)(c => if c eq t then Nil else causes(c))
  private def ckr(t: Throwable): Option[String] =
    causes(t)
      .find(_.getClass.getName == "sun.security.pkcs11.wrapper.PKCS11Exception")
      .flatMap(_.getMessage.option)
      .map(_.takeWhile(c => c.isLetterOrDigit || c == '_'))
  private def windowsCode(t: Throwable): Option[Long] =
    causes(t)
      .flatMap(_.getMessage.option)
      .flatMap(m => """error (\d+), """.r.findFirstMatchIn(m).flatMap(_.group(1).option).flatMap(_.toLongOption))
      .headOption

  // The arm a provider's failure names; any other throwable stays a defect.
  private[effect] val classify: PartialFunction[Throwable, KeyStoreError] =
    case t @ (_: ProviderException | _: java.security.GeneralSecurityException) =>
      ckr(t)
        .map(c => pkcs11.getOrElse(c, Failed(Code.PKCS11(c))))
        .orElse(windowsCode(t).map(n => windows.getOrElse(n, Failed(Code.Windows(n)))))
        .orElse(Option.when(causes(t).exists(_.getMessage.option.exists(_.startsWith(removed))))(Absent))
        .getOrElse(t match
          case _: UnrecoverableKeyException => Locked
          case _: InvalidKeyException       => Unsupported
          case _                            => Failed(Code.Provider(t.getClass.getSimpleName.nn)))
  // Once SunPKCS11 has found its token gone it unregisters every service (SunPKCS11.java:1179-1192), so JCA's choice of
  // a provider for the key ends in "no installed provider supports this key": with the store's provider emptied, that is
  // the token's absence, not a mechanism it lacks.
  private def classifyFor(provider: java.security.Provider | Null): PartialFunction[Throwable, KeyStoreError] =
    case _: InvalidKeyException if provider.fold(false)(_.getServices.nn.isEmpty) => Absent
    case t if classify.isDefinedAt(t)                                             => classify(t)
  private[effect] def classifyUnwrap(provider: java.security.Provider | Null): PartialFunction[Throwable, KeyStoreError | AuthFailed.type] =
    case _: javax.crypto.IllegalBlockSizeException => AuthFailed
    case t if ckr(t).exists(unauthentic)           => AuthFailed
    case t if classifyFor(provider).isDefinedAt(t) => classifyFor(provider)(t)

  // A call to the store's provider on the blocking pool, a smart card's PIN prompt or a token's latency holding no
  // compute thread.
  private[effect] def call[A](store: KeyStore)(thunk: => A): Eff[KeyStoreError, A] =
    Eff.attempt(IO.blocking(thunk))(classifyFor(store.getProvider))

  // A token's login unlocks its keys, and SunPKCS11 refuses any other key password (P11KeyStore.java:297).
  private[effect] val tokenPassword: Array[Char] | Null = null // scalafix:ok DisableSyntax.null; as above

  // The private key under `alias` and its public key, the entry's certificate's, held to `alg`'s family.
  private[effect] def privateEntry[A <: Algorithm](store: KeyStore, alias: String, alg: KeyType[A])(using
    Keys[A]): Eff[KeyStoreError, (PublicKey[A], PrivateKey[A])] =
    call(store)((store.getKey(alias, tokenPassword), store.getCertificate(alias))).flatMap[KeyStoreError, (PublicKey[A], PrivateKey[A])] {
      case (key: java.security.PrivateKey, cert: java.security.cert.Certificate) =>
        Eff.delay(
          cert.getPublicKey.option
            .flatMap(_.getEncoded.option)
            .toRight(Unsupported)
            .flatMap(spki => PublicKey.parse(PublicKey)(alg)(SPKI(Slice.of(spki))).left.map(_ => Unsupported))
            .map(pub => (pub, Platform.holdPrivate[A](key)))
        )
      case _ => Eff.delay(Left(NotFound))
    }
end KeyStoreError

private[effect] trait HeldSigningPlatform:
  /** The private key under `alias` in a JCA key store - a PKCS#11 token's, Windows-MY - as a
    * holder: each signature is the store's provider's call on the blocking pool, its failure typed;
    * its public key is the entry's certificate's, held to `alg`'s family. The store comes loaded
    * and logged in, as its provider asks.
    */
  def from[A <: SignatureAlgorithm](store: KeyStore, alias: String, alg: KeyType[A])(using
    Keys[A],
    Signing[A]): Eff[KeyStoreError, HeldSigning[KeyStoreError, A]] =
    KeyStoreError.privateEntry(store, alias, alg).map { (pub, key) =>
      new HeldSigning[KeyStoreError, A]:
        def publicKey: PublicKey[A] = pub
        def sign(data: Slice[Read], scheme: Scheme[A]): Eff[KeyStoreError, Signature[A]] =
          KeyStoreError.call(store)(PrivateKey.sign(key)(data, scheme))
    }
end HeldSigningPlatform

private[effect] trait HeldAgreementPlatform:
  /** The private key under `alias` in a JCA key store, as an agreement holder: SunPKCS11's ECDH. A
    * key no installed provider agrees with (SunMSCAPI serves none) is `Unsupported` here, at the
    * door.
    */
  def from[A <: AgreementAlgorithm](store: KeyStore, alias: String, alg: KeyType[A])(using
    Keys[A],
    Agreement[A]): Eff[KeyStoreError, HeldAgreement[KeyStoreError, A]] =
    KeyStoreError.privateEntry(store, alias, alg).flatMap { (pub, key) =>
      KeyStoreError
        .call(store)(key.use { k =>
          javax.crypto.KeyAgreement.getInstance(if k.getAlgorithm == "EC" then "ECDH" else "XDH").nn.init(k)
        })
        .map { _ =>
          new HeldAgreement[KeyStoreError, A]:
            def publicKey: PublicKey[A] = pub
            def agree(peer: PublicKey[A]): Eff[KeyStoreError, SharedSecret] = KeyStoreError.call(store)(PrivateKey.agree(key)(peer))
        }
    }
end HeldAgreementPlatform

private[effect] trait SealingPlatform:
  /** The AES key under `alias` in a JCA key store - an HSM's root - as a sealing holder: a root is
    * sealed as its RFC 5649 wrap under that key, computed by the store's provider (SunPKCS11's
    * `AES/KWP/NoPadding`), so the sealed form is any RFC 5649 implementation's. The wrap runs as
    * the token's encrypt and decrypt (`P11KeyWrapCipher.java:610, 618`), so the key's PKCS#11
    * attributes allow those (`CKA_ENCRYPT`, `CKA_DECRYPT`), not `CKA_WRAP`. A key that is not AES,
    * or one no installed provider wraps with, is `Unsupported` here, at the door; an entry that is
    * no secret key is `NotFound`.
    */
  def from(store: KeyStore, alias: String): Eff[KeyStoreError, Sealing[KeyStoreError]] =
    KeyStoreError
      .call(store) {
        store.getKey(alias, KeyStoreError.tokenPassword) match
          // The provider's own wrap, initialised here: a key it cannot wrap with (not AES, or no KWP mechanism) is refused
          // at the door as Unsupported, by the provider that would have refused it at the first seal.
          case key: javax.crypto.SecretKey =>
            Cipher.getInstance("AES/KWP/NoPadding").nn.init(Cipher.ENCRYPT_MODE, key)
            Right(key)
          case _ => Left(KeyStoreError.NotFound)
      }
      .flatMap[KeyStoreError, Sealing[KeyStoreError]] {
        case Left(e)    => Eff.delay(Left(e))
        case Right(key) =>
          Eff.delay(Right(new Sealing[KeyStoreError]:
            def seal[A <: AeadAlgorithm](root: SecretKey[A]): Eff[KeyStoreError, Bytes] =
              KeyStoreError.call(store) {
                val c = Cipher.getInstance("AES/KWP/NoPadding").nn
                c.init(Cipher.ENCRYPT_MODE, key)
                val bytes = root.use(_.getEncoded)
                try Bytes(Slice.of(c.doFinal(bytes).nn))
                finally java.util.Arrays.fill(bytes, 0.toByte)
              }
            def unseal[A <: AeadAlgorithm](sealedRoot: Slice[Read], as: AeadSpec[A]): Eff[KeyStoreError | AuthFailed.type, SecretKey[A]] =
              // The root is adopted and its octets wiped in the step that unwraps them, so no cancellation falls between
              // the two.
              Eff
                .attempt(IO.blocking {
                  val c = Cipher.getInstance("AES/KWP/NoPadding").nn
                  c.init(Cipher.DECRYPT_MODE, key)
                  val bytes = c.doFinal(sealedRoot.unsafeArray, sealedRoot.unsafeOffset, sealedRoot.length).nn
                  try SecretKey.of(SecretKey)(as)(Slice.of(bytes)).left.map(_ => AuthFailed)
                  finally java.util.Arrays.fill(bytes, 0.toByte)
                })(KeyStoreError.classifyUnwrap(store.getProvider))
                .flatMap(r => Eff.from(r))))
      }
end SealingPlatform
