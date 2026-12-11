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
package kufuli.tests

import java.security.AlgorithmParameters
import java.security.InvalidKeyException
import java.security.Key
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.SecureRandom
import java.security.SignatureSpi
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.CipherSpi
import javax.crypto.KeyAgreementSpi

import boilerplate.Bytes
import boilerplate.ErrorTest
import boilerplate.Slice
import boilerplate.effect.*
import boilerplate.nullable.option
import cats.effect.IO
import cats.syntax.apply.*
import cats.syntax.traverse.*

import kufuli.*
import kufuli.effect.HeldAgreement
import kufuli.effect.HeldSigning
import kufuli.effect.KeyStoreError
import kufuli.effect.Sealing

// A hardware provider's stand-in - SunPKCS11 over a token, SunMSCAPI over a smart card - since a test host has neither.
// Its keys return no encoding, as a token's do; its engines compute with a software key inside them; and on demand it
// fails exactly as those providers do, with their own exception classes: SunPKCS11 a `ProviderException` whose cause is
// the JDK's `PKCS11Exception` (P11Signature.java:678-685), SunMSCAPI a `SignatureException` reading "error <code>, <text>"
// (security.cpp:153-166).
object TestToken:
  val failure = AtomicReference[Option[() => Throwable]](None)
  // The thread the last signature ran on.
  val signedOn = AtomicReference[String]("")
  private def fail(): Unit = failure.get.nn.foreach(f => throw f()) // scalafix:ok DisableSyntax.throw; a provider's engine raises
  // The JDK's own PKCS#11 failure for `code`, as SunPKCS11 wraps it.
  def pkcs11(code: Long): Throwable =
    val e = Class
      .forName("sun.security.pkcs11.wrapper.PKCS11Exception")
      .nn
      .getConstructor(classOf[Long], classOf[String])
      .nn
      .newInstance(java.lang.Long.valueOf(code), null) // scalafix:ok DisableSyntax.null; the exception's absent extra text
      .nn
    java.security.ProviderException(e.asInstanceOf[Throwable]) // scalafix:ok DisableSyntax.asInstanceOf; reflection returns Object
  // SunMSCAPI's failure for a Windows error `code`, its message as security.cpp formats it.
  def windows(code: Long, text: String): Throwable = java.security.SignatureException(s"error $code, $text")
  def failing[A](t: => Throwable)(io: IO[A]): IO[A] =
    IO.delay(failure.set(Some(() => t))) *> io.guarantee(IO.delay(failure.set(None)))

  final class HeldKey(val inner: java.security.PrivateKey) extends java.security.PrivateKey:
    def getAlgorithm: String = inner.getAlgorithm.nn
    def getFormat: String | Null = null // scalafix:ok DisableSyntax.null; JCA's contract for a key with no encoding
    def getEncoded: Array[Byte] | Null = null // scalafix:ok DisableSyntax.null; JCA's contract for a key with no encoding
  final class HeldSecret(val inner: javax.crypto.SecretKey) extends javax.crypto.SecretKey:
    def getAlgorithm: String = inner.getAlgorithm.nn
    def getFormat: String | Null = null // scalafix:ok DisableSyntax.null; JCA's contract for a key with no encoding
    def getEncoded: Array[Byte] | Null = null // scalafix:ok DisableSyntax.null; JCA's contract for a key with no encoding

  final private class Sig(name: String, from: String) extends SignatureSpi:
    private val real = java.security.Signature.getInstance(name, from).nn
    protected def engineInitSign(k: java.security.PrivateKey | Null): Unit = k match
      case h: HeldKey => fail(); real.initSign(h.inner)
      case _          => throw InvalidKeyException("not this token's key") // scalafix:ok DisableSyntax.throw; the SPI's contract
    protected def engineInitVerify(k: java.security.PublicKey | Null): Unit =
      throw InvalidKeyException("sign only") // scalafix:ok DisableSyntax.throw; the SPI's contract
    protected def engineUpdate(b: Byte): Unit = real.update(b)
    protected def engineUpdate(b: Array[Byte] | Null, off: Int, len: Int): Unit = real.update(b, off, len)
    protected def engineSign(): Array[Byte] | Null =
      signedOn.set(Thread.currentThread().nn.getName)
      fail()
      real.sign()
    protected def engineVerify(s: Array[Byte] | Null): Boolean = false
    @deprecated("SPI", "") protected def engineSetParameter(p: String | Null, v: Object | Null): Unit = ()
    // SunPKCS11 takes a scheme's parameters after the key (P11PSSSignature.java:740-763), as this does.
    override protected def engineSetParameter(p: AlgorithmParameterSpec | Null): Unit = real.setParameter(p)
    @deprecated("SPI", "") protected def engineGetParameter(p: String | Null): Object | Null = null // scalafix:ok DisableSyntax.null; none
  end Sig
  final private class Agree extends KeyAgreementSpi:
    private val real = javax.crypto.KeyAgreement.getInstance("ECDH", "SunEC").nn
    private def inner(k: Key | Null): Key = k match
      case h: HeldKey => fail(); h.inner
      case _          => throw InvalidKeyException("not this token's key") // scalafix:ok DisableSyntax.throw; the SPI's contract
    protected def engineInit(k: Key | Null, r: SecureRandom | Null): Unit = real.init(inner(k))
    protected def engineInit(k: Key | Null, p: AlgorithmParameterSpec | Null, r: SecureRandom | Null): Unit = real.init(inner(k))
    protected def engineDoPhase(k: Key | Null, last: Boolean): Key | Null = real.doPhase(k, last)
    protected def engineGenerateSecret(): Array[Byte] | Null =
      fail()
      real.generateSecret()
    protected def engineGenerateSecret(out: Array[Byte] | Null, off: Int): Int = real.generateSecret(out, off)
    protected def engineGenerateSecret(alg: String | Null): javax.crypto.SecretKey | Null = real.generateSecret(alg)
  end Agree
  final private class Wrap extends CipherSpi:
    private val real = javax.crypto.Cipher.getInstance("AES/KWP/NoPadding", "SunJCE").nn
    protected def engineSetMode(m: String | Null): Unit = ()
    protected def engineSetPadding(p: String | Null): Unit = ()
    protected def engineGetBlockSize(): Int = 8
    protected def engineGetOutputSize(n: Int): Int = real.getOutputSize(n)
    protected def engineGetIV(): Array[Byte] | Null = null // scalafix:ok DisableSyntax.null; RFC 5649's wrap takes no IV
    protected def engineGetParameters(): AlgorithmParameters | Null = null // scalafix:ok DisableSyntax.null; nor parameters
    // SunPKCS11 converts the key as AES at init (P11KeyWrapCipher.java:259), refusing a key of another algorithm.
    private def init(mode: Int, k: Key | Null): Unit = k match
      case h: HeldSecret if h.getAlgorithm != "AES" =>
        throw InvalidKeyException("not an AES key") // scalafix:ok DisableSyntax.throw; the SPI's contract
      case h: HeldSecret => fail(); real.init(mode, h.inner)
      case _             => throw InvalidKeyException("not this token's key") // scalafix:ok DisableSyntax.throw; the SPI's contract
    protected def engineInit(mode: Int, k: Key | Null, r: SecureRandom | Null): Unit = init(mode, k)
    protected def engineInit(mode: Int, k: Key | Null, p: AlgorithmParameterSpec | Null, r: SecureRandom | Null): Unit = init(mode, k)
    protected def engineInit(mode: Int, k: Key | Null, p: AlgorithmParameters | Null, r: SecureRandom | Null): Unit = init(mode, k)
    protected def engineUpdate(in: Array[Byte] | Null, off: Int, len: Int): Array[Byte] | Null = real.update(in, off, len)
    protected def engineUpdate(in: Array[Byte] | Null, off: Int, len: Int, out: Array[Byte] | Null, o: Int): Int =
      real.update(in, off, len, out, o)
    protected def engineDoFinal(in: Array[Byte] | Null, off: Int, len: Int): Array[Byte] | Null =
      fail()
      real.doFinal(in, off, len)
    protected def engineDoFinal(in: Array[Byte] | Null, off: Int, len: Int, out: Array[Byte] | Null, o: Int): Int =
      fail()
      real.doFinal(in, off, len, out, o)
  end Wrap
  // A token's key store: a P-384 key pair under "leaf", an RSA one under "rsa", an AES key under "root" and an HMAC key
  // under "mac".
  final private class Store extends KeyStoreSpi:
    def engineGetKey(alias: String | Null, pw: Array[Char] | Null): Key | Null =
      fail()
      entries.get(alias.nn).map(_._1).orNull
    def engineGetCertificateChain(alias: String | Null): Array[Certificate] | Null = entries.get(alias.nn).flatMap(_._2).orNull
    def engineGetCertificate(alias: String | Null): Certificate | Null = entries.get(alias.nn).flatMap(_._2).flatMap(_.headOption).orNull
    def engineGetCreationDate(alias: String | Null): java.util.Date | Null = null // scalafix:ok DisableSyntax.null; a token's entries carry none
    def engineSetKeyEntry(a: String | Null, k: Key | Null, pw: Array[Char] | Null, c: Array[Certificate] | Null): Unit = ()
    def engineSetKeyEntry(a: String | Null, k: Array[Byte] | Null, c: Array[Certificate] | Null): Unit = ()
    def engineSetCertificateEntry(a: String | Null, c: Certificate | Null): Unit = ()
    def engineDeleteEntry(a: String | Null): Unit = ()
    def engineAliases(): java.util.Enumeration[String] | Null =
      java.util.Collections.enumeration(java.util.Arrays.asList(entries.keys.toSeq*))
    def engineContainsAlias(a: String | Null): Boolean = entries.contains(a.nn)
    def engineSize(): Int = entries.size
    def engineIsKeyEntry(a: String | Null): Boolean = entries.contains(a.nn)
    def engineIsCertificateEntry(a: String | Null): Boolean = false
    def engineGetCertificateAlias(c: Certificate | Null): String | Null = null // scalafix:ok DisableSyntax.null; no certificate entries
    def engineStore(o: java.io.OutputStream | Null, pw: Array[Char] | Null): Unit = ()
    def engineLoad(i: java.io.InputStream | Null, pw: Array[Char] | Null): Unit = ()
  end Store

  private def pkcs12(name: String): java.security.KeyStore =
    val store = java.security.KeyStore.getInstance("PKCS12").nn
    val in = getClass.getResourceAsStream(s"/fixtures/$name").nn
    try store.load(in, "probe".toCharArray)
    finally in.close()
    store
  private def keyEntry(store: java.security.KeyStore): (java.security.PrivateKey, Option[Array[Certificate]]) =
    val alias = java.util.Collections.list(store.aliases()).nn.toArray.map(_.toString).find(a => store.isKeyEntry(a)).getOrElse("")
    store.getKey(alias, "probe".toCharArray).nn match
      case k: java.security.PrivateKey => (k, store.getCertificateChain(alias).option)
      case other => throw IllegalStateException(s"a fixture's key entry is ${other.getAlgorithm}") // scalafix:ok DisableSyntax.throw; a broken fixture

  val entries: Map[String, (Key, Option[Array[Certificate]])] =
    val (leaf, leafChain) = keyEntry(pkcs12("p384-chain.p12"))
    val (rsa, rsaChain) = keyEntry(pkcs12("modern.p12"))
    val aes = javax.crypto.KeyGenerator.getInstance("AES").nn
    aes.init(256)
    Map(
      "leaf" -> (HeldKey(leaf), leafChain),
      "rsa" -> (HeldKey(rsa), rsaChain),
      "root" -> (HeldSecret(aes.generateKey().nn), None),
      "mac" -> (HeldSecret(javax.crypto.KeyGenerator.getInstance("HmacSHA256").nn.generateKey().nn), None)
    )

  final private class Svc(p: Provider, kind: String, alg: String, make: () => AnyRef)
      extends Provider.Service(p, kind, alg, "kufuli.tests.TestToken", null, null): // scalafix:ok DisableSyntax.null; no aliases, no attributes
    override def newInstance(param: Object | Null): Object = make()
    override def supportsParameter(param: Object | Null): Boolean = param match
      case _: HeldKey | _: HeldSecret => true
      case _                          => false
  // A class the suite instantiates: a Provider is a Properties, whose mutable state no global object may reach.
  final class TokenProvider extends Provider("KufuliTestToken", "1", "a hardware provider's stand-in"):
    private val services = List(
      Svc(this, "Signature", "SHA384withECDSA", () => Sig("SHA384withECDSA", "SunEC")),
      Svc(this, "Signature", "SHA256withECDSA", () => Sig("SHA256withECDSA", "SunEC")),
      Svc(this, "Signature", "RSASSA-PSS", () => Sig("RSASSA-PSS", "SunRsaSign")),
      Svc(this, "KeyAgreement", "ECDH", () => Agree()),
      Svc(this, "Cipher", "AES/KWP/NoPadding", () => Wrap()),
      Svc(this, "KeyStore", "KufuliTestToken", () => Store())
    )
    register()
    // Provider's register and unregister are protected: called here, in the provider's own methods, never from a lambda,
    // which the compiler lifts out of this subclass.
    private def unregister(): Unit =
      val it = services.iterator
      while it.hasNext do removeService(it.next()) // scalafix:ok DisableSyntax.while; a protected member, reached only from the subclass's own code
    private def register(): Unit =
      val it = services.iterator
      while it.hasNext do putService(it.next()) // scalafix:ok DisableSyntax.while; a protected member, reached only from the subclass's own code
    // The token taken out, as SunPKCS11 meets it: every service unregistered (SunPKCS11.java:1179-1192).
    def removed[A](io: IO[A]): IO[A] = IO.delay(unregister()) *> io.guarantee(IO.delay(register()))
  end TokenProvider
  def store(provider: TokenProvider): java.security.KeyStore =
    val _ = java.security.Security.addProvider(provider)
    val ks = java.security.KeyStore.getInstance("KufuliTestToken", provider).nn
    ks.load(null, null) // scalafix:ok DisableSyntax.null; a token's store reads no stream and no password
    ks
end TestToken

/** Keys a JCA provider keeps enter through the holder seam, their failures typed by the provider's
  * own codes.
  */
class HoldersSuite extends munit.CatsEffectSuite:

  private def outcome[E <: Throwable, A](io: Eff[E, A])(using ErrorTest[E]): IO[Either[E, A]] = io.either.absolve

  private val provider = TestToken.TokenProvider()
  private val ks = TestToken.store(provider)
  private val message = Bytes(Slice.of("a manifest".getBytes.nn))
  private def held: IO[HeldSigning[KeyStoreError, P384]] = HeldSigning.from(ks, "leaf", P384).absolve
  private def signed(h: HeldSigning[KeyStoreError, P384]): IO[Either[KeyStoreError, Signature[P384]]] =
    outcome(h.sign(message.toSlice, Scheme.ECDSA[P384](SHA384)))

  // The classification, held at each arm's codes: SunPKCS11's by CKR value (PKCS11Exception.java:96-144), SunMSCAPI's by
  // Windows code; a code no arm names stays typed, as Failed with its name or number.
  private val pkcs11Cases: List[(Long, KeyStoreError)] = List(
    0x32L -> KeyStoreError.Absent,
    0xe0L -> KeyStoreError.Absent,
    0x101L -> KeyStoreError.Locked,
    0xa4L -> KeyStoreError.Blocked,
    0x50L -> KeyStoreError.Cancelled,
    0x68L -> KeyStoreError.Refused,
    0x70L -> KeyStoreError.Unsupported,
    0x63L -> KeyStoreError.Unsupported,
    0x60L -> KeyStoreError.NotFound,
    0x30L -> KeyStoreError.Failed(KeyStoreError.Code.PKCS11("CKR_DEVICE_ERROR")),
    0x80000123L -> KeyStoreError.Failed(KeyStoreError.Code.PKCS11("0x80000123"))
  )
  private val windowsCases: List[(Long, KeyStoreError)] = List(
    0x80100069L -> KeyStoreError.Absent,
    0x8010000cL -> KeyStoreError.Absent,
    0x8010006cL -> KeyStoreError.Blocked,
    0x8010006eL -> KeyStoreError.Cancelled,
    0x80100030L -> KeyStoreError.NotFound,
    0x80090036L -> KeyStoreError.Cancelled,
    0x80090016L -> KeyStoreError.NotFound,
    0x80090010L -> KeyStoreError.Refused,
    0x80090033L -> KeyStoreError.Locked,
    0x80090020L -> KeyStoreError.Failed(KeyStoreError.Code.Windows(0x80090020L))
  )

  // The pool renames the compute worker it turns into a blocker, so the case first yields to a compute worker and notes
  // its name, then requires a blocker's name other than the noted one.
  test("a key store's key signs through its holder, on the blocking pool, and the signature verifies under the entry's certificate's key") {
    held.flatMap { h =>
      (IO.cede *> IO.delay(Thread.currentThread().nn.getName.nn)).flatMap { before =>
        signed(h).map { r =>
          val on = TestToken.signedOn.get.nn
          assert(r.exists(s => h.publicKey.verify(message.toSlice, s, Scheme.ECDSA[P384](SHA384)).isRight), s"signed: $r")
          assert(TestPlatform.blockingPool.forall(onPool => onPool(on) && on != before), s"signed on $on, after $before")
        }
      }
    }
  }

  test("SunPKCS11's failures at use are typed by their CKR code, and a code no arm names is Failed with its name") {
    held
      .flatMap(h =>
        pkcs11Cases.traverse((code, arm) => TestToken.failing(TestToken.pkcs11(code))(signed(h)).map(r => (code, r.left.toOption, arm)))
      )
      .map { results =>
        assertEquals(results.filterNot((_, got, arm) => got.contains(arm)), Nil)
      }
  }

  test("SunMSCAPI's failures at use are typed by their Windows code, a smart card's and CNG's") {
    held
      .flatMap(h =>
        windowsCases
          .traverse((code, arm) => TestToken.failing(TestToken.windows(code, "a text"))(signed(h)).map(r => (code, r.left.toOption, arm)))
      )
      .map(results => assertEquals(results.filterNot((_, got, arm) => got.contains(arm)), Nil))
  }

  test("a token SunPKCS11 has found removed is Absent, by its words or by its emptied provider") {
    held.flatMap { h =>
      (TestToken.failing(java.security.ProviderException("Token has been removed"))(signed(h)), provider.removed(signed(h))).tupled.map {
        (said, emptied) => assertEquals((said.left.toOption, emptied.left.toOption), (Some(KeyStoreError.Absent), Some(KeyStoreError.Absent)))
      }
    }
  }

  test("a key store's RSA key signs RSASSA-PSS through its holder, the scheme's parameters set after the key") {
    HeldSigning.from(ks, "rsa", RSA).absolve.flatMap { h =>
      outcome(h.sign(message.toSlice, Scheme.RSAPSS(SHA256))).map { r =>
        assert(r.exists(s => h.publicKey.verify(message.toSlice, s, Scheme.RSAPSS(SHA256)).isRight), s"signed: $r")
      }
    }
  }

  test("a key store's door refuses a family the entry is not (Unsupported), an alias with no key (NotFound) and an absent token (Absent)") {
    (
      outcome(HeldSigning.from(ks, "leaf", P256)),
      outcome(HeldSigning.from(ks, "nothing", P384)),
      TestToken.failing(TestToken.pkcs11(0xe0L))(outcome(HeldSigning.from(ks, "leaf", P384)))
    ).tupled.map { (family, missing, absent) =>
      assertEquals(
        (family.left.toOption, missing.left.toOption, absent.left.toOption),
        (Some(KeyStoreError.Unsupported), Some(KeyStoreError.NotFound), Some(KeyStoreError.Absent))
      )
    }
  }

  test("a sealing door over a secret key that is not AES is Unsupported, and over a private key NotFound, at the door") {
    (outcome(Sealing.from(ks, "mac")), outcome(Sealing.from(ks, "leaf"))).tupled.map { (mac, leaf) =>
      assertEquals((mac.left.toOption, leaf.left.toOption), (Some(KeyStoreError.Unsupported), Some(KeyStoreError.NotFound)))
    }
  }

  test("a key store's key agrees through its holder, equal to the peer's agreement with its public key") {
    HeldAgreement.from(ks, "leaf", P384).absolve.flatMap { h =>
      val peer = KeyType.generate(P384)()
      outcome(h.agree(peer.publicKey)).map { r =>
        val theirs = PrivateKey.agree(peer.privateKey)(h.publicKey).use(_.toArray.toList)
        assertEquals(r.map(_.use(_.toArray.toList)), Right(theirs))
      }
    }
  }

  test(
    "a root sealed under a key store's AES key unseals to the same key, as RFC 5649's wrap; a changed byte or the token's CKR_ENCRYPTED_DATA_INVALID is AuthFailed, a removed token Absent"
  ) {
    def authFailed(r: Either[KeyStoreError | AuthFailed.type, SecretKey[AES256GCM]]): Boolean = r match
      case Left(AuthFailed) => true
      case _                => false
    Sealing.from(ks, "root").absolve.flatMap { h =>
      val root = AES256GCM.generate()
      val aad = Slice.of("root".getBytes.nn)
      val box = root.seal(message.toSlice, aad)
      h.seal(root).absolve.flatMap { sealedRoot =>
        val inner = TestToken.entries("root")._1 match
          case k: TestToken.HeldSecret => k.inner
          case _                       => throw IllegalStateException("root") // scalafix:ok DisableSyntax.throw; the store's own entry
        val kwp = javax.crypto.Cipher.getInstance("AES/KWP/NoPadding", "SunJCE").nn
        kwp.init(javax.crypto.Cipher.DECRYPT_MODE, inner)
        val unwrapped = kwp.doFinal(sealedRoot.toSlice.toArray).nn.length
        val tampered = sealedRoot.toSlice.toArray
        tampered(3) = (tampered(3) ^ 1).toByte
        def unseal = outcome(h.unseal(sealedRoot.toSlice, AES256GCM))
        (
          unseal,
          outcome(h.unseal(Slice.of(tampered), AES256GCM)),
          TestToken.failing(TestToken.pkcs11(0x40L))(unseal),
          TestToken.failing(TestToken.pkcs11(0x32L))(unseal)
        ).tupled.map { (back, bad, invalid, removed) =>
          assertEquals(unwrapped, 32)
          assertEquals(back.map(k => k.open(box, aad).map(_.toArray.toList)), Right(Right(message.toSlice.toArray.toList)))
          assertEquals((authFailed(bad), authFailed(invalid), removed.left.toOption), (true, true, Some(KeyStoreError.Absent)))
        }
      }
    }
  }
end HoldersSuite
