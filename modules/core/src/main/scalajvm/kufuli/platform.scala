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
package kufuli

import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.PSSParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.security.auth.Destroyable

import boilerplate.Read
import boilerplate.Slice
import boilerplate.Write

// The JVM back end: JCA on JDK 25. A key is its JCA object, made once at import or generation, so no
// operation parses an encoding. A KeyStore-held key (PKCS#11, Windows-MY, KeychainStore) is the same
// handle with `getEncoded == null`: its export is refused and every operation still runs.

private[kufuli] type PublicHandle = java.security.PublicKey
private[kufuli] type PrivateHandle = java.security.PrivateKey
private[kufuli] type SecretHandle = JcaSecret

/** No page sealer off Scala Native, so no context to hand over. */
private[kufuli] type PageHandle = Nothing

/** A symmetric key's one JCA object, whose `destroy` wipes its array: JDK 25's `SecretKeySpec` has
  * no `destroy`. `getEncoded` returns a copy, as `SecretKeySpec` does, and refuses once destroyed,
  * so no provider is handed a wiped key. A provider's own copies - its key schedule - are the
  * provider's, freed by collection. Named "AES" because JCA's AES ciphers require that name, and
  * ChaCha20 and HMAC take any.
  */
final private[kufuli] class JcaSecret(bytes: Array[Byte], algorithm: String) extends javax.crypto.SecretKey:
  @volatile private var gone = false // scalafix:ok DisableSyntax.var; set once by destroy, read on any thread
  def length: Int = bytes.length
  def getAlgorithm: String = algorithm
  def getFormat: String = "RAW"
  def getEncoded: Array[Byte] =
    if gone then throw IllegalStateException("key destroyed") // scalafix:ok DisableSyntax.throw; JCA's Destroyable contract
    else bytes.clone
  override def destroy(): Unit =
    gone = true
    java.util.Arrays.fill(bytes, 0.toByte)
  override def isDestroyed: Boolean = gone

  /** A copy of its own under `name`, for a prepared context or a JCA name the key's use needs. */
  def copy(name: String): JcaSecret = JcaSecret(getEncoded, name)
end JcaSecret

private[kufuli] object Platform:
  def fence(o: AnyRef): Unit = java.lang.ref.Reference.reachabilityFence(o)
  // A prepared context's own key copy is destroyed by `close`, or by this Cleaner once the context is collected, as
  // aws-lc frees its contexts.
  private val cleaner: java.lang.ref.Cleaner = java.lang.ref.Cleaner.create().nn
  def owned[E <: AnyRef](engine: E, own: JcaSecret): E =
    val _ = cleaner.register(engine, () => own.destroy())
    engine
  private def bestEffort(k: AnyRef): Unit = k match
    case d: Destroyable => scala.util.Try(d.destroy()).fold(_ => (), identity)
    case _              => ()
  def holdPublic[A <: Algorithm](h: PublicHandle): PublicKey[A] = PublicKey.held(Held(h, Release(() => ())))
  def holdPrivate[A <: Algorithm](h: PrivateHandle): PrivateKey[A] = PrivateKey.held(Held(h, Release(() => bestEffort(h))))

  /** Adopts `bytes`, a copy kufuli made: the key wipes them at its release. */
  def holdSecret[A <: SymmetricAlgorithm](bytes: Array[Byte]): SecretKey[A] =
    val secret = JcaSecret(bytes, "AES")
    SecretKey.held(Held(secret, Release(() => secret.destroy())))
  def secretLength(h: SecretHandle): Int = h.length
  def catalog(alg: DER.Alg): Option[Keys[?]] = alg match
    case DER.Alg.Ed25519   => Some(jca.ed25519)
    case DER.Alg.X25519    => Some(jca.x25519)
    case DER.Alg.P256      => Some(jca.p256)
    case DER.Alg.P384      => Some(jca.p384)
    case DER.Alg.P521      => Some(jca.p521)
    case DER.Alg.MLDSA44   => Some(jca.mldsa44)
    case DER.Alg.MLDSA65   => Some(jca.mldsa65)
    case DER.Alg.MLDSA87   => Some(jca.mldsa87)
    case DER.Alg.MLKEM768  => Some(jca.mlkem768)
    case DER.Alg.MLKEM1024 => Some(jca.mlkem1024)
    case DER.Alg.RSA       => Some(jca.rsa)
    case DER.Alg.Secp256k1 => None // absent from the JDK
end Platform

private[kufuli] object jca:
  private val rng = SecureRandom()
  val random: Random = new Random:
    private[kufuli] def fill(dst: Slice[Write]): Unit =
      val a = new Array[Byte](dst.length)
      rng.nextBytes(a)
      val _ = Slice.of(a).copyInto(dst)

  def hashing[D <: HashAlgorithm](name: String): Hashing[D] = new Hashing[D]:
    private[kufuli] def digest(data: Slice[Read]): Array[Byte] =
      val md = MessageDigest.getInstance(name).nn
      md.update(data.unsafeArray, data.unsafeOffset, data.length)
      md.digest().nn
    private[kufuli] def hasher(): Hasher[D] = new Hasher[D]:
      private val md = MessageDigest.getInstance(name).nn
      private var closed = false // scalafix:ok DisableSyntax.var; the hasher's one owner closes it
      private def live(): Unit = if closed then throw IllegalStateException("hasher closed") // scalafix:ok DisableSyntax.throw; use after close is a programmer error
      def update(data: Slice[Read]): Unit =
        live()
        md.update(data.unsafeArray, data.unsafeOffset, data.length)
      def digest: Digest[D] =
        live()
        Digest.adopt(md.clone().asInstanceOf[MessageDigest].digest().nn) // scalafix:ok DisableSyntax.asInstanceOf; MessageDigest.clone is typed Object
      def close(): Unit = closed = true

  private def hashName(h: HashSpec[?]): String = h.name.replace("-", "").nn
  def mac[H <: HashAlgorithm](name: String): MAC[H] = new MAC[H]:
    private[kufuli] def tag(key: SecretHandle, data: Slice[Read]): Array[Byte] =
      val m = Mac.getInstance(name).nn
      m.init(key)
      m.update(data.unsafeArray, data.unsafeOffset, data.length)
      m.doFinal().nn

  def aead[A <: AeadAlgorithm](transformation: String, gcm: Boolean): AEAD[A] = new AEAD[A]:
    private def init(mode: Int, key: SecretHandle, nonce: Slice[Read], aad: Slice[Read]): Cipher =
      val c = Cipher.getInstance(transformation).nn
      c.init(mode, key, if gcm then GCMParameterSpec(128, nonce.toArray) else IvParameterSpec(nonce.toArray))
      c.updateAAD(aad.unsafeArray, aad.unsafeOffset, aad.length)
      c
    private[kufuli] def encrypt(key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], plaintext: Slice[Read], dst: Slice[Write]): Unit =
      val n = init(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext.unsafeArray,
                                                                 plaintext.unsafeOffset,
                                                                 plaintext.length,
                                                                 dst.unsafeArray,
                                                                 dst.unsafeOffset
      )
      require(n == dst.length, "the sealed length is the plaintext's and the tag")
    private[kufuli] def decrypt(key: SecretHandle, nonce: Slice[Read], aad: Slice[Read], ciphertext: Slice[Read]): Option[Array[Byte]] =
      try Some(init(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(ciphertext.unsafeArray, ciphertext.unsafeOffset, ciphertext.length).nn)
      catch
        case _: javax.crypto.AEADBadTagException => None
    // One JCA Cipher per direction for the engine's life, initialised again per record, under the engine's own copy
    // of the key, so the key's destroy leaves a prepared cipher working, as on aws-lc.
    private[kufuli] def engine(key: SecretHandle): kufuli.Cipher.Engine =
      val own = key.copy(key.getAlgorithm)
      val enc = Cipher.getInstance(transformation).nn
      val dec = Cipher.getInstance(transformation).nn
      def ready(c: Cipher, mode: Int, nonce: Slice[Read], aad: Slice[Read]): Cipher =
        c.init(mode, own, if gcm then GCMParameterSpec(128, nonce.toArray) else IvParameterSpec(nonce.toArray))
        c.updateAAD(aad.unsafeArray, aad.unsafeOffset, aad.length)
        c
      val engine = new kufuli.Cipher.Engine:
        private[kufuli] def encrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Int =
          ready(enc, Cipher.ENCRYPT_MODE, nonce, aad).doFinal(src.unsafeArray,
                                                              src.unsafeOffset,
                                                              src.length,
                                                              dst.unsafeArray,
                                                              dst.unsafeOffset
          )
        private[kufuli] def decrypt(dst: Slice[Write], src: Slice[Read], aad: Slice[Read], nonce: Slice[Read]): Option[Int] =
          try
            val plain = ready(dec, Cipher.DECRYPT_MODE, nonce, aad).doFinal(src.unsafeArray, src.unsafeOffset, src.length).nn
            try Some(Slice.of(plain).copyInto(dst))
            finally Slice.of(plain).wipe()
          catch case _: javax.crypto.AEADBadTagException => None
        def close(): Unit = own.destroy()
      Platform.owned(engine, own)
    end engine

  // SEC 1 3.2.2.1's public-key validation for a prime curve: coordinates in [0, p) and y^2 = x^3 + ax + b
  // (mod p). JDK 25's KeyFactory takes any coordinates at the SPKI door and checks them only at
  // verification and agreement, where aws-lc and Node refuse a point off its curve at import. Public
  // values only.
  private def onCurve(k: java.security.PublicKey): Boolean = k match
    case ec: java.security.interfaces.ECPublicKey =>
      val curve = ec.getParams.nn.getCurve.nn
      val w = ec.getW.nn
      (curve.getField.nn, w.equals(java.security.spec.ECPoint.POINT_INFINITY)) match
        case (f: java.security.spec.ECFieldFp, false) =>
          val p = f.getP.nn
          val (x, y) = (w.getAffineX.nn, w.getAffineY.nn)
          val inRange = x.signum >= 0 && y.signum >= 0 && x.compareTo(p) < 0 && y.compareTo(p) < 0
          val rhs = x.pow(3).nn.add(curve.getA.nn.multiply(x)).nn.add(curve.getB)
          inRange && y.multiply(y).nn.subtract(rhs).nn.mod(p).nn.signum == 0
        case _ => false
    case _ => true

  // SEC 1 2.3.4: a compressed point (02 or 03, then x) is expanded before KeyFactory, which reads only
  // the uncompressed form, where Node and aws-lc read both. p is 3 mod 4 on P-256, P-384 and P-521, so
  // the root of x^3 + ax + b is one exponentiation; an x with no root is off the curve. Public values.
  private def expanded(der: DER.Alg, spki: Slice[Read]): Option[Either[Refused.type, PublicHandle]] =
    val curve = der match
      case DER.Alg.P256 => Some("secp256r1")
      case DER.Alg.P384 => Some("secp384r1")
      case DER.Alg.P521 => Some("secp521r1")
      case _            => None
    curve.flatMap { name =>
      DER.spkiBits(spki).toOption.map(_.toArray).filter(b => b.nonEmpty && (b(0) == 2 || b(0) == 3)).map { point =>
        val ap = java.security.AlgorithmParameters.getInstance("EC").nn
        ap.init(java.security.spec.ECGenParameterSpec(name))
        val params = ap.getParameterSpec(classOf[java.security.spec.ECParameterSpec]).nn
        params.getCurve.nn.getField.nn match
          case f: java.security.spec.ECFieldFp if point.length == 1 + (f.getFieldSize + 7) / 8 =>
            val p = f.getP.nn
            val x = java.math.BigInteger(1, point.drop(1))
            val rhs = x.pow(3).nn.add(params.getCurve.nn.getA.nn.multiply(x)).nn.add(params.getCurve.nn.getB).nn.mod(p).nn
            val root = rhs.modPow(p.add(java.math.BigInteger.ONE).nn.shiftRight(2), p).nn
            if x.compareTo(p) >= 0 || root.multiply(root).nn.mod(p).nn.compareTo(rhs) != 0 then Left(Refused)
            else
              val y = if root.testBit(0) == (point(0) == 3) then root else p.subtract(root).nn
              scala.util
                .Try(
                  KeyFactory
                    .getInstance("EC")
                    .nn
                    .generatePublic(java.security.spec.ECPublicKeySpec(java.security.spec.ECPoint(x, y), params))
                    .nn
                )
                .toEither
                .left
                .map(_ => Refused)
            end if
          case _ => Left(Refused)
        end match
      }
    }
  end expanded

  class Family[A <: Algorithm](keyAlgorithm: String, generator: (KeyPairGenerator, Int) => Unit, val der: DER.Alg) extends Keys[A]:
    private def factory = KeyFactory.getInstance(keyAlgorithm).nn
    private[kufuli] def generate(bits: Int): (PublicHandle, PrivateHandle) =
      val g = KeyPairGenerator.getInstance(keyAlgorithm).nn
      generator(g, bits)
      val kp = g.generateKeyPair().nn
      (kp.getPublic.nn, kp.getPrivate.nn)
    private[kufuli] def publicOf(spki: Slice[Read]): Either[Refused.type, PublicHandle] =
      expanded(der, spki)
        .getOrElse(scala.util.Try(factory.generatePublic(X509EncodedKeySpec(spki.toArray)).nn).toEither.left.map(_ => Refused))
        .filterOrElse(onCurve, Refused)
    private[kufuli] def privateOf(pkcs8: Slice[Read]): Either[Refused.type, PrivateHandle] =
      val copy = pkcs8.toArray
      try scala.util.Try(factory.generatePrivate(PKCS8EncodedKeySpec(copy)).nn).toEither.left.map(_ => Refused)
      finally Slice.of(copy).wipe()
    private[kufuli] def spki(key: PublicHandle): Array[Byte] = key.getEncoded.nn
    private[kufuli] def pkcs8(key: PrivateHandle): Option[Array[Byte]] = Option(key.getEncoded)
  end Family
  final class RawFamily[A <: Algorithm](family: Family[A]) extends RawKeys[A]:
    private[kufuli] def publicRaw(raw: Slice[Read]): Either[Refused.type, PublicHandle] =
      family.publicOf(Slice.of(DER.spkiOf(family.der, raw.toArray)))
    private[kufuli] def raw(key: PublicHandle): Array[Byte] = demand(DER.spkiBits(Slice.of(key.getEncoded.nn))).toArray

  private def none(g: KeyPairGenerator, bits: Int): Unit =
    val _ = (g, bits)
  private def curve(name: String)(g: KeyPairGenerator, bits: Int): Unit =
    val _ = bits
    g.initialize(ECGenParameterSpec(name))
  val ed25519: Family[Ed25519] = Family("Ed25519", none, DER.Alg.Ed25519)
  val x25519: Family[X25519] = Family("X25519", none, DER.Alg.X25519)
  val p256: Family[P256] = Family("EC", curve("secp256r1"), DER.Alg.P256)
  val p384: Family[P384] = Family("EC", curve("secp384r1"), DER.Alg.P384)
  val p521: Family[P521] = Family("EC", curve("secp521r1"), DER.Alg.P521)
  val mldsa44: Family[MLDSA44] = Family("ML-DSA-44", none, DER.Alg.MLDSA44)
  val mldsa65: Family[MLDSA65] = Family("ML-DSA-65", none, DER.Alg.MLDSA65)
  val mldsa87: Family[MLDSA87] = Family("ML-DSA-87", none, DER.Alg.MLDSA87)
  val mlkem768: Family[MLKEM768] = Family("ML-KEM-768", none, DER.Alg.MLKEM768)
  val mlkem1024: Family[MLKEM1024] = Family("ML-KEM-1024", none, DER.Alg.MLKEM1024)
  val rsa: Family[RSA] = Family("RSA", (g, bits) => g.initialize(RSAKeyGenParameterSpec(bits, RSAKeyGenParameterSpec.F4)), DER.Alg.RSA)

  // A scheme's parameters are set after the key, never before: set first, they fix JCA's provider from the parameters
  // alone (`Signature.Delegate`, JDK 25 Signature.java:1398-1409), so a key a device's provider keeps is refused. Every
  // provider takes them after `initSign` (SunPKCS11's P11PSSSignature.java:740-763).
  private def parameters(scheme: Scheme[?]): Option[java.security.spec.AlgorithmParameterSpec] = scheme match
    case Scheme.RSAPSS(h) => Some(PSSParameterSpec(h.name, "MGF1", MGF1ParameterSpec(h.name), h.length, 1))
    case _                => None
  def signing[A <: SignatureAlgorithm](configure: Scheme[A] => java.security.Signature, fieldLength: Int): Signing[A] = new Signing[A]:
    private[kufuli] def sign(key: PrivateHandle, data: Slice[Read], scheme: Scheme[A]): Array[Byte] =
      val s = configure(scheme)
      s.initSign(key)
      parameters(scheme).foreach(p => s.setParameter(p))
      s.update(data.unsafeArray, data.unsafeOffset, data.length)
      val out = s.sign().nn
      if fieldLength > 0 then demand(DER.ecdsaDerToRaw(Slice.of(out), fieldLength)) else out
    private[kufuli] def verify(key: PublicHandle, data: Slice[Read], signature: Slice[Read], scheme: Scheme[A]): Boolean =
      val s = configure(scheme)
      s.initVerify(key)
      parameters(scheme).foreach(p => s.setParameter(p))
      s.update(data.unsafeArray, data.unsafeOffset, data.length)
      val sig = if fieldLength > 0 then DER.ecdsaRawToDer(signature.toArray) else signature.toArray
      scala.util.Try(s.verify(sig)).getOrElse(false)
  private def named(n: String): java.security.Signature = java.security.Signature.getInstance(n).nn
  def ecdsa[C <: Curve](fieldLength: Int): Signing[C] =
    signing(
      {
        case Scheme.ECDSA(h) => named(s"${hashName(h)}withECDSA")
        case _               => named("NONE")
      },
      fieldLength
    )
  val rsaSigning: Signing[RSA] = signing[RSA](
    {
      case Scheme.RSAPKCS1(h)  => named(s"${hashName(h)}withRSA")
      case Scheme.RSAPKCS1SHA1 => named("SHA1withRSA")
      case Scheme.RSAPSS(_)    => named("RSASSA-PSS")
      case _ => throw IllegalArgumentException("not an RSA scheme") // scalafix:ok DisableSyntax.throw; unreachable: Scheme[RSA]'s arms are matched above
    },
    0
  )

  def agreement[A <: AgreementAlgorithm](name: String): Agreement[A] = new Agreement[A]:
    private[kufuli] def agree(key: PrivateHandle, peer: PublicHandle): Array[Byte] =
      val ka = KeyAgreement.getInstance(name).nn
      ka.init(key)
      val _ = ka.doPhase(peer, true)
      ka.generateSecret().nn

  def kem[K <: KemAlgorithm]: KEM[K] = new KEM[K]:
    private[kufuli] def encapsulate(key: PublicHandle): (Array[Byte], Array[Byte]) =
      val e = javax.crypto.KEM.getInstance("ML-KEM").nn.newEncapsulator(key).nn.encapsulate().nn
      (e.key().nn.getEncoded.nn, e.encapsulation().nn)
    private[kufuli] def decapsulate(key: PrivateHandle, ciphertext: Slice[Read]): Array[Byte] =
      javax.crypto.KEM.getInstance("ML-KEM").nn.newDecapsulator(key).nn.decapsulate(ciphertext.toArray).nn.getEncoded.nn

  // HKDF and PBKDF2 as RFC 5869 and RFC 8018 compose them over HMAC: the JDK's PBKDF2 takes a char[]
  // password, which a byte password (SCRAM's normalised UTF-8, a counterparty's bytes) does not fit.
  val kdf: KDF = new KDF:
    private def hmac(hash: HashSpec[?]) = s"Hmac${hashName(hash)}"
    // `key` is a copy kufuli made; the JcaSecret adopts it and wipes it once the Mac holds its own.
    private def keyed(hash: HashSpec[?], key: Array[Byte]): Mac =
      val m = Mac.getInstance(hmac(hash)).nn
      val k = JcaSecret(if key.isEmpty then new Array[Byte](hash.length) else key, hmac(hash))
      try m.init(k)
      finally k.destroy()
      m
    // kufuli's own copies of a secret - the input, each T block, each U - are wiped once read; the JCA's are its own.
    private[kufuli] def extract(hash: HashSpec[? <: SHA2], salt: Slice[Read], ikm: Slice[Read]): Array[Byte] =
      val input = ikm.toArray
      try keyed(hash, salt.toArray).doFinal(input).nn
      finally Slice.of(input).wipe()
    // The two loops below run once per output block and once per iteration: PBKDF2's iteration count is
    // its cost, so the work stays in one Mac with no allocation per iteration.
    private[kufuli] def expand(hash: HashSpec[? <: SHA2], prk: Slice[Read], info: Slice[Read], length: Int): Array[Byte] =
      val m = keyed(hash, prk.toArray)
      val out = new Array[Byte](length)
      var t = Array.emptyByteArray // scalafix:ok
      var i = 0 // scalafix:ok
      while i * hash.length < length do // scalafix:ok
        m.update(t)
        m.update(info.toArray)
        m.update((i + 1).toByte)
        Slice.of(t).wipe()
        t = m.doFinal().nn
        System.arraycopy(t, 0, out, i * hash.length, math.min(hash.length, length - i * hash.length))
        i += 1
      Slice.of(t).wipe()
      out
    end expand
    private[kufuli] def pbkdf2(
      hash: HashSpec[? <: SHA2 | SHA1],
      password: Slice[Read],
      salt: Slice[Read],
      iterations: Int,
      length: Int): Array[Byte] =
      val m = keyed(hash, password.toArray)
      val out = new Array[Byte](length)
      var block = 1 // scalafix:ok
      while (block - 1) * hash.length < length do // scalafix:ok
        m.update(salt.toArray)
        m.update(Array[Byte]((block >>> 24).toByte, (block >>> 16).toByte, (block >>> 8).toByte, block.toByte))
        var u = m.doFinal().nn // scalafix:ok
        val t = u.clone
        var i = 1 // scalafix:ok
        while i < iterations do // scalafix:ok
          val next = m.doFinal(u).nn
          Slice.of(u).wipe()
          u = next
          var j = 0 // scalafix:ok
          while j < t.length do // scalafix:ok
            t(j) = (t(j) ^ u(j)).toByte
            j += 1
          i += 1
        System.arraycopy(t, 0, out, (block - 1) * hash.length, math.min(hash.length, length - (block - 1) * hash.length))
        Slice.of(u).wipe()
        Slice.of(t).wipe()
        block += 1
      end while // scalafix:ok DisableSyntax.while
      out
    end pbkdf2
  end kdf

  def wrap[W <: WrapAlgorithm](transformation: String): Wrap[W] = new Wrap[W]:
    private def cipher(mode: Int, kek: SecretHandle): Cipher =
      val c = Cipher.getInstance(transformation).nn
      c.init(mode, kek)
      c
    private[kufuli] def wrapKey(kek: SecretHandle, target: SecretHandle): Array[Byte] = cipher(Cipher.WRAP_MODE, kek).wrap(target).nn
    private[kufuli] def wrap(kek: SecretHandle, target: Slice[Read]): Array[Byte] =
      cipher(Cipher.ENCRYPT_MODE, kek).doFinal(target.toArray).nn
    private[kufuli] def unwrap(kek: SecretHandle, wrapped: Slice[Read]): Option[Array[Byte]] =
      scala.util.Try(cipher(Cipher.DECRYPT_MODE, kek).doFinal(wrapped.toArray).nn).toOption

  private def mgf(h: HashSpec[?]) = MGF1ParameterSpec(h.name)
  val rsaCrypt: RSACrypt = new RSACrypt:
    private def cipher(mode: Int, key: java.security.Key, scheme: RSAEncryption): Cipher =
      val (transformation, params) = scheme match
        case interop.PKCS1v15 => ("RSA/ECB/PKCS1Padding", None)
        case interop.OAEPSHA1 =>
          ("RSA/ECB/OAEPPadding", Some(OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)))
        case OAEP(h)          => ("RSA/ECB/OAEPPadding", Some(OAEPParameterSpec(h.name, "MGF1", mgf(h), PSource.PSpecified.DEFAULT)))
        case OAEP.Split(h, m) => ("RSA/ECB/OAEPPadding", Some(OAEPParameterSpec(h.name, "MGF1", mgf(m), PSource.PSpecified.DEFAULT)))
      val c = Cipher.getInstance(transformation).nn
      params.fold(c.init(mode, key))(p => c.init(mode, key, p))
      c
    private[kufuli] def encrypt(key: PublicHandle, plaintext: Slice[Read], scheme: RSAEncryption): Array[Byte] =
      cipher(Cipher.ENCRYPT_MODE, key, scheme).doFinal(plaintext.toArray).nn
    private[kufuli] def decrypt(key: PrivateHandle, ciphertext: Slice[Read], scheme: RSAEncryption): Option[Array[Byte]] =
      scala.util.Try(cipher(Cipher.DECRYPT_MODE, key, scheme).doFinal(ciphertext.toArray).nn).toOption

  val blocks: interop.Blocks = new interop.Blocks:
    private def cipher(mode: Int, name: String, key: SecretHandle, iv: Option[Slice[Read]]): Cipher =
      val c = Cipher.getInstance(name).nn
      // DESede takes a key under its own JCA name: a short-lived copy under it, destroyed once the Cipher holds its own.
      val k = if !name.startsWith("DESede") then key else key.copy("DESede")
      try iv.fold(c.init(mode, k))(v => c.init(mode, k, IvParameterSpec(v.toArray)))
      finally if k ne key then k.destroy()
      c
    private[kufuli] def encrypt(name: String, key: SecretHandle, iv: Option[Slice[Read]], data: Slice[Read]): Array[Byte] =
      cipher(Cipher.ENCRYPT_MODE, name, key, iv).doFinal(data.toArray).nn
    private[kufuli] def decrypt(name: String, key: SecretHandle, iv: Option[Slice[Read]], data: Slice[Read]): Option[Array[Byte]] =
      scala.util.Try(cipher(Cipher.DECRYPT_MODE, name, key, iv).doFinal(data.toArray).nn).toOption

  // RFC 9001 5.4: the mask is the first 5 bytes of AES-ECB(hp, sample), or of ChaCha20(hp, counter = sample[0..4]
  // little-endian, nonce = sample[4..16]) over 5 zero bytes. Prepared once per protector: AES/ECB initialised once;
  // ChaCha20 one Cipher initialised again per sample in DECRYPT_MODE, the one mode in which JDK 25 lets a key and
  // nonce repeat (`ChaCha20Cipher.java:552-553`) - a receiver unprotects samples a sender chose.
  def headerProtection[A <: AeadAlgorithm](chacha: Boolean): HeaderProtection[A] = new HeaderProtection[A]:
    private[kufuli] def engine(key: SecretHandle): HeaderProtector.Engine =
      val own = key.copy(key.getAlgorithm)
      val c = Cipher.getInstance(if chacha then "ChaCha20" else "AES/ECB/NoPadding").nn
      if !chacha then c.init(Cipher.ENCRYPT_MODE, own)
      val in = new Array[Byte](16)
      val out = new Array[Byte](16)
      val zeros = new Array[Byte](5)
      val sampled = Slice.of(in)
      val mask5 = Slice.of(out).take(5)
      val engine = new HeaderProtector.Engine:
        private[kufuli] def mask(sample: Slice[Read], dst: Slice[Write]): Unit =
          val _ = sample.copyInto(sampled)
          if chacha then
            val counter = (in(0) & 0xff) | (in(1) & 0xff) << 8 | (in(2) & 0xff) << 16 | (in(3) & 0xff) << 24
            c.init(Cipher.DECRYPT_MODE, own, javax.crypto.spec.ChaCha20ParameterSpec(java.util.Arrays.copyOfRange(in, 4, 16), counter))
            val _ = c.doFinal(zeros, 0, 5, out, 0)
          else
            val _ = c.doFinal(in, 0, 16, out, 0)
          val _ = mask5.copyInto(dst)
        def close(): Unit =
          own.destroy()
          sampled.wipe()
          Slice.of(out).wipe()
      Platform.owned(engine, own)
    end engine
end jca

// ---- the JVM capability table -----------------------------------------------------------------
private[kufuli] trait RandomPlatform:
  given random: Random = jca.random
private[kufuli] trait HashingPlatform:
  given sha1: Hashing[SHA1] = jca.hashing("SHA-1")
  given sha256: Hashing[SHA256] = jca.hashing("SHA-256")
  given sha384: Hashing[SHA384] = jca.hashing("SHA-384")
  given sha512: Hashing[SHA512] = jca.hashing("SHA-512")
  given sha3_256: Hashing[SHA3_256] = jca.hashing("SHA3-256")
  given md5: Hashing[interop.MD5] = jca.hashing("MD5")
private[kufuli] trait MacPlatform:
  given hmacSha1: MAC[SHA1] = jca.mac("HmacSHA1")
  given hmacSha256: MAC[SHA256] = jca.mac("HmacSHA256")
  given hmacSha384: MAC[SHA384] = jca.mac("HmacSHA384")
  given hmacSha512: MAC[SHA512] = jca.mac("HmacSHA512")
private[kufuli] trait AeadPlatform:
  given aes128gcm: AEAD[AES128GCM] = jca.aead("AES/GCM/NoPadding", gcm = true)
  given aes256gcm: AEAD[AES256GCM] = jca.aead("AES/GCM/NoPadding", gcm = true)
  given chacha: AEAD[ChaCha20Poly1305] = jca.aead("ChaCha20-Poly1305", gcm = false)
private[kufuli] trait HeaderProtectionPlatform:
  given aes128hp: HeaderProtection[AES128GCM] = jca.headerProtection(chacha = false)
  given aes256hp: HeaderProtection[AES256GCM] = jca.headerProtection(chacha = false)
  given chachaHp: HeaderProtection[ChaCha20Poly1305] = jca.headerProtection(chacha = true)
private[kufuli] trait KeysPlatform:
  given ed25519: Keys[Ed25519] = jca.ed25519
  given x25519: Keys[X25519] = jca.x25519
  given p256: Keys[P256] = jca.p256
  given p384: Keys[P384] = jca.p384
  given p521: Keys[P521] = jca.p521
  given mldsa44: Keys[MLDSA44] = jca.mldsa44
  given mldsa65: Keys[MLDSA65] = jca.mldsa65
  given mldsa87: Keys[MLDSA87] = jca.mldsa87
  given mlkem768: Keys[MLKEM768] = jca.mlkem768
  given mlkem1024: Keys[MLKEM1024] = jca.mlkem1024
  given rsa: Keys[RSA] = jca.rsa
end KeysPlatform
private[kufuli] trait RawKeysPlatform:
  given ed25519Raw: RawKeys[Ed25519] = jca.RawFamily(jca.ed25519)
  given x25519Raw: RawKeys[X25519] = jca.RawFamily(jca.x25519)
  given mldsa44Raw: RawKeys[MLDSA44] = jca.RawFamily(jca.mldsa44)
  given mldsa65Raw: RawKeys[MLDSA65] = jca.RawFamily(jca.mldsa65)
  given mldsa87Raw: RawKeys[MLDSA87] = jca.RawFamily(jca.mldsa87)
  given mlkem768Raw: RawKeys[MLKEM768] = jca.RawFamily(jca.mlkem768)
  given mlkem1024Raw: RawKeys[MLKEM1024] = jca.RawFamily(jca.mlkem1024)
// The JDK's API derives no public key from a private one.
private[kufuli] trait DerivesPublicPlatform
private[kufuli] trait SigningPlatform:
  /** secp256k1 for the paths whose algorithm is data: the JDK has none. */
  private[kufuli] def secp256k1: Option[Signing[Secp256k1]] = None
  given ed25519Signing: Signing[Ed25519] = jca.signing(_ => java.security.Signature.getInstance("Ed25519").nn, 0)
  given p256Signing: Signing[P256] = jca.ecdsa(32)
  given p384Signing: Signing[P384] = jca.ecdsa(48)
  given p521Signing: Signing[P521] = jca.ecdsa(66)
  given mldsa44Signing: Signing[MLDSA44] = jca.signing(_ => java.security.Signature.getInstance("ML-DSA-44").nn, 0)
  given mldsa65Signing: Signing[MLDSA65] = jca.signing(_ => java.security.Signature.getInstance("ML-DSA-65").nn, 0)
  given mldsa87Signing: Signing[MLDSA87] = jca.signing(_ => java.security.Signature.getInstance("ML-DSA-87").nn, 0)
  given rsaSigning: Signing[RSA] = jca.rsaSigning
private[kufuli] trait AgreementPlatform:
  given x25519Agreement: Agreement[X25519] = jca.agreement("X25519")
  given p256Agreement: Agreement[P256] = jca.agreement("ECDH")
  given p384Agreement: Agreement[P384] = jca.agreement("ECDH")
  given p521Agreement: Agreement[P521] = jca.agreement("ECDH")
private[kufuli] trait KemPlatform:
  given mlkem768Kem: KEM[MLKEM768] = jca.kem
  given mlkem1024Kem: KEM[MLKEM1024] = jca.kem
private[kufuli] trait KdfPlatform:
  given kdf: KDF = jca.kdf
private[kufuli] trait WrapPlatform:
  given aes256kwp: Wrap[AES256KWP] = jca.wrap("AES/KWP/NoPadding")
  given aes128kwp: Wrap[AES128KWP] = jca.wrap("AES/KWP/NoPadding")
  given aes256kw: Wrap[AES256KW] = jca.wrap("AES/KW/NoPadding")
  given aes128kw: Wrap[AES128KW] = jca.wrap("AES/KW/NoPadding")
private[kufuli] trait RSACryptPlatform:
  given rsaCrypt: RSACrypt = jca.rsaCrypt
private[kufuli] trait SplitMGF1Platform:
  given splitMGF1: SplitMGF1 = new SplitMGF1 {}
private[kufuli] trait BlocksPlatform:
  given blocks: interop.Blocks = jca.blocks
// The page sealer is C over aws-lc: Scala Native only.
private[kufuli] trait PageSealerPlatform
private[kufuli] trait PageSealerTransfer
// Empty here: the effect tier runs work that holds a thread on cats-effect's blocking pool, over the direct form.
private[kufuli] trait KeysOffload
private[kufuli] trait KDFOffload
