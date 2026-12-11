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

import java.util.concurrent.atomic.AtomicReference

import boilerplate.Read
import boilerplate.Slice

/** What the suites reach inside kufuli: private layouts, and capabilities that note where they ran. */
object Probe:
  def label(l: String, length: Int): Slice[Read] = HKDF.label(l, Slice.of(Array.emptyByteArray), length)

  /** X25519's low-order point 0 as an SPKI: the SPKI door must refuse it as the raw door does. */
  def zeroX25519Spki: SPKI = SPKI(Slice.of(DER.spkiOf(DER.Alg.X25519, new Array[Byte](32))))

  // A curve point's SubjectPublicKeyInfo, around the point as written: a door's input built apart
  // from kufuli's writer.
  def curveSpki(spec: CurveSpec[?], point: Slice[Read]): SPKI = SPKI(Slice.of(DER.curveSpki(spec.oid, point)))

  /** An ML-DSA public key's SubjectPublicKeyInfo from its raw bytes, at security level 44, 65 or 87. */
  def mldsaSpki(level: Int, raw: Array[Byte]): Array[Byte] =
    val alg = level match
      case 44 => DER.Alg.MLDSA44
      case 65 => DER.Alg.MLDSA65
      case _  => DER.Alg.MLDSA87
    DER.spkiOf(alg, raw)

  /** A platform's signing, counting the verifications it runs. */
  def countingSigning[A <: SignatureAlgorithm](n: java.util.concurrent.atomic.AtomicInteger, inner: Signing[A]): Signing[A] =
    new Signing[A]:
      private[kufuli] def sign(key: PrivateHandle, data: Slice[Read], scheme: Scheme[A]): Array[Byte] = inner.sign(key, data, scheme)
      private[kufuli] def verify(key: PublicHandle, data: Slice[Read], signature: Slice[Read], scheme: Scheme[A]): Boolean =
        val _ = n.incrementAndGet()
        inner.verify(key, data, signature, scheme)

  /** The platform's KDF, recording the thread PBKDF2 runs on. */
  def recordingKdf(seen: AtomicReference[String]): KDF =
    val k = summon[KDF]
    new RecordingKDF(k):
      private[kufuli] def extract(hash: HashSpec[? <: SHA2], salt: Slice[Read], ikm: Slice[Read]): Array[Byte] = k.extract(hash, salt, ikm)
      private[kufuli] def expand(hash: HashSpec[? <: SHA2], prk: Slice[Read], info: Slice[Read], length: Int): Array[Byte] =
        k.expand(hash, prk, info, length)
      private[kufuli] def pbkdf2(
        hash: HashSpec[? <: SHA2 | SHA1],
        password: Slice[Read],
        salt: Slice[Read],
        iterations: Int,
        length: Int): Array[Byte] =
        seen.set(Thread.currentThread().getName)
        k.pbkdf2(hash, password, salt, iterations, length)
    end new
  end recordingKdf

  // The platform's RSA keys, recording the thread generation runs on.
  def recordingRsaKeys(seen: AtomicReference[String]): Keys[RSA] =
    val k = summon[Keys[RSA]]
    new RecordingKeys(k):
      private[kufuli] def generate(bits: Int): (PublicHandle, PrivateHandle) =
        seen.set(Thread.currentThread().getName)
        k.generate(bits)
      private[kufuli] def publicOf(spki: Slice[Read]): Either[Refused.type, PublicHandle] = k.publicOf(spki)
      private[kufuli] def privateOf(pkcs8: Slice[Read]): Either[Refused.type, PrivateHandle] = k.privateOf(pkcs8)
      private[kufuli] def spki(key: PublicHandle): Array[Byte] = k.spki(key)
      private[kufuli] def pkcs8(key: PrivateHandle): Option[Array[Byte]] = k.pkcs8(key)

  /** Every family kufuli knows, walked whole: for each `DER.Alg` the platform catalogs, a generated
    * key's SPKI and PKCS#8 name its family, the public door gives back that family's arm (a KEM key
    * has none and is `Unsupported`), and the private door makes the key again. Gives (family,
    * catalogued, every step held).
    */
  def walk(): List[(String, Boolean, Boolean)] =
    DER.Alg.values.toList.map { alg =>
      Platform.catalog(alg) match
        case None       => (alg.toString, false, false)
        case Some(keys) =>
          val (pub, priv) = keys.generate(2048)
          val spki = keys.spki(pub)
          val kem = alg == DER.Alg.MLKEM768 || alg == DER.Alg.MLKEM1024
          val publicArm = ImportedPublicKey.parse(SPKI(Slice.of(spki))) match
            case Right(arm)                   => !kem && armOf(arm) == alg
            case Left(InvalidKey.Unsupported) => kem
            case Left(_)                      => false
          val privateDoor = keys.pkcs8(priv).exists { der =>
            DER.peekPkcs8(Slice.of(der)).toOption.contains(alg) && keys.privateOf(Slice.of(der)).isRight
          }
          (alg.toString, true, DER.peekSpki(Slice.of(spki)).toOption.contains(alg) && publicArm && privateDoor)
    }

  private def armOf(k: ImportedPublicKey): DER.Alg = k match
    case ImportedPublicKey.Ed25519(_)   => DER.Alg.Ed25519
    case ImportedPublicKey.X25519(_)    => DER.Alg.X25519
    case ImportedPublicKey.P256(_)      => DER.Alg.P256
    case ImportedPublicKey.P384(_)      => DER.Alg.P384
    case ImportedPublicKey.P521(_)      => DER.Alg.P521
    case ImportedPublicKey.Secp256k1(_) => DER.Alg.Secp256k1
    case ImportedPublicKey.MLDSA44(_)   => DER.Alg.MLDSA44
    case ImportedPublicKey.MLDSA65(_)   => DER.Alg.MLDSA65
    case ImportedPublicKey.MLDSA87(_)   => DER.Alg.MLDSA87
    case ImportedPublicKey.RSA(_)       => DER.Alg.RSA
end Probe
