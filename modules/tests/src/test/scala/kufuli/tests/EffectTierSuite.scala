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

import java.util.concurrent.atomic.AtomicReference

import scala.compiletime.testing.Error
import scala.compiletime.testing.typeCheckErrors

import boilerplate.effect.Eff
import boilerplate.effect.UEff
import cats.effect.IO
import cats.syntax.all.*

import kufuli.*
import kufuli.effect.given
import kufuli.tests.support.*

/** The effect tier: one import selects the same names returning `Eff`, with the same results. */
class EffectTierSuite extends munit.CatsEffectSuite:

  // Under the import the direct result type is refused, and the mismatch names the effect type. A Unit result is
  // ascribed inside an Option, since a bare Unit ascription would discard the effect value instead of refusing it.
  private def tiered(errors: List[Error])(using munit.Location): Unit =
    assert(
      errors.exists(e => e.message.contains("Found:") && e.message.contains("Eff")),
      s"expected the effect type, got: ${errors.map(_.message.linesIterator.mkString(" / "))}"
    )

  test("the import selects the effect form of every receiver's operation") {
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: boilerplate.Bytes = Random.bytes(4)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Nonce[AES256GCM] = Nonce.random(AES256GCM)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Digest[SHA256] = SHA256.digest(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Hasher[SHA256] = SHA256.hasher()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: KeyPair[Ed25519] = Ed25519.generate()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: KeyPair[RSA] = RSA.generate(RSA.bits(2048))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: SecretKey[AES256GCM] = AES256GCM.generate()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: SecretKey[AES256KW] = AES256KW.generate()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: SecretKey[HMAC[SHA256]] = HMAC(SHA256).generate()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(s: SPKI): Either[InvalidKey, PublicKey[Ed25519]] = PublicKey.parse(Ed25519)(s)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Raw): Either[InvalidKey, PublicKey[Ed25519]] = PublicKey.parse(Ed25519)(r)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(c: RSA.Components): Either[InvalidKey, PublicKey[RSA]] = PublicKey.of(RSA)(c)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(d: PKCS8): Either[InvalidKey, PrivateKey[Ed25519]] = PrivateKey.parse(Ed25519)(d)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, PrivateKey[Ed25519]] = PrivateKey.of(Ed25519)(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(s: SPKI): Either[InvalidKey, ImportedPublicKey] = ImportedPublicKey.parse(s)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, SecretKey[AES256GCM]] = SecretKey.of(AES256GCM)(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, SecretKey[HMAC[SHA256]]] = SecretKey.of(HMAC(SHA256))(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, SecretKey[AES256KW]] = SecretKey.of(AES256KW)(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[Ed25519]): SPKI = k.spki"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[Ed25519]): Raw = k.raw"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[Ed25519]): Either[KeyNotExportable.type, PKCS8] = k.pkcs8"""
      )
    )
    tiered(
      typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[Ed25519]): Option[Unit] = Option(k.destroy())""")
    )
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[Ed25519]): Signature[Ed25519] = k.sign(bytes("x"))"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[RSA]): Signature[RSA] = k.sign(bytes("x"), Scheme.RSAPSS(SHA256))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[Ed25519]): Signer[Ed25519] = k.signer()"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[Ed25519], s: Signature[Ed25519]): Either[SignatureRejected.type, Unit] = k.verify(bytes("x"), s)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[Ed25519]): Verifier[Ed25519] = k.verifier()"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[RSA]): boilerplate.Bytes = k.encrypt(bytes("x"), OAEP(SHA256))"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[RSA]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = k.decrypt(bytes("x"), OAEP(SHA256))"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[X25519], p: PublicKey[X25519]): SharedSecret = k.agree(p)"""
      )
    )
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: PublicKey[MLKEM768]): Encapsulated[MLKEM768] = k.encapsulate()"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: PrivateKey[MLKEM768], c: KemCiphertext[MLKEM768]): SharedSecret = k.decapsulate(c)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM], n: Nonce[AES256GCM]): boilerplate.Bytes = k.encrypt(n, bytes(""), bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM], n: Nonce[AES256GCM]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = k.decrypt(n, bytes(""), bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM]): SealedBox[AES256GCM] = k.seal(bytes("x"), bytes(""))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM], b: SealedBox[AES256GCM]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = k.open(b, bytes(""))"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[HMAC[SHA256]]): Tag[HMAC[SHA256]] = k.tag(bytes("x"))"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[HMAC[SHA256]], t: Tag[HMAC[SHA256]]): Either[SignatureRejected.type, Unit] = k.verify(bytes("x"), t)"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[HMAC[SHA256]]): Authenticator[SHA256] = k.authenticator()"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256KWP], t: SecretKey[AES256GCM]): Either[NotWrappable.type, boilerplate.Bytes] = k.wrap(t)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256KWP]): Either[AuthFailed.type | InvalidKey, SecretKey[AES256GCM]] = k.unwrap(bytes("x"), AES256GCM)"""))
    tiered(
      typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM]): Option[Unit] = Option(k.destroy())""")
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Keyring[AES256GCM]): SealedBox[AES256GCM] = r.seal(bytes("x"), bytes(""))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Keyring[AES256GCM], b: SealedBox[AES256GCM]): Either[AuthFailed.type, boilerplate.Slice[boilerplate.Write]] = r.open(b, bytes(""))"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(r: Keyring[HMAC[SHA256]]): Tag[HMAC[SHA256]] = r.tag(bytes("x"))"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Keyring[HMAC[SHA256]], t: Tag[HMAC[SHA256]]): Either[SignatureRejected.type, Unit] = r.verify(bytes("x"), t)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: PRK = HKDF.extract(SHA256, bytes("s"), bytes("k"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(p: PRK): boilerplate.Slice[boilerplate.Write] = HKDF.expand(SHA256, p, bytes(""), 32)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(p: PRK): boilerplate.Slice[boilerplate.Write] = HKDF.expandLabel(SHA256, p, "key", bytes(""), 32)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: boilerplate.Slice[boilerplate.Write] = PBKDF2.derive(SHA256, bytes("p"), bytes("s"), 1, 32)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(z: SharedSecret): SecretKey[AES256GCM] = z.deriveKey(SHA256, bytes(""), bytes(""), AES256GCM)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM]): Cipher[AES256GCM] = k.cipher()"""))
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM]): Cipher[AES256GCM] = k.cipher(AeadLimits.default)"""
      )
    )
    tiered(
      typeCheckErrors(
        """import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES128GCM]): HeaderProtector[AES128GCM] = k.headerProtector()"""
      )
    )
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f: Either[InvalidKey, PRK] = PRK.of(SHA256)(bytes("x"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: PublicKey[X25519]): HPKE.Sealed = HPKE.seal(HPKE.Suite.X25519AES128GCM, r, bytes(""), bytes(""), bytes("m"))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: KeyPair[X25519], b: HPKE.Sealed): Either[AuthFailed.type | InvalidKey, boilerplate.Slice[boilerplate.Write]] = HPKE.open(HPKE.Suite.X25519AES128GCM, r, b, bytes(""), bytes(""))"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(k: SecretKey[AES256GCM], h: SecretKey[HMAC[SHA256]], o: PublicKey[X25519]): Escrow.Record = Escrow.split(k, h, o)"""))
    tiered(typeCheckErrors("""import kufuli.*; import kufuli.effect.given; def f(r: Escrow.Record, h: SecretKey[HMAC[SHA256]]): Either[AuthFailed.type | InvalidKey, SecretKey[AES256GCM]] = Escrow.recover(r, h, bytes(""), AES256GCM)"""))
  }

  test("a segment stream seals and opens through the effect tier's resources") {
    given Random = kufuli.testkit.DRBG(bytes("effect segments"))
    val key = got(SecretKey.of(SecretKey)(ChaCha20Poly1305)(boilerplate.Slice.of(new Array[Byte](32))))
    val program: UEff[(String, Either[AuthFailed.type, Unit])] =
      Segments.sealer(key, bytes("id")).use { w =>
        val parts = List(w.seal(bytes("one"), last = false), w.seal(bytes("two"), last = true))
        Segments.opener(key, w.header.toSlice, bytes("id")).use { r =>
          Eff.succeed {
            val text =
              parts.zipWithIndex.map((p, i) => r.open(p.toSlice, last = i == 1).map(s => new String(s.toArray, "UTF-8")).getOrElse("?"))
            (text.mkString(","), r.finish())
          }
        }
      }
    program.absolve.map(result => assertEquals(result, ("one,two", Right(()))))
  }

  test("an effect program seals and opens, signs and verifies, and digests as the direct forms do") {
    val program: UEff[Unit] =
      for
        key <- AES256GCM.generate()
        box <- key.seal(bytes("v"), bytes("id"))
        opened <- key.open(box, bytes("id")).either
        wrong <- key.open(box, bytes("other")).either
        pair <- Ed25519.generate()
        sig <- pair.privateKey.sign(bytes("m"))
        verified <- pair.publicKey.verify(bytes("m"), sig).either
        one <- SHA256.digest(bytes("abc"))
      yield
        assertEquals(opened.map(_.contentEquals(bytes("v"))), Right(true))
        assertEquals(wrong, Left(AuthFailed))
        assertEquals(verified, Right(()))
        assertEquals(one, kufuli.HashSpec.digest(SHA256)(bytes("abc")))
    program.absolve
  }

  test("a destroy racing signs: each sign completes and verifies or is refused as a destroyed key's use, and none succeeds after") {
    val pair = KeyType.generate(kufuli.Ed25519)()
    val signs = (1 to 2000).toList.traverse(_ => (IO.cede *> IO.delay(PrivateKey.sign(pair.privateKey)(bytes("m")))).attempt)
    (signs, IO.cede *> IO.delay(PrivateKey.destroy(pair.privateKey)())).parTupled.map { (results, _) =>
      results.foreach {
        case Right(sig) => assertEquals(PublicKey.verify(pair.publicKey)(bytes("m"), sig), Right(()))
        case Left(e)    => assertEquals(e.getMessage, "key destroyed")
      }
      assert(scala.util.Try(PrivateKey.sign(pair.privateKey)(bytes("m"))).isFailure)
    }
  }

  // The pool renames the compute worker it turns into a blocker, so the case first yields to a compute
  // worker and notes its name, then requires a blocker's name other than the noted one.
  test("PBKDF2's effect form derives on the blocking pool where the platform has one") {
    TestPlatform.blockingPool.fold(IO.unit) { onBlockingPool =>
      val seen = AtomicReference[String]("")
      given KDF = Probe.recordingKdf(seen)
      (IO.cede *> IO.delay(Thread.currentThread().getName)).flatMap { before =>
        PBKDF2.derive(SHA256, bytes("password"), bytes("salt"), 1, 32).absolve.map { _ =>
          assert(onBlockingPool(seen.get) && seen.get != before, s"derived on ${seen.get}, after $before")
        }
      }
    }
  }

  test("RSA generation's effect form runs on the blocking pool where the platform has one") {
    TestPlatform.blockingPool.fold(IO.unit) { onBlockingPool =>
      val seen = AtomicReference[String]("")
      given Keys[RSA] = Probe.recordingRsaKeys(seen)
      (IO.cede *> IO.delay(Thread.currentThread().getName)).flatMap { before =>
        RSA.generate(RSA.bits(2048)).absolve.map { _ =>
          assert(onBlockingPool(seen.get) && seen.get != before, s"generated on ${seen.get}, after $before")
        }
      }
    }
  }

  test("a streamed digest equals the one-shot digest and reports the running byte count after each chunk") {
    val chunks = scala.collection.mutable.Queue(bytes("a" * 10), bytes("b" * 10), bytes("c" * 23))
    val seen = scala.collection.mutable.ArrayBuffer.empty[Long]
    val whole = kufuli.HashSpec.digest(SHA256)(bytes("a" * 10 + "b" * 10 + "c" * 23))
    SHA256.digest(Eff.suspend(chunks.removeHeadOption()), (n: Long) => Eff.suspend(seen += n).void).absolve.map { streamed =>
      assertEquals(streamed, whole)
      assertEquals(seen.toList, List(10L, 20L, 43L))
    }
  }

  test("a streamed digest carries its source's typed error") {
    val failing: Eff[boilerplate.codec.Malformed, Option[boilerplate.Slice[boilerplate.Read]]] =
      Eff.fail(boilerplate.codec.Malformed("a short read"))
    SHA256.digest(failing, (_: Long) => Eff.unit).either.absolve.map { r =>
      assertEquals(r.left.map(_.getMessage), Left("a short read"))
    }
  }

  // The fibre sees a cancel at its next yield, so a few hundred chunks may pass first; a loop that ignored it would read
  // on until the bound inside the source ends it as an error, not a cancellation.
  test("a streamed digest is cancelled between chunks: its fibre ends cancelled, not by running past the request") {
    val reads = java.util.concurrent.atomic.AtomicInteger(0)
    val requested = java.util.concurrent.atomic.AtomicInteger(Int.MaxValue)
    val endless: UEff[Option[boilerplate.Slice[boilerplate.Read]]] = Eff.suspend {
      val n = reads.incrementAndGet()
      if n - requested.get() > 10000 then throw AssertionError(s"read $n chunks, ${n - requested.get()} after the cancel") // scalafix:ok DisableSyntax.throw; the bound fails the fibre
      Some(bytes("x" * 1024))
    }
    def until(n: Int): IO[Unit] = IO.cede *> IO.delay(reads.get() >= n).ifM(IO.unit, until(n))
    for
      fibre <- SHA256.digest(endless, (_: Long) => Eff.unit).absolve.start
      _ <- until(3)
      _ <- IO.delay(requested.set(reads.get()))
      _ <- fibre.cancel
      outcome <- fibre.join
    yield assert(outcome.isCanceled, s"the fibre ended $outcome")
  }

  test("a key kufuli holds serves as a signing holder: it signs under the scheme named, which its public key verifies") {
    val pair = KeyType.generate(kufuli.P256)()
    val holder = kufuli.effect.HeldSigning.local(pair)
    holder.sign(bytes("payload"), Scheme.ECDSA(SHA384)).absolve.map { sig =>
      assertEquals(PublicKey.verify(holder.publicKey)(bytes("payload"), sig, Scheme.ECDSA(SHA384)), Right(()))
    }
  }

  test("HPKE opens RFC 9180 A.1.1 through an agreement holder, and a holder's typed error is the open's") {
    import Vectors.*
    val box = HPKE.Sealed(boilerplate.Bytes(unhex(hpke_pkEm)), boilerplate.Bytes(unhex(hpke_ct)))
    val unavailable = boilerplate.codec.Malformed("the token is not present")
    def failing(pair: KeyPair[kufuli.X25519]) = new kufuli.effect.HeldAgreement[boilerplate.codec.Malformed, kufuli.X25519]:
      def publicKey: PublicKey[kufuli.X25519] = pair.publicKey
      def agree(peer: PublicKey[kufuli.X25519]): Eff[boilerplate.codec.Malformed, SharedSecret] = Eff.fail(unavailable)
    for
      pk <- PublicKey.parse(kufuli.X25519)(Raw(hex(hpke_pkRm))).absolve
      sk <- PrivateKey.of(kufuli.X25519)(hex(hpke_skRm)).absolve
      pair = KeyPair(pk, sk)
      r <- HPKE.open(HPKE.Suite.X25519AES128GCM, kufuli.effect.HeldAgreement.local(pair), box, hex(hpke_info), hex(hpke_aad)).either.absolve
      f <- HPKE.open(HPKE.Suite.X25519AES128GCM, failing(pair), box, hex(hpke_info), hex(hpke_aad)).either.absolve
    yield
      assertEquals(r.map(hexOf(_)), Right(hpke_pt))
      assertEquals(f.map(_ => ()), Left(unavailable))
  }
  // A share opened by a holder recovers the root the record was split from: under an X25519 organisation key, and under
  // a P-256 one, the family a holder's hardware agrees on.
  private def escrowThroughHolder[K <: AgreementAlgorithm](
    organisation: KeyPair[K])(using HPKE.Kem[K], Keys[K], RawKeys[K], Agreement[K]): IO[Boolean] =
    for
      root <- AES256GCM.generate().absolve
      keeper <- HMAC(SHA256).generate().absolve
      probe <- root.seal(bytes("unit data"), bytes("aad")).absolve
      record <- Escrow.split(root, keeper, organisation.publicKey).absolve
      share <- Escrow.openShare(record, kufuli.effect.HeldAgreement.local(organisation)).either.absolve
    yield share
      .flatMap(s => Escrow.recover(Escrow)(record, keeper, s, AES256GCM))
      .flatMap(k => SecretKey.open(k)(probe, bytes("aad")))
      .map(same(_, bytes("unit data"))) == Right(true)

  test("an escrow share opened by a holder recovers the root, under an X25519 and under a P-256 organisation key") {
    for
      x25519 <- escrowThroughHolder(KeyType.generate(kufuli.X25519)())
      p256 <- escrowThroughHolder(KeyType.generate(kufuli.P256)())
    yield assertEquals((x25519, p256), (true, true))
  }

  // A back end refuses some of these itself, so the message is kufuli's: the check ran before any back end was reached.
  test("PBKDF2 with no iterations, no length or more than 255 blocks is refused before any derivation, in each tier") {
    val bounds = List((0, 32), (1, 0), (1, 255 * 32 + 1))
    def refused(outcome: Either[Throwable, ?]): Boolean = outcome match
      case Left(e: IllegalArgumentException) => e.getMessage == "requirement failed: PBKDF2 parameters"
      case _                                 => false
    val direct =
      bounds.map((n, length) => refused(scala.util.Try(PBKDF2.direct.derive(PBKDF2)(SHA256, bytes("p"), bytes("salt"), n, length)).toEither))
    bounds
      .traverse((n, length) => PBKDF2.derive(SHA256, bytes("p"), bytes("salt"), n, length).absolve.attempt.map(refused))
      .map(effect => assertEquals((direct, effect), (List(true, true, true), List(true, true, true))))
  }
end EffectTierSuite
