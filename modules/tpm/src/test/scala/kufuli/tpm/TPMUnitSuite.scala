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
package kufuli.tpm

import scala.compiletime.testing.typeCheckErrors
import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

import boilerplate.Bytes
import boilerplate.ErrorTest
import boilerplate.Read
import boilerplate.Slice
import boilerplate.effect.*
import cats.effect.IO
import cats.syntax.apply.*
import cats.syntax.traverse.*

import kufuli.*

@extern private object tpmtest:
  def kufuli_tpm_test_extend(conf: CString, pcr: CUnsignedInt): CUnsignedInt = extern
  def kufuli_tpm_test_arm(times: CInt): Unit = extern
  def kufuli_tpm_test_fired(): CInt = extern

/** kufuli-tpm's holder against swtpm, as `project/scripts/tpm/run.sh` stands it up: this unit's TPM
  * behind a proxy that records its command port (`TPM_TCTI`, `TPM_CAPTURE`), another unit's
  * (`TPM_TCTI_OTHER`), and a decoy simulator on tpm2-tss's default port where the kernel's device
  * is not open to this user (`TPM_DECOY`).
  */
class TPMUnitSuite extends munit.CatsEffectSuite:

  private def required(name: String): String =
    sys.env.getOrElse(name, throw IllegalStateException(s"$name is unset: the TPM unit runs under project/scripts/tpm/run.sh")) // scalafix:ok DisableSyntax.throw; the unit's environment is its setup
  private val tcti = required("TPM_TCTI")
  private val other = required("TPM_TCTI_OTHER")
  private val capturePath = required("TPM_CAPTURE")

  // The root's octets, known so the capture can be searched for them.
  private val octets = Array.tabulate[Byte](32)(i => (i * 37 + 11).toByte)
  private val message = Slice.of("the unit's store".getBytes.nn)
  private val aad = Slice.of("root".getBytes.nn)
  private def selection(indices: Int*): PCRSelection =
    PCRSelection.of(indices*).getOrElse(throw IllegalArgumentException(s"PCRs ${indices.mkString(",")}")) // scalafix:ok DisableSyntax.throw; the cases' literals
  private val pcr16 = selection(16)
  private val root = SecretKey.of(AES256GCM)(Slice.of(octets)).fold(e => throw IllegalStateException(e.toString), identity) // scalafix:ok DisableSyntax.throw; 32 octets are an AES-256 key
  private val box = root.seal(message, aad)
  private val signer = KeyType.generate(P256)()
  private val stranger = KeyType.generate(P256)()

  private def outcome[E <: Throwable, A](io: Eff[E, A])(using ErrorTest[E]): IO[Either[E, A]] = io.either.absolve
  private def contains(hay: Array[Byte], needle: Array[Byte]): Boolean = hay.indexOfSlice(needle.toSeq) >= 0
  private def extend(pcr: Int): IO[Int] = IO.blocking(Zone(tpmtest.kufuli_tpm_test_extend(toCString(tcti), pcr.toUInt).toInt))
  private def sealedUnder(policy: TPMPolicy, at: String): IO[Either[TPMError, Bytes]] = outcome(TPM.open(at).use(_.sealing(policy).seal(root)))
  private def sealedOrFail(policy: TPMPolicy): IO[Bytes] =
    sealedUnder(policy, tcti).flatMap(r => IO.fromEither(r.left.map(e => AssertionError(s"sealing under $policy: $e"))))
  private def unsealed(blob: Slice[Read], at: String): IO[Either[TPMError | AuthFailed.type, SecretKey[AES256GCM]]] =
    outcome(TPM.open(at).use(_.sealing(TPMPolicy.Unbound).unseal(blob, AES256GCM)))
  private def approved(blob: Slice[Read], approval: Approval): IO[Either[TPMError | AuthFailed.type, SecretKey[AES256GCM]]] =
    outcome(TPM.open(tcti).use(_.sealing(TPMPolicy.Unbound, approval).unseal(blob, AES256GCM)))
  private def opens(r: Either[TPMError | AuthFailed.type, SecretKey[AES256GCM]]): Boolean =
    r.exists(k => k.open(box, aad).toOption.map(_.toArray.toList).contains(message.toArray.toList))
  private def refused(r: Either[TPMError | AuthFailed.type, SecretKey[AES256GCM]], arm: TPMError | AuthFailed.type): Boolean = r match
    case Left(e)  => e.equals(arm)
    case Right(_) => false
  private def values(s: PCRSelection): IO[List[Digest[SHA256]]] = outcome(TPM.open(tcti).use(_.values(s))).map(_.getOrElse(Nil))
  private def altered(blob: Bytes, at: Int): Slice[Read] =
    val b = blob.toSlice.toArray
    b(at) = (b(at) ^ 1).toByte
    Slice.of(b)

  test("a root sealed to the TPM unseals to a key that opens what the root sealed") {
    sealedOrFail(TPMPolicy.Unbound).flatMap(blob => unsealed(blob.toSlice, tcti)).map(r => assert(opens(r), s"unsealed: $r"))
  }

  test("another unit's TPM, a changed byte and a cut sealed form are each AuthFailed") {
    sealedOrFail(TPMPolicy.Unbound).flatMap { blob =>
      (unsealed(blob.toSlice, other),
       unsealed(altered(blob, blob.length - 5), tcti),
       unsealed(blob.toSlice.take(blob.length - 1), tcti)
      ).tupled.map { (elsewhere, changed, cut) =>
        assertEquals((refused(elsewhere, AuthFailed), refused(changed, AuthFailed), refused(cut, AuthFailed)), (true, true, true))
      }
    }
  }

  // The storage key's name the form keeps (after its two-octet size and two-octet algorithm), one octet changed: a
  // storage key an interposer returned is refused before any session is salted to it.
  test("a storage key whose name is not the one the root was sealed under is AuthFailed, though the object would load") {
    sealedOrFail(TPMPolicy.Unbound)
      .flatMap(blob => unsealed(altered(blob, 5), tcti))
      .map(r => assert(refused(r, AuthFailed), s"unsealed: $r"))
  }

  test("a root sealed to PCR 16 unseals while it holds, and is StateChanged once a boot step extends it") {
    sealedOrFail(TPMPolicy.PCRs(pcr16)).flatMap { blob =>
      (unsealed(blob.toSlice, tcti), extend(16), unsealed(blob.toSlice, tcti)).tupled.map { (before, rc, after) =>
        assertEquals((opens(before), rc, refused(after, TPMError.StateChanged)), (true, 0, true))
      }
    }
  }

  // PCR 10, which no policy here selects, extended between the policy commands and the unseal, as a runtime measurement.
  test("a PCR another measurement extends between the policy and the unseal is retried, not StateChanged") {
    sealedOrFail(TPMPolicy.PCRs(pcr16)).flatMap { blob =>
      (IO.delay(tpmtest.kufuli_tpm_test_arm(1)) *> unsealed(blob.toSlice, tcti), IO.delay(tpmtest.kufuli_tpm_test_fired())).tupled.map {
        (r, fired) =>
          assertEquals((fired, opens(r)), (1, true))
      }
    }
  }

  test(
    "a root sealed to approved values unseals under its signer's approval; without one, or under another signer's, Unapproved; after an update StateChanged, then unseals under the new state's approval"
  ) {
    sealedOrFail(TPMPolicy.Authorised(pcr16, signer.publicKey, 1)).flatMap { blob =>
      values(pcr16).flatMap { now =>
        val approval = Approval.sign(pcr16, now, 1, signer.privateKey)
        val foreign = Approval.sign(pcr16, now, 1, stranger.privateKey)
        (approved(blob.toSlice, approval),
         unsealed(blob.toSlice, tcti),
         approved(blob.toSlice, foreign),
         extend(16),
         approved(blob.toSlice, approval)
        ).tupled
          .flatMap { (ok, none, wrong, rc, stale) =>
            values(pcr16).flatMap(after => approved(blob.toSlice, Approval.sign(pcr16, after, 1, signer.privateKey))).map { renewed =>
              assertEquals(
                (now.size,
                 opens(ok),
                 refused(none, TPMError.Unapproved),
                 refused(wrong, TPMError.Unapproved),
                 rc,
                 refused(stale, TPMError.StateChanged),
                 opens(renewed)
                ),
                (1, true, true, true, 0, true, true)
              )
            }
          }
      }
    }
  }

  // The offsets are the TCG marshalling's: the storage key's TPM2B_NAME (36), the policy octet (36), TPML_PCR_SELECTION
  // (37-46: its hash 41-42, its mask 44-46), then a PCR form's TPM2B_DIGEST (47-80) or an approved form's epoch (47-50)
  // and signer.
  test(
    "a sealed form's selection (a PCR, or a hash no TPM implements), PCR digest, epoch or signer altered, or its signer swapped for another under either's approval, is AuthFailed, while the form intact unseals"
  ) {
    def unimplemented(blob: Bytes): Slice[Read] =
      val b = blob.toSlice.toArray
      b(41) = 0
      b(42) = 0x99.toByte
      Slice.of(b)
    def swapped(blob: Bytes, from: PublicKey[P256], to: PublicKey[P256]): Slice[Read] =
      val b = blob.toSlice.toArray
      val (f, t) = (from.raw.toSlice.toArray, to.raw.toSlice.toArray)
      val (xi, yi) = (b.indexOfSlice(f.slice(1, 33).toSeq), b.indexOfSlice(f.slice(33, 65).toSeq))
      System.arraycopy(t, 1, b, xi, 32)
      System.arraycopy(t, 33, b, yi, 32)
      Slice.of(b)
    (sealedOrFail(TPMPolicy.PCRs(pcr16)), sealedOrFail(TPMPolicy.Authorised(pcr16, signer.publicKey, 1))).tupled.flatMap {
      (pcrForm, approvedForm) =>
        values(pcr16).flatMap { now =>
          val approval = Approval.sign(pcr16, now, 1, signer.privateKey)
          val strangers = Approval.sign(pcr16, now, 1, stranger.privateKey)
          val signerX = approvedForm.toSlice.toArray.indexOfSlice(signer.publicKey.raw.toSlice.toArray.slice(1, 33).toSeq)
          (
            unsealed(altered(pcrForm, 45), tcti),
            unsealed(unimplemented(pcrForm), tcti),
            unsealed(altered(pcrForm, 60), tcti),
            approved(altered(approvedForm, 45), approval),
            approved(altered(approvedForm, 50), approval),
            approved(altered(approvedForm, signerX), approval),
            approved(swapped(approvedForm, signer.publicKey, stranger.publicKey), approval),
            approved(swapped(approvedForm, signer.publicKey, stranger.publicKey), strangers),
            unsealed(pcrForm.toSlice, tcti)
          ).tupled.map { (sel, hash, digest, approvedSel, epoch, signerByte, signerSwapped, underStranger, intact) =>
            val alterations = List(sel, hash, digest, approvedSel, epoch, signerByte, signerSwapped, underStranger)
            assert(signerX > 0, "the approved form carries its signer's x")
            assertEquals(alterations.map(refused(_, AuthFailed)), List.fill(8)(true))
            assert(opens(intact), s"intact: $intact")
          }
        }
    }
  }

  test("an approval of another epoch or another selection is Unapproved; a root sealed again under epoch 2 refuses epoch 1's approval and unseals under epoch 2's") {
    val pcr16and23 = selection(16, 23)
    (sealedOrFail(TPMPolicy.Authorised(pcr16, signer.publicKey, 1)), sealedOrFail(TPMPolicy.Authorised(pcr16, signer.publicKey, 2))).tupled
      .flatMap { (first, second) =>
        (values(pcr16), values(pcr16and23)).tupled.flatMap { (now, wider) =>
          (
            approved(first.toSlice, Approval.sign(pcr16, now, 2, signer.privateKey)),
            approved(first.toSlice, Approval.sign(pcr16and23, wider, 1, signer.privateKey)),
            approved(second.toSlice, Approval.sign(pcr16, now, 1, signer.privateKey)),
            approved(second.toSlice, Approval.sign(pcr16, now, 2, signer.privateKey))
          ).tupled.map { (laterEpoch, otherSelection, earlierEpoch, sameEpoch) =>
            assertEquals(
              (refused(laterEpoch, TPMError.Unapproved),
               refused(otherSelection, TPMError.Unapproved),
               refused(earlierEpoch, TPMError.Unapproved),
               opens(sameEpoch)
              ),
              (true, true, true, true)
            )
          }
        }
      }
  }

  test("an approval's octets read back to the approval; 109 or 111 octets, or a selection of another bank, are Malformed") {
    values(pcr16).map { now =>
      val a = Approval.sign(pcr16, now, 7, signer.privateKey)
      val wire = a.bytes.toSlice.toArray
      val otherBank = wire.clone
      otherBank(37) = 0x0c
      assertEquals(wire.length, Approval.length)
      assertEquals(Approval.parse(Slice.of(wire)), Right(a))
      assertEquals(
        (Approval.parse(Slice.of(wire.take(109))).isLeft,
         Approval.parse(Slice.of(wire :+ 0.toByte)).isLeft,
         Approval.parse(Slice.of(otherBank)).isLeft
        ),
        (true, true, true)
      )
    }
  }

  test(
    "an approval over a policy of unchecked bytes, or made around prepare, sign and parse, does not compile; its policy is a SHA-256 digest"
  ) {
    val bytesPolicy = typeCheckErrors("""
      def f(sig: kufuli.Signature[kufuli.P256]) = kufuli.tpm.Approval(boilerplate.Bytes(boilerplate.Slice.of(new Array[Byte](31))), sig)
    """)
    val typedConstructor = typeCheckErrors("""
      def f(p: kufuli.Digest[kufuli.SHA256], s: kufuli.tpm.PCRSelection, sig: kufuli.Signature[kufuli.P256]) = kufuli.tpm.Approval(p, s, 0, sig)
    """)
    val control = typeCheckErrors("""
      def f(a: kufuli.tpm.Approval): kufuli.Digest[kufuli.SHA256] = a.policy
    """)
    assert(bytesPolicy.nonEmpty, "a policy of unchecked bytes compiled")
    assert(typedConstructor.exists(_.message.contains("does not take parameters")), typedConstructor.map(_.message).mkString(" | "))
    assertEquals(control.map(_.message), Nil)
  }

  test("the values of twelve PCRs are read whole, one per PCR in index order, past one read's eight") {
    (values(selection((0 until 12)*)), (0 until 12).toList.traverse(i => values(selection(i)))).tupled.map { (all, each) =>
      assertEquals((all.size, all), (12, each.flatten))
    }
  }

  test("a holder used after its TPM is released raises, never reaching the released context") {
    outcome(TPM.open(tcti).use(t => Eff.delay[Nothing, kufuli.effect.Sealing[TPMError]](Right(t.sealing(TPMPolicy.Unbound))))).flatMap {
      case Left(e)       => IO(fail(s"a holder escaping its TPM: $e"))
      case Right(holder) =>
        holder.seal(root).absolve.attempt.map {
          case Left(_: IllegalStateException) => ()
          case other                          => fail(s"after release: $other")
        }
    }
  }

  test("no TPM at the named place is Unavailable; a TCTI no loader knows is Failed, not taken for absent hardware") {
    (
      outcome(TPM.open("swtpm:host=127.0.0.1,port=1").use(_ => Eff.delay[Nothing, Unit](Right(())))),
      outcome(TPM.open("nosuchtcti:conf").use(_ => Eff.delay[Nothing, Unit](Right(()))))
    ).tupled.map { (absent, misnamed) =>
      val failed = misnamed match
        case Left(TPMError.Failed(_)) => true
        case _                        => false
      assertEquals(absent.left.toOption, Some(TPMError.Unavailable))
      assert(failed, s"misnamed: $misnamed")
    }
  }

  // The run script stands the decoy up only where /dev/tpmrm0 is not writable to this user.
  test("TPM.open() names the kernel's device alone: a simulator on the default port is Unavailable, not the TPM") {
    assume(sys.env.contains("TPM_DECOY"), "the kernel's device is open to this user, so no decoy stands")
    outcome(TPM.open().use(_ => Eff.delay[Nothing, Unit](Right(())))).map(r => assertEquals(r.left.toOption, Some(TPMError.Unavailable)))
  }

  // Last: read after every command above has crossed the proxy. An unbound form's object public area follows the
  // storage key's name (2 + 34 octets) and the policy octet; TPM2_Load sends it in clear.
  test("the root's octets never cross the TPM's interface, though the sealed form's public part does") {
    sealedOrFail(TPMPolicy.Unbound).flatMap { blob =>
      unsealed(blob.toSlice, tcti) *>
        IO.blocking(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(capturePath)).nn).map { capture =>
          assert(capture.length > 0, "nothing was captured")
          assert(contains(capture, blob.toSlice.drop(37).take(48).toArray), "the object's public part crossed the interface")
          assert(!contains(capture, octets), "the root's octets crossed the interface")
        }
    }
  }
end TPMUnitSuite
