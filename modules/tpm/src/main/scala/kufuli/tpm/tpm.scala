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

import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

import boilerplate.Bytes
import boilerplate.Read
import boilerplate.Slice
import boilerplate.TypedError
import boilerplate.codec
import boilerplate.effect.Eff
import boilerplate.effect.EffResource

import kufuli.*
import kufuli.effect.Sealing

// The unit's TPM 2.0 as a `Sealing` holder, over tpm2-tss's ESAPI (`kufuli_tpm.c`), on Linux. Windows reaches its TPM
// through the same ESAPI over TBS, so it is an additive platform.

/** What the unit's TPM reports when it cannot seal or unseal, so a program knows what to do next. A
  * sealed form that is not one this TPM's storage key made for its object - another unit's, a
  * storage key an interposer returned, the object altered, or the selection, PCR digest, epoch or
  * signer beside it altered - is `AuthFailed`, as every unseal's is.
  */
enum TPMError(message: String) extends TypedError(message, None):
  /** No TPM this process can reach: none at the place named, its device not open to this process,
    * or it stopped answering.
    */
  case Unavailable extends TPMError("no TPM this process can reach")

  /** The unit's PCRs hold other values than the root was sealed to, or than its approval names: it
    * started in another state. A root sealed to PCR values comes back by another custody (the
    * recovery shares) and is sealed again; one sealed to approved values, by an approval of the new
    * state.
    */
  case StateChanged extends TPMError("the unit's measured state is not one the root is sealed to")

  /** The root is sealed to the values a signer approves, and no approval that signer signed was
    * given.
    */
  case Unapproved extends TPMError("no approval its signer signed was given for this root")

  /** Any other failure, with its return code: tpm2-tss's, its layer in bits 16-23, or kufuli-tpm's
    * own in layer 254, where 0xfe0005 is a PCR read that returned another count of values than it
    * selected. Among tpm2-tss's: an owner hierarchy with an authorisation set (`TPM2_RC_BAD_AUTH`),
    * since kufuli-tpm uses the empty one a Linux unit ships with; and `TPM2_RC_PCR_CHANGED` (0x128)
    * once three unseals in a row each raced a measurement, which a later attempt may pass.
    */
  case Failed(code: Long) extends TPMError(f"the TPM failed: 0x$code%08x")
end TPMError
object TPMError:
  given CanEqual[TPMError, TPMError] = CanEqual.derived
  // tss2_common.h:59-92 (layers, base codes), tss2_tpm2_types.h:281-379 (the TPM's own codes); kufuli_tpm.c's own in
  // layer 254. A format-one code carries the handle, session or parameter it names in bits 6 and 8-11, so it is
  // compared on bits 0-5 and 7.
  private def layer(rc: Int): Int = (rc >>> 16) & 0xff
  private def fmt1(rc: Int, code: Int): Boolean = layer(rc) == 0 && (rc & 0x80) != 0 && (rc & 0xbf) == code
  private[tpm] def of(rc: Int): TPMError =
    // The TCTI: no device, no connection, or the link lost; a TCTI misnamed or misconfigured is Failed, not absent.
    if layer(rc) == 10 && ((rc & 0xffff) == 10 || (rc & 0xffff) == 8) then Unavailable
    else if fmt1(rc, 0x9d) || rc == ((254 << 16) | 4) then StateChanged // POLICY_FAIL; the approval names other values
    else if rc == ((254 << 16) | 2) then Unapproved
    else Failed(rc.toLong & 0xffffffffL)
  // An unseal's refusal: a sealed form that is not one, or does not load under this TPM's storage key, is AuthFailed.
  private[tpm] def unsealing(rc: Int): TPMError | AuthFailed.type =
    if layer(rc) == 9 || rc == ((254 << 16) | 1) || rc == ((254 << 16) | 3) || fmt1(rc, 0x9f) || fmt1(rc, 0xa5) || fmt1(rc, 0x95) then
      AuthFailed
    else of(rc)
end TPMError

/** The PCRs of the SHA-256 bank a policy names. */
opaque type PCRSelection = Int
object PCRSelection:
  /** PCRs by index, 0 to 23 (the PC Client platform's), at least one; `None` otherwise. */
  def of(indices: Int*): Option[PCRSelection] =
    Option.when(indices.nonEmpty && indices.forall(i => i >= 0 && i < 24))(indices.foldLeft(0)((m, i) => m | (1 << i)))
  private[tpm] def adopt(mask: Int): PCRSelection = mask
  extension (p: PCRSelection)
    private[tpm] def mask: Int = p

    /** The indices, in order. */
    def indices: List[Int] = (0 until 24).filter(i => (p & (1 << i)) != 0).toList
  given CanEqual[PCRSelection, PCRSelection] = CanEqual.derived

/** What a root sealed to the TPM is bound to besides the TPM itself. */
enum TPMPolicy derives CanEqual:
  /** The TPM alone: any system started on the unit unseals it, so it is no protection against a
    * stolen unit.
    */
  case Unbound

  /** The current values of these PCRs: a unit started in another state is `StateChanged`. Every
    * change to them - a firmware update for PCRs 0-4, a Secure Boot `db` or `dbx` update for PCR 7 -
    * is one, so a fleet that updates binds to approved values instead.
    */
  case PCRs(selection: PCRSelection)

  /** Values of these PCRs a signer approves (`TPM2_PolicyAuthorize`): the root unseals under any
    * approval `signer` signed for the unit's values in `epoch`, so a sanctioned update needs a new
    * approval, not the recovery shares. The selection and the epoch are the policy's reference, so
    * an approval names both. A root sealed again under a later epoch refuses every approval of an
    * earlier one, an earlier firmware's included; the earlier form still unseals under its own
    * epoch's, so it is discarded before the update reboots.
    */
  case Authorised(selection: PCRSelection, signer: PublicKey[P256], epoch: Int)
end TPMPolicy

/** A signer's approval of a unit state, for roots sealed to approved values: `TPM2_PolicyPCR`'s
  * digest of the state's PCR values, the selection and epoch it is for, and the signer's ECDSA
  * signature (P-256, SHA-256) over the digest and that reference. Made by `prepare` then
  * `complete`, or `sign`; carried with an update as `bytes`, read back by `parse`.
  */
final case class Approval private (policy: Digest[SHA256], selection: PCRSelection, epoch: Int, signature: Signature[P256]) derives CanEqual
object Approval:
  /** What a signer signs, before any key is involved: `input`, then `complete` with the signature,
    * so a key an HSM or a KMS keeps signs as a `PrivateKey` does.
    */
  final class Unsigned private[Approval] (val policy: Digest[SHA256], val selection: PCRSelection, val epoch: Int):
    def input: Slice[Read] = Slice.of(policy.toSlice.toArray ++ reference(selection, epoch))
    def complete(signature: Signature[P256]): Approval = Approval(policy, selection, epoch, signature)

  /** The approval to sign for `values`, the SHA-256 bank's values of `selection`'s PCRs in index
    * order - what `TPM.values(selection)` reads on a unit in that state - in `epoch`. The policy is
    * `TPM2_PolicyPCR`'s (TPM 2.0 Part 3): H(0^32 || TPM_CC_PolicyPCR || TPML_PCR_SELECTION ||
    * H(values)). One value per selected PCR: another count is the caller's error, raised.
    */
  def prepare(selection: PCRSelection, values: List[Digest[SHA256]], epoch: Int)(using Hashing[SHA256]): Unsigned =
    require(values.size == selection.indices.size, "one value per selected PCR")
    val hashed = SHA256.digest(Slice.of(values.flatMap(_.toSlice.toArray).toArray)).toSlice.toArray
    val extended = new Array[Byte](32) ++ Array[Byte](0, 0, 1, 0x7f) ++ selected(selection) ++ hashed
    Unsigned(SHA256.digest(Slice.of(extended)), selection, epoch)

  /** `prepare` then `complete`, the signer a key this program holds. */
  def sign(selection: PCRSelection, values: List[Digest[SHA256]], epoch: Int, signer: PrivateKey[P256])(using
    Hashing[SHA256],
    Signing[P256]): Approval =
    val u = prepare(selection, values, epoch)
    u.complete(PrivateKey.sign(signer)(u.input, Scheme.ECDSA[P256](SHA256)))

  /** The length of an approval's octets: the policy, the selection, the epoch, then r and s. */
  val length: Int = 32 + 10 + 4 + 64
  extension (a: Approval)
    /** The approval as `length` octets, as an update carries it. */
    def bytes: Bytes = Bytes(Slice.of(a.policy.toSlice.toArray ++ reference(a.selection, a.epoch) ++ a.signature.toSlice.toArray))

  /** An approval's octets as `bytes` wrote them; any other length, or a selection that is not one
    * SHA-256 bank of the PC Client platform's 24 PCRs, is `Malformed`.
    */
  def parse(octets: Slice[Read]): Either[codec.Malformed, Approval] =
    if octets.length != length then Left(codec.Malformed(s"an approval is $length octets"))
    else
      val o = octets.toArray
      val header = o.slice(32, 39).toList.map(_.toInt)
      val mask = (o(39) & 0xff) | ((o(40) & 0xff) << 8) | ((o(41) & 0xff) << 16)
      for
        policy <- Digest.parse(SHA256)(Slice.of(o.slice(0, 32)))
        selection <- Option
                       .when(header == List(0, 0, 0, 1, 0, 0x0b, 3) && mask != 0)(PCRSelection.adopt(mask))
                       .toRight(codec.Malformed("not one SHA-256 bank of 24 PCRs"))
        signature <- Signature.parse(P256)(Slice.of(o.slice(46, 110)))
      yield Approval(policy, selection, java.nio.ByteBuffer.wrap(o, 42, 4).getInt, signature)

  // `TPML_PCR_SELECTION` for one SHA-256 bank of 24 PCRs, as the TCG marshals it (10 octets).
  private[tpm] def selected(selection: PCRSelection): Array[Byte] =
    Array[Byte](0, 0, 0, 1, 0, 0x0b, 3) ++ Array.tabulate[Byte](3)(b => (selection.mask >>> (8 * b)).toByte)
  // The policy's reference (`policyRef`): the selection, then the epoch big-endian.
  private[tpm] def reference(selection: PCRSelection, epoch: Int): Array[Byte] =
    selected(selection) ++ java.nio.ByteBuffer.allocate(4).putInt(epoch).array.nn
end Approval

@extern private[tpm] object esapi:
  def kufuli_tpm_open(conf: CString, out: Ptr[Ptr[Byte]]): CUnsignedInt = extern
  def kufuli_tpm_close(t: Ptr[Byte]): Unit = extern
  def kufuli_tpm_seal(
    t: Ptr[Byte],
    kind: CUnsignedChar,
    mask: CUnsignedInt,
    pcrDigest: Ptr[Byte],
    epoch: CUnsignedInt,
    signer: Ptr[Byte],
    data: Ptr[Byte],
    len: CSize,
    out: Ptr[Byte],
    cap: CSize,
    written: Ptr[CSize]): CUnsignedInt = extern
  def kufuli_tpm_unseal(
    t: Ptr[Byte],
    blob: Ptr[Byte],
    len: CSize,
    approval: Ptr[Byte],
    approved: CInt,
    out: Ptr[Byte],
    cap: CSize,
    written: Ptr[CSize]): CUnsignedInt = extern
  def kufuli_tpm_read(t: Ptr[Byte], mask: CUnsignedInt, out: Ptr[Byte], cap: CSize, written: Ptr[CSize]): CUnsignedInt = extern
end esapi

/** The unit's TPM, reached through tpm2-tss. Its commands run one at a time, on the blocking pool;
  * a holder used after the resource is released raises, as a key used after `destroy` does.
  */
final class TPM private (context: Ptr[Byte]):
  private var closed = false // scalafix:ok DisableSyntax.var; set once by close, read under the same lock as every call
  private def call[A](f: Ptr[Byte] => A): A = synchronized {
    if closed then throw IllegalStateException("the TPM resource is released") // scalafix:ok DisableSyntax.throw; a programmer error, as use after destroy
    f(context)
  }
  private[tpm] def close(): Unit = synchronized {
    if !closed then
      closed = true
      esapi.kufuli_tpm_close(context)
  }

  /** A holder sealing roots under `policy`; it unseals any form this TPM sealed, under the policy
    * the form carries.
    */
  def sealing(policy: TPMPolicy): Sealing[TPMError] = holder(policy, None)

  /** The same, with an approval for forms sealed to approved values: the one their signer signed
    * for this state.
    */
  def sealing(policy: TPMPolicy, approval: Approval): Sealing[TPMError] = holder(policy, Some(approval))

  /** The values of `selection`'s PCRs now, in index order: what a signer approves for this unit's
    * state.
    */
  def values(selection: PCRSelection): Eff[TPMError, List[Digest[SHA256]]] =
    Eff.blocking(call { ctx =>
      val out = new Array[Byte](32 * 24)
      val written = stackalloc[CSize](1)
      val rc = esapi.kufuli_tpm_read(ctx, selection.mask.toUInt, out.at(0), out.length.toCSize, written).toInt
      if rc != 0 then Left(TPMError.of(rc)) else TPM.digests(out.take((!written).toInt), selection)
    })

  private def holder(policy: TPMPolicy, approval: Option[Approval]): Sealing[TPMError] = new Sealing[TPMError]:
    def seal[A <: AeadAlgorithm](root: SecretKey[A]): Eff[TPMError, Bytes] =
      val (kind, mask, epoch, signer) = policy match
        case TPMPolicy.Unbound                           => (0, 0, 0, new Array[Byte](64))
        case TPMPolicy.PCRs(selection)                   => (1, selection.mask, 0, new Array[Byte](64))
        case TPMPolicy.Authorised(selection, key, epoch) => (2, selection.mask, epoch, key.raw.toSlice.toArray.drop(1))
      Eff.blocking(call { ctx =>
        // A form sealed to PCR values keeps their digest, the one its object's policy commits to, so an unseal tells an
        // altered form from a unit in another state.
        val pcrDigest: Either[TPMError, Array[Byte]] =
          if kind != 1 then Right(new Array[Byte](32))
          else
            val now = new Array[Byte](32 * 24)
            val read = stackalloc[CSize](1)
            val rc = esapi.kufuli_tpm_read(ctx, mask.toUInt, now.at(0), now.length.toCSize, read).toInt
            if rc != 0 then Left(TPMError.of(rc)) else Right(SHA256.digest(Slice.of(now.take((!read).toInt))).toSlice.toArray)
        pcrDigest.flatMap { digest =>
          val out = new Array[Byte](1024)
          val written = stackalloc[CSize](1)
          val rc = root
            .use(h =>
              awslc.keyed(h)((k, n) =>
                esapi.kufuli_tpm_seal(ctx,
                                      kind.toUByte,
                                      mask.toUInt,
                                      digest.at(0),
                                      epoch.toUInt,
                                      signer.at(0),
                                      k,
                                      n,
                                      out.at(0),
                                      out.length.toCSize,
                                      written
                )
              )
            )
            .toInt
          if rc == 0 then Right(Bytes(Slice.of(out).take((!written).toInt))) else Left(TPMError.of(rc))
        }
      })
    end seal
    def unseal[A <: AeadAlgorithm](sealedRoot: Slice[Read], as: AeadSpec[A]): Eff[TPMError | AuthFailed.type, SecretKey[A]] =
      // The approval as the C layer reads it, 142 octets by the approval's types: the policy, the digest the signer
      // signed (SHA-256 of the policy and the reference), r and s, then the reference.
      val octets = approval.fold(new Array[Byte](142)) { a =>
        val ref = Approval.reference(a.selection, a.epoch)
        a.policy.toSlice.toArray ++ SHA256
          .digest(Slice.of(a.policy.toSlice.toArray ++ ref))
          .toSlice
          .toArray ++ a.signature.toSlice.toArray ++ ref
      }
      Eff.blocking(call { ctx =>
        val out = new Array[Byte](128)
        val written = stackalloc[CSize](1)
        val rc = esapi
          .kufuli_tpm_unseal(ctx,
                             awslc.ptr(sealedRoot),
                             sealedRoot.length.toCSize,
                             octets.at(0),
                             if approval.isDefined then 1 else 0,
                             out.at(0),
                             out.length.toCSize,
                             written
          )
          .toInt
        try
          if rc != 0 then Left(TPMError.unsealing(rc))
          else SecretKey.of(SecretKey)(as)(Slice.of(out).take((!written).toInt)).left.map(_ => AuthFailed)
        finally java.util.Arrays.fill(out, 0.toByte)
      })
    end unseal
end TPM

object TPM:
  // The values a read returned, one per selected PCR; another count is the TPM's failure, typed.
  private[tpm] def digests(octets: Array[Byte], selection: PCRSelection): Either[TPMError, List[Digest[SHA256]]] =
    val ds = octets.grouped(32).toList.flatMap(d => Digest.parse(SHA256)(Slice.of(d)).toOption)
    Either.cond(octets.length % 32 == 0 && ds.size == selection.indices.size, ds, TPMError.Failed(0xfe0005L))

  /** The unit's TPM through the kernel's resource manager (`/dev/tpmrm0`), and nothing else: a TPM
    * simulator or a resource manager daemon is reached only where it is named, so a process
    * listening where a simulator would is never taken for the unit's TPM.
    */
  def open(): EffResource[TPMError, TPM] = opened("device:/dev/tpmrm0")

  /** The TPM a TCTI configuration names, in tpm2-tss's loader's form: `device:/dev/tpmrm0`,
    * `swtpm:host=...,port=...`.
    */
  def open(tcti: String): EffResource[TPMError, TPM] = opened(tcti)
  private def opened(tcti: String): EffResource[TPMError, TPM] =
    EffResource.make(Eff.blocking(Zone {
      val out = alloc[Ptr[Byte]](1)
      val rc = esapi.kufuli_tpm_open(toCString(tcti), out).toInt
      if rc == 0 then Right(new TPM(!out)) else Left(TPMError.of(rc))
    }))(t => Eff.suspendBlocking(t.close()))
end TPM
