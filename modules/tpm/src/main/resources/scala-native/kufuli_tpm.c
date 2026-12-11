/* kufuli-tpm's C layer over tpm2-tss's ESAPI: a root sealed to the unit's TPM - alone, to the current values of chosen
 * PCRs (SHA-256 bank), or to PCR values a signer approves (TPM2_PolicyAuthorize under a P-256 key) - and unsealed again.
 *
 * Every command that carries the root does so under a session salted by the storage key, with parameter encryption
 * both ways (TPMA_SESSION_DECRYPT for TPM2_Create's sensitive input, TPMA_SESSION_ENCRYPT for TPM2_Unseal's output).
 * The storage key's name is kept in the sealed form and checked before any session is salted to it, so a key an
 * interposer returns on the bus after provisioning is refused.
 *
 * The sealed form, in the TCG's marshalling: the storage key's TPM2B_NAME; a byte for the policy (0 the TPM alone, 1 the
 * PCRs, 2 approved PCR values); for 1 and 2 the TPML_PCR_SELECTION; for 1 the TPM2B_DIGEST of the PCR values sealed to;
 * for 2 the epoch (UINT32) and the signer's TPM2B_PUBLIC; then the object's TPM2B_PUBLIC and TPM2B_PRIVATE.
 *
 * Only the object is the TPM's to authenticate (TPM2_Load checks the private part against the public one, its policy
 * included). The rest of the form is bound to it by that policy: at unseal the policy the form describes is computed
 * again in a trial session and compared with the loaded object's before any policy runs, so an altered selection, PCR
 * digest, epoch, signer or policy byte is a form that is not this object's, never another unit state.
 *
 * Each function returns a TSS2_RC; 0 is success; kufuli's own refusals are in layer 254.
 */
#define _DEFAULT_SOURCE /* glibc's explicit_bzero: a wipe the compiler keeps (Windows' is SecureZeroMemory, with its port) */
#include <stdlib.h>
#include <string.h>
#include "tss2/tss2_esys.h"
#include "tss2/tss2_mu.h"
#include "tss2/tss2_tctildr.h"

#define KUFULI_TPM_RC_LAYER TSS2_RC_LAYER(254)
#define KUFULI_TPM_RC_NOT_THIS_KEY (KUFULI_TPM_RC_LAYER | 1u) /* the storage key is not the one sealed under */
#define KUFULI_TPM_RC_UNAPPROVED (KUFULI_TPM_RC_LAYER | 2u)   /* no approval, or one its signer did not sign */
#define KUFULI_TPM_RC_FORM (KUFULI_TPM_RC_LAYER | 3u)         /* not a sealed form */
#define KUFULI_TPM_RC_STATE (KUFULI_TPM_RC_LAYER | 4u)        /* the PCRs are not the values the approval names */
/* 5 is kufuli-tpm's Scala's: a PCR read returned another count of values than it selected (TPM.digests). */
#define KUFULI_TPM_RETRIES 3

#ifdef KUFULI_TPM_TEST
/* The TPM unit's seam between the policy commands and TPM2_Unseal, compiled only into its own build. */
extern void kufuli_tpm_test_between(ESYS_CONTEXT *esys);
#endif

typedef struct kufuli_tpm { ESYS_CONTEXT *esys; TSS2_TCTI_CONTEXT *tcti; } kufuli_tpm;

/* The storage key, made again from the owner hierarchy's seed at each use (no persistent handle): ECC P-256, AES-128-CFB,
 * the attributes of tpm2-tss's FAPI profile P_ECCP256SHA256 ("system,restricted,decrypt") plus noDA. The owner
 * hierarchy's authorisation is empty, as a Linux unit ships it. */
static const TPM2B_PUBLIC srk_template = { .size = 0, .publicArea = {
    .type = TPM2_ALG_ECC, .nameAlg = TPM2_ALG_SHA256,
    .objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN |
                        TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_NODA | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT,
    .authPolicy = { .size = 0 },
    .parameters.eccDetail = {
        .symmetric = { .algorithm = TPM2_ALG_AES, .keyBits.aes = 128, .mode.aes = TPM2_ALG_CFB },
        .scheme = { .scheme = TPM2_ALG_NULL }, .curveID = TPM2_ECC_NIST_P256, .kdf = { .scheme = TPM2_ALG_NULL } },
    .unique.ecc = { .x = { .size = 0 }, .y = { .size = 0 } } } };

uint32_t kufuli_tpm_open(const char *conf, kufuli_tpm **out) {
    kufuli_tpm *t = calloc(1, sizeof *t);
    if (t == NULL) return TSS2_ESYS_RC_MEMORY;
    TSS2_RC rc = Tss2_TctiLdr_Initialize(conf, &t->tcti);
    if (rc == TSS2_RC_SUCCESS) rc = Esys_Initialize(&t->esys, t->tcti, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        if (t->tcti != NULL) Tss2_TctiLdr_Finalize(&t->tcti);
        free(t);
        return rc;
    }
    *out = t;
    return TSS2_RC_SUCCESS;
}

void kufuli_tpm_close(kufuli_tpm *t) {
    Esys_Finalize(&t->esys);
    Tss2_TctiLdr_Finalize(&t->tcti);
    free(t);
}

static void selection(uint32_t mask, TPML_PCR_SELECTION *s) {
    memset(s, 0, sizeof *s);
    s->count = 1;
    s->pcrSelections[0].hash = TPM2_ALG_SHA256;
    s->pcrSelections[0].sizeofSelect = 3;
    for (int i = 0; i < 24; i++)
        if (mask & (1u << i)) s->pcrSelections[0].pcrSelect[i / 8] |= (uint8_t)(1u << (i % 8));
}

static TSS2_RC primary(kufuli_tpm *t, ESYS_TR *srk, TPM2B_NAME **name) {
    TPM2B_SENSITIVE_CREATE in = { 0 };
    TPM2B_DATA outside = { 0 };
    TPML_PCR_SELECTION creation = { 0 };
    TSS2_RC rc = Esys_CreatePrimary(t->esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &in,
                                    &srk_template, &outside, &creation, srk, NULL, NULL, NULL, NULL);
    if (rc == TSS2_RC_SUCCESS) rc = Esys_TR_GetName(t->esys, *srk, name);
    return rc;
}

/* A session salted by the storage key: its key is the TPM's and kufuli's alone, so what it encrypts is hidden from the
 * bus. A trial session computes a policy digest and carries nothing. */
static TSS2_RC session(kufuli_tpm *t, ESYS_TR salt, TPM2_SE type, ESYS_TR *s) {
    TPMT_SYM_DEF aes = { .algorithm = TPM2_ALG_AES, .keyBits.aes = 128, .mode.aes = TPM2_ALG_CFB };
    TPMT_SYM_DEF none = { .algorithm = TPM2_ALG_NULL };
    TSS2_RC rc = Esys_StartAuthSession(t->esys, salt, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, NULL,
                                       type, type == TPM2_SE_TRIAL ? &none : &aes, TPM2_ALG_SHA256, s);
    if (rc != TSS2_RC_SUCCESS || type == TPM2_SE_TRIAL) return rc;
    return Esys_TRSess_SetAttributes(t->esys, *s, TPMA_SESSION_DECRYPT | TPMA_SESSION_ENCRYPT | TPMA_SESSION_CONTINUESESSION, 0xff);
}

/* A signer's P-256 public key (x then y), loaded as an external object to verify approvals with. It is loaded under the
 * owner hierarchy: TPM2_VerifySignature gives a key in the null hierarchy a NULL ticket, which TPM2_PolicyAuthorize
 * refuses. */
static void signer_public(const uint8_t *xy, TPM2B_PUBLIC *p) {
    memset(p, 0, sizeof *p);
    p->publicArea.type = TPM2_ALG_ECC;
    p->publicArea.nameAlg = TPM2_ALG_SHA256;
    p->publicArea.objectAttributes = TPMA_OBJECT_SIGN_ENCRYPT | TPMA_OBJECT_USERWITHAUTH;
    p->publicArea.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_NULL;
    p->publicArea.parameters.eccDetail.scheme.scheme = TPM2_ALG_ECDSA;
    p->publicArea.parameters.eccDetail.scheme.details.ecdsa.hashAlg = TPM2_ALG_SHA256;
    p->publicArea.parameters.eccDetail.curveID = TPM2_ECC_NIST_P256;
    p->publicArea.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
    p->publicArea.unique.ecc.x.size = 32;
    memcpy(p->publicArea.unique.ecc.x.buffer, xy, 32);
    p->publicArea.unique.ecc.y.size = 32;
    memcpy(p->publicArea.unique.ecc.y.buffer, xy + 32, 32);
}

static void flush(kufuli_tpm *t, ESYS_TR h) {
    if (h != ESYS_TR_NONE) (void)Esys_FlushContext(t->esys, h);
}

/* An approved form's reference (TPM2_PolicyAuthorize's policyRef): the selection, then the epoch, 14 octets. A
 * signer's approval names it, so an approval of one selection or epoch is no approval of another. */
static TSS2_RC reference(const TPML_PCR_SELECTION *pcrs, uint32_t epoch, TPM2B_NONCE *ref) {
    size_t offset = 0;
    TSS2_RC rc = Tss2_MU_TPML_PCR_SELECTION_Marshal(pcrs, ref->buffer, sizeof ref->buffer, &offset);
    if (rc == TSS2_RC_SUCCESS) rc = Tss2_MU_UINT32_Marshal(epoch, ref->buffer, sizeof ref->buffer, &offset);
    if (rc == TSS2_RC_SUCCESS) ref->size = (UINT16)offset;
    return rc;
}

/* An object's name, computed from its public area as the TPM computes it - nameAlg, then the SHA-256 of the marshalled
 * TPMT_PUBLIC - without loading it, so a form's signer is checked before the TPM is asked to load it. */
static TSS2_RC name_of(kufuli_tpm *t, const TPM2B_PUBLIC *p, TPM2B_NAME *name) {
    TPM2B_MAX_BUFFER marshalled = { 0 };
    size_t offset = 0;
    TPM2B_DIGEST *hashed = NULL;
    TPMT_TK_HASHCHECK *validation = NULL;
    TSS2_RC rc = Tss2_MU_TPMT_PUBLIC_Marshal(&p->publicArea, marshalled.buffer, sizeof marshalled.buffer, &offset);
    if (rc == TSS2_RC_SUCCESS) {
        marshalled.size = (UINT16)offset;
        rc = Esys_Hash(t->esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &marshalled, TPM2_ALG_SHA256, ESYS_TR_RH_NULL, &hashed, &validation);
    }
    if (rc == TSS2_RC_SUCCESS) {
        name->size = (UINT16)(2 + hashed->size);
        name->name[0] = (uint8_t)(TPM2_ALG_SHA256 >> 8);
        name->name[1] = (uint8_t)(TPM2_ALG_SHA256 & 0xff);
        memcpy(name->name + 2, hashed->buffer, hashed->size);
    }
    Esys_Free(hashed);
    Esys_Free(validation);
    return rc;
}

/* The policy an object of `kind` is sealed under, computed in a trial session: kind 1 from the selection and the PCR
 * digest, kind 2 from the signer's name and the reference. The seal sets it; the unseal compares it. */
static TSS2_RC policy_of(kufuli_tpm *t, uint8_t kind, const TPML_PCR_SELECTION *pcrs, const TPM2B_DIGEST *pcrDigest,
                         const TPM2B_NAME *signerName, const TPM2B_NONCE *ref, TPM2B_DIGEST **digest) {
    ESYS_TR trial = ESYS_TR_NONE;
    TSS2_RC rc = session(t, ESYS_TR_NONE, TPM2_SE_TRIAL, &trial);
    if (rc == TSS2_RC_SUCCESS && kind == 1)
        rc = Esys_PolicyPCR(t->esys, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, pcrDigest, pcrs);
    if (rc == TSS2_RC_SUCCESS && kind == 2) {
        TPM2B_DIGEST approved = { 0 };
        TPMT_TK_VERIFIED none = { .tag = TPM2_ST_VERIFIED, .hierarchy = TPM2_RH_NULL, .digest = { .size = 0 } };
        rc = Esys_PolicyAuthorize(t->esys, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &approved, ref, signerName, &none);
    }
    if (rc == TSS2_RC_SUCCESS) rc = Esys_PolicyGetDigest(t->esys, trial, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, digest);
    flush(t, trial);
    return rc;
}

/* `kind`: 0 the TPM alone, 1 the PCRs `mask` names at the values whose digest is `pcr_digest` (32 octets), 2 PCR values
 * the P-256 key `signer` (x then y) approves in `epoch`. */
uint32_t kufuli_tpm_seal(kufuli_tpm *t, uint8_t kind, uint32_t mask, const uint8_t *pcr_digest, uint32_t epoch,
                         const uint8_t *signer, const uint8_t *data, size_t len, uint8_t *out, size_t cap, size_t *written) {
    TPM2B_SENSITIVE_CREATE in = { 0 };
    if (len > sizeof in.sensitive.data.buffer || kind > 2) return TSS2_ESYS_RC_BAD_VALUE;
    TPM2B_PUBLIC object = { .size = 0, .publicArea = {
        .type = TPM2_ALG_KEYEDHASH, .nameAlg = TPM2_ALG_SHA256,
        .objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_NODA |
                            (kind == 0 ? TPMA_OBJECT_USERWITHAUTH : 0),
        .parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL } };
    TPM2B_DATA outside = { 0 };
    TPML_PCR_SELECTION creation = { 0 };
    TPML_PCR_SELECTION pcrs;
    TPM2B_PUBLIC signerPublic;
    TPM2B_DIGEST pcrDigest = { .size = 32 };
    TPM2B_NONCE ref = { 0 };
    ESYS_TR srk = ESYS_TR_NONE, s = ESYS_TR_NONE, signerHandle = ESYS_TR_NONE;
    TPM2B_NAME *srkName = NULL, *signerName = NULL;
    TPM2B_DIGEST *digest = NULL;
    TPM2B_PRIVATE *priv = NULL;
    TPM2B_PUBLIC *pub = NULL;
    selection(mask, &pcrs);
    memcpy(pcrDigest.buffer, pcr_digest, 32);
    if (kind == 2) signer_public(signer, &signerPublic);
    TSS2_RC rc = primary(t, &srk, &srkName);
    if (rc == TSS2_RC_SUCCESS && kind == 2) {
        rc = Esys_LoadExternal(t->esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, NULL, &signerPublic, ESYS_TR_RH_OWNER, &signerHandle);
        if (rc == TSS2_RC_SUCCESS) rc = Esys_TR_GetName(t->esys, signerHandle, &signerName);
        if (rc == TSS2_RC_SUCCESS) rc = reference(&pcrs, epoch, &ref);
    }
    if (rc == TSS2_RC_SUCCESS && kind != 0) rc = policy_of(t, kind, &pcrs, &pcrDigest, signerName, &ref, &digest);
    if (rc == TSS2_RC_SUCCESS && kind != 0) object.publicArea.authPolicy = *digest;
    if (rc == TSS2_RC_SUCCESS) rc = session(t, srk, TPM2_SE_HMAC, &s);
    if (rc == TSS2_RC_SUCCESS) {
        in.sensitive.data.size = (UINT16)len;
        memcpy(in.sensitive.data.buffer, data, len);
        rc = Esys_Create(t->esys, srk, s, ESYS_TR_NONE, ESYS_TR_NONE, &in, &object, &outside, &creation, &priv, &pub,
                         NULL, NULL, NULL);
        explicit_bzero(&in, sizeof in);
    }
    size_t offset = 0;
    if (rc == TSS2_RC_SUCCESS) rc = Tss2_MU_TPM2B_NAME_Marshal(srkName, out, cap, &offset);
    if (rc == TSS2_RC_SUCCESS) rc = Tss2_MU_UINT8_Marshal(kind, out, cap, &offset);
    if (rc == TSS2_RC_SUCCESS && kind != 0) rc = Tss2_MU_TPML_PCR_SELECTION_Marshal(&pcrs, out, cap, &offset);
    if (rc == TSS2_RC_SUCCESS && kind == 1) rc = Tss2_MU_TPM2B_DIGEST_Marshal(&pcrDigest, out, cap, &offset);
    if (rc == TSS2_RC_SUCCESS && kind == 2) rc = Tss2_MU_UINT32_Marshal(epoch, out, cap, &offset);
    if (rc == TSS2_RC_SUCCESS && kind == 2) rc = Tss2_MU_TPM2B_PUBLIC_Marshal(&signerPublic, out, cap, &offset);
    if (rc == TSS2_RC_SUCCESS) rc = Tss2_MU_TPM2B_PUBLIC_Marshal(pub, out, cap, &offset);
    if (rc == TSS2_RC_SUCCESS) rc = Tss2_MU_TPM2B_PRIVATE_Marshal(priv, out, cap, &offset);
    if (rc == TSS2_RC_SUCCESS) *written = offset;
    Esys_Free(srkName);
    Esys_Free(signerName);
    Esys_Free(digest);
    Esys_Free(priv);
    Esys_Free(pub);
    flush(t, s);
    flush(t, signerHandle);
    flush(t, srk);
    return rc;
}

/* `approval`, for a form sealed to approved values, 142 octets: the approved policy digest, the digest the signer
 * signed (SHA-256 of the policy and the reference), the signature's r and s, 32 octets each, then the reference the
 * approval names (14); read only where `approved` is nonzero. */
uint32_t kufuli_tpm_unseal(kufuli_tpm *t, const uint8_t *blob, size_t len, const uint8_t *approval_octets, int approved_given,
                           uint8_t *out, size_t cap, size_t *written) {
    const uint8_t *approval = approved_given ? approval_octets : NULL;
    TPM2B_NAME sealedUnder = { 0 };
    uint8_t kind = 0;
    TPML_PCR_SELECTION pcrs = { 0 };
    TPM2B_DIGEST pcrDigest = { 0 };
    UINT32 epoch = 0;
    TPM2B_NONCE ref = { 0 };
    TPM2B_PUBLIC signerPublic = { 0 }, pub = { 0 };
    TPM2B_PRIVATE priv = { 0 };
    size_t offset = 0;
    TSS2_RC rc = Tss2_MU_TPM2B_NAME_Unmarshal(blob, len, &offset, &sealedUnder);
    if (rc == TSS2_RC_SUCCESS) rc = Tss2_MU_UINT8_Unmarshal(blob, len, &offset, &kind);
    if (rc == TSS2_RC_SUCCESS && kind > 2) rc = KUFULI_TPM_RC_FORM;
    if (rc == TSS2_RC_SUCCESS && kind != 0) rc = Tss2_MU_TPML_PCR_SELECTION_Unmarshal(blob, len, &offset, &pcrs);
    /* The selection kufuli writes - one SHA-256 bank of the PC Client platform's 24 PCRs - or a form altered, refused
     * before the TPM reads it, so a hash it does not implement is this refusal and not its own. */
    if (rc == TSS2_RC_SUCCESS && kind != 0 && (pcrs.count != 1 || pcrs.pcrSelections[0].hash != TPM2_ALG_SHA256 ||
                                               pcrs.pcrSelections[0].sizeofSelect != 3))
        rc = KUFULI_TPM_RC_FORM;
    if (rc == TSS2_RC_SUCCESS && kind == 1) rc = Tss2_MU_TPM2B_DIGEST_Unmarshal(blob, len, &offset, &pcrDigest);
    if (rc == TSS2_RC_SUCCESS && kind == 2) rc = Tss2_MU_UINT32_Unmarshal(blob, len, &offset, &epoch);
    if (rc == TSS2_RC_SUCCESS && kind == 2) rc = Tss2_MU_TPM2B_PUBLIC_Unmarshal(blob, len, &offset, &signerPublic);
    if (rc == TSS2_RC_SUCCESS) rc = Tss2_MU_TPM2B_PUBLIC_Unmarshal(blob, len, &offset, &pub);
    if (rc == TSS2_RC_SUCCESS) rc = Tss2_MU_TPM2B_PRIVATE_Unmarshal(blob, len, &offset, &priv);
    if (rc == TSS2_RC_SUCCESS && offset != len) rc = KUFULI_TPM_RC_FORM;
    if (rc != TSS2_RC_SUCCESS) return rc;
    if (kind == 2 && approval == NULL) return KUFULI_TPM_RC_UNAPPROVED;
    ESYS_TR srk = ESYS_TR_NONE, object = ESYS_TR_NONE, s = ESYS_TR_NONE, signerHandle = ESYS_TR_NONE;
    TPM2B_NAME *srkName = NULL, *signerName = NULL;
    TPMT_TK_VERIFIED *ticket = NULL;
    TPM2B_DIGEST *expected = NULL;
    TPM2B_SENSITIVE_DATA *data = NULL;
    rc = primary(t, &srk, &srkName);
    /* The storage key the TPM made now is the one sealed under, or no session is salted to it. */
    if (rc == TSS2_RC_SUCCESS && (srkName->size != sealedUnder.size || memcmp(srkName->name, sealedUnder.name, sealedUnder.size) != 0))
        rc = KUFULI_TPM_RC_NOT_THIS_KEY;
    if (rc == TSS2_RC_SUCCESS) rc = Esys_Load(t->esys, srk, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &priv, &pub, &object);
    TPM2B_NAME formSigner = { 0 };
    if (rc == TSS2_RC_SUCCESS && kind == 2) rc = name_of(t, &signerPublic, &formSigner);
    if (rc == TSS2_RC_SUCCESS && kind == 2) rc = reference(&pcrs, epoch, &ref);
    /* The form is the loaded object's: the policy it describes is the one the TPM authenticated with the object. Checked
     * before the signer is loaded, so a signer altered into no point at all is this refusal too. */
    if (rc == TSS2_RC_SUCCESS && kind == 0 && pub.publicArea.authPolicy.size != 0) rc = KUFULI_TPM_RC_FORM;
    if (rc == TSS2_RC_SUCCESS && kind != 0) {
        rc = policy_of(t, kind, &pcrs, &pcrDigest, &formSigner, &ref, &expected);
        if (rc == TSS2_RC_SUCCESS && (expected->size != pub.publicArea.authPolicy.size ||
                                      memcmp(expected->buffer, pub.publicArea.authPolicy.buffer, expected->size) != 0))
            rc = KUFULI_TPM_RC_FORM;
    }
    if (rc == TSS2_RC_SUCCESS && kind == 2) {
        rc = Esys_LoadExternal(t->esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, NULL, &signerPublic, ESYS_TR_RH_OWNER, &signerHandle);
        if (rc == TSS2_RC_SUCCESS) rc = Esys_TR_GetName(t->esys, signerHandle, &signerName);
    }
    /* An approval names its selection and epoch: one of another is no approval of this form's. */
    if (rc == TSS2_RC_SUCCESS && kind == 2 && (ref.size != 14 || memcmp(approval + 128, ref.buffer, 14) != 0))
        rc = KUFULI_TPM_RC_UNAPPROVED;
    TPM2B_DIGEST approved = { 0 };
    if (rc == TSS2_RC_SUCCESS && kind == 2) {
        approved.size = 32;
        memcpy(approved.buffer, approval, 32);
        TPM2B_DIGEST signedDigest = { .size = 32 };
        memcpy(signedDigest.buffer, approval + 32, 32);
        TPMT_SIGNATURE signature = { .sigAlg = TPM2_ALG_ECDSA };
        signature.signature.ecdsa.hash = TPM2_ALG_SHA256;
        signature.signature.ecdsa.signatureR.size = 32;
        memcpy(signature.signature.ecdsa.signatureR.buffer, approval + 64, 32);
        signature.signature.ecdsa.signatureS.size = 32;
        memcpy(signature.signature.ecdsa.signatureS.buffer, approval + 96, 32);
        {
            rc = Esys_VerifySignature(t->esys, signerHandle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &signedDigest, &signature, &ticket);
            if (rc != TSS2_RC_SUCCESS && (rc & 0x80) != 0) rc = KUFULI_TPM_RC_UNAPPROVED; /* SIGNATURE, or a malformed one */
        }
    }
    /* A PCR any measurement extends between the policy commands and TPM2_Unseal is PCR_CHANGED: the unit's state
     * moved under the session, not away from the sealed one. The policy is run again, a bounded number of times. */
    for (int attempt = 0; rc == TSS2_RC_SUCCESS; attempt++) {
        rc = session(t, srk, kind == 0 ? TPM2_SE_HMAC : TPM2_SE_POLICY, &s);
        if (rc == TSS2_RC_SUCCESS && kind != 0) {
            TPM2B_DIGEST current = { 0 };
            rc = Esys_PolicyPCR(t->esys, s, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &current, &pcrs);
        }
        if (rc == TSS2_RC_SUCCESS && kind == 2) {
            rc = Esys_PolicyAuthorize(t->esys, s, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &approved, &ref, signerName, ticket);
            if (rc != TSS2_RC_SUCCESS && (rc & 0xbf) == TPM2_RC_VALUE) rc = KUFULI_TPM_RC_STATE;
        }
#ifdef KUFULI_TPM_TEST
        if (rc == TSS2_RC_SUCCESS) kufuli_tpm_test_between(t->esys);
#endif
        if (rc == TSS2_RC_SUCCESS) rc = Esys_Unseal(t->esys, object, s, ESYS_TR_NONE, ESYS_TR_NONE, &data);
        if (rc == TPM2_RC_PCR_CHANGED && attempt + 1 < KUFULI_TPM_RETRIES) {
            flush(t, s);
            s = ESYS_TR_NONE;
            rc = TSS2_RC_SUCCESS;
            continue;
        }
        break;
    }
    if (rc == TSS2_RC_SUCCESS && data->size > cap) rc = TSS2_ESYS_RC_INSUFFICIENT_BUFFER;
    if (rc == TSS2_RC_SUCCESS) {
        memcpy(out, data->buffer, data->size);
        *written = data->size;
    }
    if (data != NULL) {
        explicit_bzero(data, sizeof *data);
        Esys_Free(data);
    }
    Esys_Free(srkName);
    Esys_Free(signerName);
    Esys_Free(ticket);
    Esys_Free(expected);
    flush(t, s);
    flush(t, object);
    flush(t, signerHandle);
    flush(t, srk);
    return rc;
}

/* The SHA-256 bank's values of the PCRs `mask` names, in index order, 32 octets each. TPM2_PCR_Read returns at most
 * eight a call, so it is called until every one named is read. */
uint32_t kufuli_tpm_read(kufuli_tpm *t, uint32_t mask, uint8_t *out, size_t cap, size_t *written) {
    uint32_t remaining = mask;
    size_t at = 0;
    TSS2_RC rc = TSS2_RC_SUCCESS;
    while (rc == TSS2_RC_SUCCESS && remaining != 0) {
        TPML_PCR_SELECTION in;
        TPML_PCR_SELECTION *read = NULL;
        TPML_DIGEST *values = NULL;
        UINT32 counter = 0;
        selection(remaining, &in);
        rc = Esys_PCR_Read(t->esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &in, &counter, &read, &values);
        if (rc == TSS2_RC_SUCCESS) {
            uint32_t got = 0;
            for (int i = 0; i < 24; i++)
                if (read->count > 0 && (read->pcrSelections[0].pcrSelect[i / 8] & (1u << (i % 8)))) got |= 1u << i;
            if (got == 0 || values->count * 32 > cap - at) rc = TSS2_ESYS_RC_INSUFFICIENT_BUFFER;
            for (UINT32 k = 0; rc == TSS2_RC_SUCCESS && k < values->count; k++) {
                memcpy(out + at, values->digests[k].buffer, 32);
                at += 32;
            }
            remaining &= ~got;
        }
        Esys_Free(read);
        Esys_Free(values);
    }
    if (rc == TSS2_RC_SUCCESS) *written = at;
    return rc;
}
