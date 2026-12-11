/* The TPM unit's own helpers: a PCR extended over a connection of its own, as a boot step would; and the seam
 * kufuli_tpm.c calls between the policy commands and TPM2_Unseal in this build alone (KUFULI_TPM_TEST), which extends
 * PCR 10 - a PCR no policy here selects - the number of times it is armed for, as a runtime measurement would. */
#include <string.h>
#include "tss2/tss2_esys.h"
#include "tss2/tss2_tctildr.h"

static int armed = 0;
static int fired = 0;

static TSS2_RC extend(ESYS_CONTEXT *esys, uint32_t pcr) {
    TPML_DIGEST_VALUES d = { .count = 1, .digests = { { .hashAlg = TPM2_ALG_SHA256 } } };
    memset(d.digests[0].digest.sha256, 0x5a, sizeof d.digests[0].digest.sha256);
    return Esys_PCR_Extend(esys, ESYS_TR_PCR0 + pcr, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &d);
}

uint32_t kufuli_tpm_test_extend(const char *conf, uint32_t pcr) {
    TSS2_TCTI_CONTEXT *tcti = NULL;
    ESYS_CONTEXT *esys = NULL;
    TSS2_RC rc = Tss2_TctiLdr_Initialize(conf, &tcti);
    if (rc == TSS2_RC_SUCCESS) rc = Esys_Initialize(&esys, tcti, NULL);
    if (rc == TSS2_RC_SUCCESS) rc = extend(esys, pcr);
    if (esys != NULL) Esys_Finalize(&esys);
    if (tcti != NULL) Tss2_TctiLdr_Finalize(&tcti);
    return rc;
}

void kufuli_tpm_test_arm(int times) { armed = times; fired = 0; }
int kufuli_tpm_test_fired(void) { return fired; }

void kufuli_tpm_test_between(ESYS_CONTEXT *esys) {
    if (armed > 0) {
        armed--;
        if (extend(esys, 10) == TSS2_RC_SUCCESS) fired++;
    }
}
