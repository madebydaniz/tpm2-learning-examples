/*
 * Policy Demo
 * 
 * TPM 2.0 Policy functionality:
 * - PCR Policy creation
 * - Password Policy creation  
 * - Compound Policy (PCR + Password)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>

#define PCR_INDEX 7

typedef struct {
    ESYS_CONTEXT *esys;
    TSS2_TCTI_CONTEXT *tcti;
} Context;

void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

int init_tpm(Context *ctx) {
    TSS2_RC rc;
    
    rc = Tss2_TctiLdr_Initialize(NULL, &ctx->tcti);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error connecting to TPM: 0x%x\n", rc);
        return -1;
    }
    
    rc = Esys_Initialize(&ctx->esys, ctx->tcti, NULL);
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error initializing TPM: 0x%x\n", rc);
        Tss2_TctiLdr_Finalize(&ctx->tcti);
        return -1;
    }
    
    printf("✓ Connected to TPM successfully\n");
    return 0;
}

void cleanup_tpm(Context *ctx) {
    if (ctx->esys) Esys_Finalize(&ctx->esys);
    if (ctx->tcti) Tss2_TctiLdr_Finalize(&ctx->tcti);
}

// PCR Policy
int create_pcr_policy(Context *ctx, int pcr_index, TPM2B_DIGEST *policy_digest) {
    TSS2_RC rc;
    ESYS_TR session = ESYS_TR_NONE;
    TPM2B_DIGEST *digest = NULL;
    
    TPML_PCR_SELECTION pcrs = {
        .count = 1,
        .pcrSelections = {{
            .hash = TPM2_ALG_SHA256,
            .sizeofSelect = 3,
            .pcrSelect = {0, 0, 0}
        }}
    };
    pcrs.pcrSelections[0].pcrSelect[pcr_index / 8] = 1 << (pcr_index % 8);
    
    // Start trial session for policy calculation
    rc = Esys_StartAuthSession(
        ctx->esys, ESYS_TR_NONE, ESYS_TR_NONE,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, TPM2_SE_TRIAL,
        &(TPMT_SYM_DEF){.algorithm = TPM2_ALG_NULL},
        TPM2_ALG_SHA256, &session
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error starting trial session: 0x%x\n", rc);
        return -1;
    }
    
    // Apply PolicyPCR
    rc = Esys_PolicyPCR(
        ctx->esys, session,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, &pcrs
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error in PolicyPCR: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    // Get policy digest
    rc = Esys_PolicyGetDigest(
        ctx->esys, session,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        &digest
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error getting policy digest: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    memcpy(policy_digest, digest, sizeof(TPM2B_DIGEST));
    
    printf("✓ PCR Policy created successfully\n");
    printf("  PCR Index: %d\n", pcr_index);
    printf("  Hash Algorithm: SHA-256\n");
    print_hex("  Policy Digest", digest->buffer, digest->size);
    
    free(digest);
    Esys_FlushContext(ctx->esys, session);
    return 0;
}

// Password Policy  
int create_password_policy(Context *ctx, TPM2B_DIGEST *policy_digest) {
    TSS2_RC rc;
    ESYS_TR session = ESYS_TR_NONE;
    TPM2B_DIGEST *digest = NULL;
    
    rc = Esys_StartAuthSession(
        ctx->esys, ESYS_TR_NONE, ESYS_TR_NONE,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, TPM2_SE_TRIAL,
        &(TPMT_SYM_DEF){.algorithm = TPM2_ALG_NULL},
        TPM2_ALG_SHA256, &session
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error starting trial session: 0x%x\n", rc);
        return -1;
    }
    
    // Apply PolicyAuthValue (requires password)
    rc = Esys_PolicyAuthValue(
        ctx->esys, session,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error in PolicyAuthValue: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    rc = Esys_PolicyGetDigest(
        ctx->esys, session,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        &digest
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error getting policy digest: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    memcpy(policy_digest, digest, sizeof(TPM2B_DIGEST));
    
    printf("✓ Password Policy created successfully\n");
    printf("  Policy Type: PolicyAuthValue\n");
    print_hex("  Policy Digest", digest->buffer, digest->size);
    
    free(digest);
    Esys_FlushContext(ctx->esys, session);
    return 0;
}

// Compound Policy (PCR + Password)
int create_compound_policy(Context *ctx, int pcr_index, TPM2B_DIGEST *policy_digest) {
    TSS2_RC rc;
    ESYS_TR session = ESYS_TR_NONE;
    TPM2B_DIGEST *digest = NULL;
    
    TPML_PCR_SELECTION pcrs = {
        .count = 1,
        .pcrSelections = {{
            .hash = TPM2_ALG_SHA256,
            .sizeofSelect = 3,
            .pcrSelect = {0, 0, 0}
        }}
    };
    pcrs.pcrSelections[0].pcrSelect[pcr_index / 8] = 1 << (pcr_index % 8);
    
    rc = Esys_StartAuthSession(
        ctx->esys, ESYS_TR_NONE, ESYS_TR_NONE,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, TPM2_SE_TRIAL,
        &(TPMT_SYM_DEF){.algorithm = TPM2_ALG_NULL},
        TPM2_ALG_SHA256, &session
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error starting trial session: 0x%x\n", rc);
        return -1;
    }
    
    // First: PCR policy
    rc = Esys_PolicyPCR(
        ctx->esys, session,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        NULL, &pcrs
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error in PolicyPCR: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    // Second: Password policy
    rc = Esys_PolicyAuthValue(
        ctx->esys, session,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error in PolicyAuthValue: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    rc = Esys_PolicyGetDigest(
        ctx->esys, session,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        &digest
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error getting policy digest: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    memcpy(policy_digest, digest, sizeof(TPM2B_DIGEST));
    
    printf("✓ Compound Policy created successfully\n");
    printf("  Policy Type: PCR[%d] AND Password\n", pcr_index);
    printf("  This requires BOTH conditions to be satisfied\n");
    print_hex("  Policy Digest", digest->buffer, digest->size);
    
    free(digest);
    Esys_FlushContext(ctx->esys, session);
    return 0;
}

// Read PCR value
int read_pcr_value(Context *ctx, int pcr_index) {
    TSS2_RC rc;
    TPML_PCR_SELECTION selection = {
        .count = 1,
        .pcrSelections = {{
            .hash = TPM2_ALG_SHA256,
            .sizeofSelect = 3,
            .pcrSelect = {0, 0, 0}
        }}
    };
    selection.pcrSelections[0].pcrSelect[pcr_index / 8] = 1 << (pcr_index % 8);
    
    UINT32 updateCounter;
    TPML_PCR_SELECTION *selectionOut = NULL;
    TPML_DIGEST *values = NULL;
    
    rc = Esys_PCR_Read(
        ctx->esys,
        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
        &selection,
        &updateCounter, &selectionOut, &values
    );
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error reading PCR: 0x%x\n", rc);
        return -1;
    }
    
    printf("✓ PCR[%d] current value:\n", pcr_index);
    if (values && values->count > 0) {
        print_hex("  Value", values->digests[0].buffer, values->digests[0].size);
        printf("  Update Counter: %u\n", updateCounter);
    }
    
    free(selectionOut);
    free(values);
    return 0;
}

int main() {
    Context ctx = {0};
    TPM2B_DIGEST pcr_policy = {0};
    TPM2B_DIGEST pwd_policy = {0};
    TPM2B_DIGEST compound_policy = {0};
    
    printf("╔══════════════════════════════════════════════════════════╗\n");
    printf("║                                                          ║\n");
    printf("║  TPM 2.0 Policy                                          ║\n");
    printf("║                                                          ║\n");
    printf("║  This program demonstrates that tpm2-tss                 ║\n");
    printf("║                                                          ║\n");
    printf("╚══════════════════════════════════════════════════════════╝\n\n");
    
    if (init_tpm(&ctx) != 0) {
        return 1;
    }
    
    printf("\n" "═══════════════════════════════════════════════════════════\n");
    printf("Step 1: Read Current PCR Value\n");
    printf("═══════════════════════════════════════════════════════════\n");
    read_pcr_value(&ctx, PCR_INDEX);
    
    printf("\n" "═══════════════════════════════════════════════════════════\n");
    printf("Step 2: Create PCR Policy\n");
    printf("═══════════════════════════════════════════════════════════\n");
    printf("This policy ensures data/keys can only be used when\n");
    printf("PCR[%d] has its current value (boot integrity check)\n\n", PCR_INDEX);
    
    if (create_pcr_policy(&ctx, PCR_INDEX, &pcr_policy) != 0) {
        cleanup_tpm(&ctx);
        return 1;
    }
    
    printf("\n" "═══════════════════════════════════════════════════════════\n");
    printf("Step 3: Create Password Policy\n");
    printf("═══════════════════════════════════════════════════════════\n");
    printf("This policy requires password authentication\n\n");
    
    if (create_password_policy(&ctx, &pwd_policy) != 0) {
        cleanup_tpm(&ctx);
        return 1;
    }
    
    printf("\n" "═══════════════════════════════════════════════════════════\n");
    printf("Step 4: Create Compound Policy (PCR + Password)\n");
    printf("═══════════════════════════════════════════════════════════\n");
    printf("This combines multiple policies for stronger protection\n\n");
    
    if (create_compound_policy(&ctx, PCR_INDEX, &compound_policy) != 0) {
        cleanup_tpm(&ctx);
        return 1;
    }
    
    cleanup_tpm(&ctx);
    return 0;
}
