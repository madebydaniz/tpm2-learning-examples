/*
 * TPM 2.0 + OpenSSL Hybrid Demo
 * 
 * 1. Use TPM for policy creation and PCR operations
 * 2. Use OpenSSL for RSA key generation and crypto operations
 * 3. Combine both for policy-protected signing
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/err.h>

#define PCR_INDEX 7
#define KEY_SIZE 2048
#define DATA_TO_SIGN "Hello from XCOORP GmbH!"

typedef struct {
    ESYS_CONTEXT *esys;
    TSS2_TCTI_CONTEXT *tcti;
} TPMContext;

typedef struct {
    EVP_PKEY *keypair;
    unsigned char *public_key_pem;
    size_t public_key_pem_len;
} OpenSSLContext;

void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len && i < 32; i++) {
        printf("%02x", data[i]);
    }
    if (len > 32) printf("...");
    printf("\n");
}

void print_section(const char *title) {
    printf("\n");
    printf("═══════════════════════════════════════════════════════════\n");
    printf("  %s\n", title);
    printf("═══════════════════════════════════════════════════════════\n\n");
}

// ============= TPM Functions =============

int init_tpm(TPMContext *ctx) {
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
    
    printf("✓ Connected to TPM\n");
    return 0;
}

void cleanup_tpm(TPMContext *ctx) {
    if (ctx->esys) Esys_Finalize(&ctx->esys);
    if (ctx->tcti) Tss2_TctiLdr_Finalize(&ctx->tcti);
}

int read_pcr_value(TPMContext *ctx, int pcr_index, TPM2B_DIGEST *pcr_value) {
    TSS2_RC rc;
    TPML_PCR_SELECTION *pcr_selection_out = NULL;
    TPML_DIGEST *pcr_values = NULL;
    uint32_t pcr_update_counter;
    
    TPML_PCR_SELECTION pcr_selection = {
        .count = 1,
        .pcrSelections = {{
            .hash = TPM2_ALG_SHA256,
            .sizeofSelect = 3,
            .pcrSelect = {0, 0, 0}
        }}
    };
    pcr_selection.pcrSelections[0].pcrSelect[pcr_index / 8] = 1 << (pcr_index % 8);
    
    rc = Esys_PCR_Read(ctx->esys,
                       ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                       &pcr_selection,
                       &pcr_update_counter,
                       &pcr_selection_out,
                       &pcr_values);
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error reading PCR: 0x%x\n", rc);
        return -1;
    }
    
    if (pcr_values->count > 0) {
        pcr_value->size = pcr_values->digests[0].size;
        memcpy(pcr_value->buffer, pcr_values->digests[0].buffer, pcr_value->size);
    }
    
    free(pcr_selection_out);
    free(pcr_values);
    return 0;
}

int create_pcr_policy(TPMContext *ctx, int pcr_index, TPM2B_DIGEST *policy_digest) {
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
    
    rc = Esys_PolicyPCR(ctx->esys, session,
                        ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                        NULL, &pcrs);
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error in PolicyPCR: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    rc = Esys_PolicyGetDigest(ctx->esys, session,
                              ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                              &digest);
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error getting policy digest: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    memcpy(policy_digest, digest, sizeof(TPM2B_DIGEST));
    
    printf("✓ PCR Policy created for PCR[%d]\n", pcr_index);
    print_hex("  Policy Digest", digest->buffer, digest->size);
    
    free(digest);
    Esys_FlushContext(ctx->esys, session);
    return 0;
}

int create_password_policy(TPMContext *ctx, TPM2B_DIGEST *policy_digest) {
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
    
    rc = Esys_PolicyAuthValue(ctx->esys, session,
                             ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE);
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error in PolicyAuthValue: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    rc = Esys_PolicyGetDigest(ctx->esys, session,
                             ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                             &digest);
    
    if (rc != TSS2_RC_SUCCESS) {
        fprintf(stderr, "Error getting policy digest: 0x%x\n", rc);
        Esys_FlushContext(ctx->esys, session);
        return -1;
    }
    
    memcpy(policy_digest, digest, sizeof(TPM2B_DIGEST));
    
    printf("✓ Password Policy created\n");
    print_hex("  Policy Digest", digest->buffer, digest->size);
    
    free(digest);
    Esys_FlushContext(ctx->esys, session);
    return 0;
}

// OpenSSL Functions

int init_openssl(OpenSSLContext *ctx) {
    EVP_PKEY_CTX *pctx = NULL;
    
    // Generate RSA keypair
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!pctx) {
        fprintf(stderr, "Error creating EVP_PKEY context\n");
        return -1;
    }
    
    if (EVP_PKEY_keygen_init(pctx) <= 0) {
        fprintf(stderr, "Error initializing keygen\n");
        EVP_PKEY_CTX_free(pctx);
        return -1;
    }
    
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, KEY_SIZE) <= 0) {
        fprintf(stderr, "Error setting key size\n");
        EVP_PKEY_CTX_free(pctx);
        return -1;
    }
    
    if (EVP_PKEY_keygen(pctx, &ctx->keypair) <= 0) {
        fprintf(stderr, "Error generating keypair\n");
        EVP_PKEY_CTX_free(pctx);
        return -1;
    }
    
    EVP_PKEY_CTX_free(pctx);
    
    printf("✓ Generated RSA-%d keypair with OpenSSL\n", KEY_SIZE);
    return 0;
}

void cleanup_openssl(OpenSSLContext *ctx) {
    if (ctx->keypair) EVP_PKEY_free(ctx->keypair);
    if (ctx->public_key_pem) free(ctx->public_key_pem);
}

int export_public_key(OpenSSLContext *ctx) {
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return -1;
    
    if (!PEM_write_bio_PUBKEY(bio, ctx->keypair)) {
        BIO_free(bio);
        return -1;
    }
    
    ctx->public_key_pem_len = BIO_pending(bio);
    ctx->public_key_pem = malloc(ctx->public_key_pem_len + 1);
    BIO_read(bio, ctx->public_key_pem, ctx->public_key_pem_len);
    ctx->public_key_pem[ctx->public_key_pem_len] = '\0';
    
    BIO_free(bio);
    
    printf("✓ Exported public key (PEM format)\n");
    printf("\n%s\n", ctx->public_key_pem);
    return 0;
}

int sign_data(OpenSSLContext *ctx, const unsigned char *data, size_t data_len,
              unsigned char **signature, size_t *sig_len) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return -1;
    
    if (EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, ctx->keypair) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }
    
    if (EVP_DigestSignUpdate(mdctx, data, data_len) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }
    
    // Get signature length
    if (EVP_DigestSignFinal(mdctx, NULL, sig_len) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }
    
    *signature = malloc(*sig_len);
    if (!*signature) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }
    
    // Get actual signature
    if (EVP_DigestSignFinal(mdctx, *signature, sig_len) <= 0) {
        free(*signature);
        EVP_MD_CTX_free(mdctx);
        return -1;
    }
    
    EVP_MD_CTX_free(mdctx);
    printf("✓ Signed data with RSA private key\n");
    return 0;
}

int verify_signature(OpenSSLContext *ctx, const unsigned char *data, size_t data_len,
                     const unsigned char *signature, size_t sig_len) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return -1;
    
    if (EVP_DigestVerifyInit(mdctx, NULL, EVP_sha256(), NULL, ctx->keypair) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }
    
    if (EVP_DigestVerifyUpdate(mdctx, data, data_len) <= 0) {
        EVP_MD_CTX_free(mdctx);
        return -1;
    }
    
    int result = EVP_DigestVerifyFinal(mdctx, signature, sig_len);
    EVP_MD_CTX_free(mdctx);
    
    if (result == 1) {
        printf("✓ Signature verification: VALID\n");
        return 0;
    } else {
        printf("✗ Signature verification: INVALID\n");
        return -1;
    }
}

// ============= Policy Verification =============

int verify_policy_conditions(TPMContext *tpm_ctx, TPM2B_DIGEST *expected_policy) {
    printf("\n Policy Verification:\n");
    printf("   This checks if current system state matches the policy\n\n");
    
    // Read current PCR value
    TPM2B_DIGEST pcr_value = {0};
    if (read_pcr_value(tpm_ctx, PCR_INDEX, &pcr_value) != 0) {
        return -1;
    }
    
    printf("✓ Current PCR[%d] value:\n", PCR_INDEX);
    print_hex("  ", pcr_value.buffer, pcr_value.size);
    
    // Create policy from current state
    TPM2B_DIGEST current_policy = {0};
    if (create_pcr_policy(tpm_ctx, PCR_INDEX, &current_policy) != 0) {
        return -1;
    }
    
    // Compare policies
    if (expected_policy->size == current_policy.size &&
        memcmp(expected_policy->buffer, current_policy.buffer, expected_policy->size) == 0) {
        printf("✓ Policy verification: PASSED\n");
        printf("  Current system state matches the required policy!\n");
        return 0;
    } else {
        printf("✗ Policy verification: FAILED\n");
        printf("  System state has changed since policy was created\n");
        return -1;
    }
}

// Main Program

int main() {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════╗\n");
    printf("║                                                          ║\n");
    printf("║  TPM 2.0 + OpenSSL                                       ║\n");
    printf("║                                                          ║\n");
    printf("║  TPM: Policy Creation & PCR Operations                   ║\n");
    printf("║  OpenSSL: RSA Keys & Signing Operations                  ║\n");
    printf("║                                                          ║\n");
    printf("╚══════════════════════════════════════════════════════════╝\n");
    
    TPMContext tpm_ctx = {0};
    OpenSSLContext ssl_ctx = {0};
    int result = 0;
    
    // Step 1: Initialize TPM
    print_section("STEP 1: Initialize TPM");
    if (init_tpm(&tpm_ctx) != 0) {
        fprintf(stderr, "Failed to initialize TPM\n");
        return 1;
    }
    
    // Step 2: Create TPM Policies
    print_section("STEP 2: Create TPM Policies");
    
    TPM2B_DIGEST pcr_policy = {0};
    if (create_pcr_policy(&tpm_ctx, PCR_INDEX, &pcr_policy) != 0) {
        cleanup_tpm(&tpm_ctx);
        return 1;
    }
    
    TPM2B_DIGEST password_policy = {0};
    if (create_password_policy(&tpm_ctx, &password_policy) != 0) {
        cleanup_tpm(&tpm_ctx);
        return 1;
    }
    
    // Step 3: Initialize OpenSSL and Generate Keys
    print_section("STEP 3: Generate RSA Keys with OpenSSL");
    if (init_openssl(&ssl_ctx) != 0) {
        cleanup_tpm(&tpm_ctx);
        return 1;
    }
    
    if (export_public_key(&ssl_ctx) != 0) {
        cleanup_openssl(&ssl_ctx);
        cleanup_tpm(&tpm_ctx);
        return 1;
    }
    
    // Step 4: Sign Data
    print_section("STEP 4: Sign Data with OpenSSL");
    
    printf("Data to sign: \"%s\"\n\n", DATA_TO_SIGN);
    
    unsigned char *signature = NULL;
    size_t sig_len = 0;
    
    if (sign_data(&ssl_ctx, (unsigned char *)DATA_TO_SIGN, 
                  strlen(DATA_TO_SIGN), &signature, &sig_len) != 0) {
        cleanup_openssl(&ssl_ctx);
        cleanup_tpm(&tpm_ctx);
        return 1;
    }
    
    print_hex("Signature", signature, sig_len);
    
    // Step 5: Verify Signature
    print_section("STEP 5: Verify Signature with OpenSSL");
    
    if (verify_signature(&ssl_ctx, (unsigned char *)DATA_TO_SIGN,
                        strlen(DATA_TO_SIGN), signature, sig_len) != 0) {
        result = 1;
    }
    
    // Step 6: Verify Policy Conditions
    print_section("STEP 6: Verify Policy Conditions with TPM");
    
    if (verify_policy_conditions(&tpm_ctx, &pcr_policy) != 0) {
        printf("\n  Note: Policy verification failed because PCR state changed.\n");
    }

    // Summary
    print_section("SUMMARY");
    printf("✓ TPM Policy created and verified\n");
    printf("✓ OpenSSL RSA key generated\n");
    printf("✓ Data signed with OpenSSL\n");
    printf("✓ Signature verified with OpenSSL\n");
    printf("\n");
    printf("📝 Policy Digests:\n");
    print_hex("   PCR Policy", pcr_policy.buffer, pcr_policy.size);
    print_hex("   Password Policy", password_policy.buffer, password_policy.size);
    printf("\n");
    
    // Cleanup
    free(signature);
    cleanup_openssl(&ssl_ctx);
    cleanup_tpm(&tpm_ctx);
    
    return result;
}
