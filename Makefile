CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -O2
TPM_LIBS = -ltss2-esys -ltss2-sys -ltss2-mu -ltss2-tctildr -ltss2-rc
SSL_LIBS = -lssl -lcrypto

# Targets
TARGETS = 01_tpm_policy_basics 02_tpm_openssl_signing

.PHONY: all clean help run-all demo1 demo2

all: $(TARGETS)

# Program 1: TPM Policy Basics
01_tpm_policy_basics: 01_tpm_policy_basics.c
	@echo "Building: TPM Policy Basics Demo..."
	$(CC) $(CFLAGS) $< -o $@ $(TPM_LIBS)
	@echo "✓ Built: $@"

# Program 2: TPM + OpenSSL Signing
02_tpm_openssl_signing: 02_tpm_openssl_signing.c
	@echo "Building: TPM + OpenSSL Signing Demo..."
	$(CC) $(CFLAGS) $< -o $@ $(TPM_LIBS) $(SSL_LIBS)
	@echo "✓ Built: $@"

# Run demos
demo1: 01_tpm_policy_basics
	@echo ""
	@echo "=========================================="
	@echo "Running Demo 1: TPM Policy Basics"
	@echo "=========================================="
	@echo ""
	sudo ./01_tpm_policy_basics

demo2: 02_tpm_openssl_signing
	@echo ""
	@echo "=========================================="
	@echo "Running Demo 2: TPM + OpenSSL Signing"
	@echo "=========================================="
	@echo ""
	sudo ./02_tpm_openssl_signing

run-all: all
	@make demo1
	@echo ""
	@echo ""
	@make demo2

# Clean
clean:
	@echo "Cleaning..."
	rm -f $(TARGETS) *.o
	@echo "✓ Cleaned!"

# Help
help:
	@echo ""
	@echo "TPM 2.0 Learning Examples"
	@echo "=========================="
	@echo ""
	@echo "Available commands:"
	@echo ""
	@echo "  make              - Build all programs"
	@echo "  make demo1        - Run Demo 1 (TPM Policy Basics)"
	@echo "  make demo2        - Run Demo 2 (TPM + OpenSSL Signing)"
	@echo "  make run-all      - Build and run all demos"
	@echo "  make clean        - Remove compiled files"
	@echo "  make help         - Show this help"
	@echo ""
	@echo "Programs:"
	@echo ""
	@echo "  01_tpm_policy_basics    - Learn TPM policies (PCR, Password, Compound)"
	@echo "  02_tpm_openssl_signing  - Learn TPM + OpenSSL for signing/verification"
	@echo ""
	@echo "Requirements:"
	@echo ""
	@echo "  - TPM 2.0 hardware or simulator"
	@echo "  - tpm2-tss library"
	@echo "  - OpenSSL 3.x"
	@echo "  - Root/sudo access for TPM"
	@echo ""
