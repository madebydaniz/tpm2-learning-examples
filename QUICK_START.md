# Quick Reference Guide

```bash
# 1. Build everything
make

# 2. Run Demo 1 (Start with this!)
make demo1

# 3. Run Demo 2 (After understanding Demo 1)
make demo2
```

## Commands

```bash
# See all available commands
make help

# Build a specific program
make 01_tpm_policy_basics
make 02_tpm_openssl_signing

# Run a specific demo
make demo1
make demo2

# Clean compiled files
make clean

# Run programs manually
sudo ./01_tpm_policy_basics
sudo ./02_tpm_openssl_signing
```

## Understanding the Output

### Policy Digest

Example: `5dbe4fd77a948a4e7884682f5bf68a0e1dabadf0cc63b306dda09fb84d77dc3d`

This is a **SHA-256 hash** that represents the policy. Think of it as:

- A "fingerprint" of the policy rules
- Used by TPM to verify policy requirements are met
- Changes if policy conditions change

### PCR Value

Example: `d7b593200b99096daa23494e599c99aa3525c10983dc60131c6a7422dd5dbde3`

This is the current value of a Platform Configuration Register:

- Measures system state (boot, firmware, etc.)
- Changes when system state changes
- Used for boot integrity checks

## Troubleshooting

**Error: Cannot connect to TPM**

```bash
# Check TPM device exists
ls -l /dev/tpm*
```

**Error: Permission denied**

```bash
# Add to tss group
sudo usermod -a -G tss $USER
# Then logout/login
```

**Error: Library not found**

```bash
# Install dependencies
sudo apt install libtss2-dev libssl-dev
```
