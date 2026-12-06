/* Diosix NSA CNSA 2.0 / PQC Dropbear profile (strict).
 * Enforces PQC hybrid KEX (mlkem768x25519-sha256) exclusively, 256-bit
 * symmetric ciphers, SHA-2 HMACs, CNSA 1.0 ECDSA-384/521 host keys, and
 * disables all classical KEX, sntrup761, 128-bit/CBC/3DES, and RSA/DSS.
 */
#ifndef DIOSIX_DROPBEAR_LOCALOPTIONS_H
#define DIOSIX_DROPBEAR_LOCALOPTIONS_H

#ifdef DROPBEAR_SMALL_CODE
#undef DROPBEAR_SMALL_CODE
#endif
#define DROPBEAR_SMALL_CODE 0

/* Key exchange: hybrid ML-KEM-768 + X25519 only.
 * DROPBEAR_CURVE25519=0 removes classical curve25519-sha256 from sshkex[]
 * while sysoptions.h keeps DROPBEAR_CURVE25519_DEP=1 for mlkem768x25519.
 */
#define DROPBEAR_MLKEM768 1
#define DROPBEAR_SNTRUP761 0
#define DROPBEAR_CURVE25519 0
#define DROPBEAR_ECDH 0
#define DROPBEAR_DH_GROUP1 0
#define DROPBEAR_DH_GROUP14_SHA1 0
#define DROPBEAR_DH_GROUP14_SHA256 0
#define DROPBEAR_DH_GROUP16 0

/* Symmetric ciphers: 256-bit AEAD and AES-256-CTR only. */
#define DROPBEAR_AES256 1
#define DROPBEAR_AES128 0
#define DROPBEAR_3DES 0
#define DROPBEAR_ENABLE_CTR_MODE 1
#define DROPBEAR_ENABLE_CBC_MODE 0
#define DROPBEAR_ENABLE_GCM_MODE 1
#define DROPBEAR_CHACHA20POLY1305 1

/* Integrity: SHA-2 512 and SHA-2 256 HMACs (AEAD ignores separate MAC). */
#define DROPBEAR_SHA1_HMAC 0
#define DROPBEAR_SHA1_96_HMAC 0
#define DROPBEAR_SHA2_256_HMAC 1
#define DROPBEAR_SHA2_512_HMAC 1

/* Host / user public keys: CNSA 1.0 ECDSA (P-384/P-521) plus operator
 * Ed25519 and FIDO2 sk-* keys; disable 2048-bit RSA and DSS.
 */
#define DROPBEAR_ECDSA 1
#define DROPBEAR_ECC_256 0
#define DROPBEAR_ED25519 1
#define DROPBEAR_SK_KEYS 1
#define DROPBEAR_RSA 0
#define DROPBEAR_RSA_SHA1 0
#define DROPBEAR_DSS 0

/* Authentication & transport hardening: passkey/pubkey only, no pre-auth zlib,
 * and no blocking reverse-DNS lookups on login attempts.
 */
#define DROPBEAR_SVR_PASSWORD_AUTH 0
#define DROPBEAR_SVR_PAM_AUTH 0
#define DO_HOST_LOOKUP 0
#define DROPBEAR_ENABLE_ZLIB 0

#endif /* DIOSIX_DROPBEAR_LOCALOPTIONS_H */
