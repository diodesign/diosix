/* Diosix CNSA 2.0 Transition / Hybrid PQC Dropbear profile (Root VM only).
 *
 * Inner/child/Steward/leaf VMs disable Dropbear completely (S50dropbear gates
 * off whenever HAS_PARENT=1). On the Root VM, this profile enforces hybrid
 * post-quantum KEX (mlkem768x25519-sha256, NIST Level-3 transition profile
 * pending IETF/Dropbear ML-KEM-1024 + ML-DSA-87 standardization), 256-bit
 * AES-GCM/CTR ciphers, SHA-2 512 HMAC, and CNSA 1.0 ECDSA-384/521 host and
 * user keys only, while disabling all classical KEX, sntrup761, 128-bit/CBC/
 * 3DES/ChaCha20, SHA-1/SHA-256 HMACs, P-256, Ed25519, FIDO2 sk-* SSH keys,
 * RSA/DSS, password auth, compression, and all TCP/Unix-stream/agent/X11
 * forwarding at compile time.
 */
#ifndef DIOSIX_DROPBEAR_LOCALOPTIONS_H
#define DIOSIX_DROPBEAR_LOCALOPTIONS_H

#ifdef DROPBEAR_SMALL_CODE
#undef DROPBEAR_SMALL_CODE
#endif
#define DROPBEAR_SMALL_CODE 0

/* Key exchange: hybrid ML-KEM-768 + X25519 only (CNSA 2.0 transition).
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

/* Symmetric ciphers: 256-bit AES-GCM and AES-256-CTR only. */
#define DROPBEAR_AES256 1
#define DROPBEAR_AES128 0
#define DROPBEAR_3DES 0
#define DROPBEAR_ENABLE_CTR_MODE 1
#define DROPBEAR_ENABLE_CBC_MODE 0
#define DROPBEAR_ENABLE_GCM_MODE 1
#define DROPBEAR_CHACHA20POLY1305 0

/* Integrity: SHA-2 512 HMAC only (AEAD AES-256-GCM ignores separate MAC). */
#define DROPBEAR_SHA1_HMAC 0
#define DROPBEAR_SHA1_96_HMAC 0
#define DROPBEAR_SHA2_256_HMAC 0
#define DROPBEAR_SHA2_512_HMAC 1

/* Host / user public keys: CNSA 1.0 ECDSA (P-384/P-521) only; disable P-256,
 * Ed25519, FIDO2 sk-* SSH keys, RSA, and DSS at compile time.
 */
#define DROPBEAR_ECDSA 1
#define DROPBEAR_ECC_256 0
#define DROPBEAR_ED25519 0
#define DROPBEAR_SK_KEYS 0
#define DROPBEAR_SK_ECDSA 0
#define DROPBEAR_SK_ED25519 0
#define DROPBEAR_RSA 0
#define DROPBEAR_RSA_SHA1 0
#define DROPBEAR_DSS 0

/* Forwarding: disable all local/remote TCP, Unix stream, agent, and X11
 * forwarding at compile time so Dropbear can never act as a pivot tunnel.
 */
#define DROPBEAR_SVR_LOCALTCPFWD 0
#define DROPBEAR_SVR_REMOTETCPFWD 0
#define DROPBEAR_SVR_LOCALSTREAMFWD 0
#define DROPBEAR_SVR_REMOTESTREAMFWD 0
#define DROPBEAR_CLI_LOCALTCPFWD 0
#define DROPBEAR_CLI_REMOTETCPFWD 0
#define DROPBEAR_CLI_NETCAT 0
#define DROPBEAR_CLI_PROXYCMD 0
#define DROPBEAR_SVR_AGENTFWD 0
#define DROPBEAR_CLI_AGENTFWD 0
#define DROPBEAR_X11FWD 0

/* Authentication & transport hardening: passkey/pubkey only, no pre-auth zlib,
 * and no blocking reverse-DNS lookups on login attempts.
 */
#define DROPBEAR_SVR_PASSWORD_AUTH 0
#define DROPBEAR_SVR_PAM_AUTH 0
#define DROPBEAR_CLI_PASSWORD_AUTH 0
#define DO_HOST_LOOKUP 0
#define DISABLE_ZLIB 1

#endif /* DIOSIX_DROPBEAR_LOCALOPTIONS_H */
