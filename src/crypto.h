#ifndef QLINQ_VPN_CRYPTO_H
#define QLINQ_VPN_CRYPTO_H

#include "qlinq_vpn.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define QLINQ_VPN_AUTH_TOKEN_BYTES 32U
#define QLINQ_VPN_SPKI_SHA256_BYTES 32U
#define QLINQ_VPN_TLS_SERVER_NAME "qlinq-vpn.internal"

typedef struct {
  uint8_t *ca_cert_pem;
  size_t ca_cert_pem_len;
  uint8_t *cert_pem;
  size_t cert_pem_len;
  uint8_t *key_pem;
  size_t key_pem_len;
  uint8_t auth_token[QLINQ_VPN_AUTH_TOKEN_BYTES];
  uint8_t expected_peer_spki_sha256[QLINQ_VPN_SPKI_SHA256_BYTES];
} qlinq_vpn_credentials_t;

/* deterministically derive in-memory mTLS PEMs, SPKI pin, and auth token */
bool qlinq_vpn_credentials_create(const uint8_t master_key[QLINQ_VPN_KEY_BYTES],
                                  qlinq_vpn_role_t role,
                                  qlinq_vpn_credentials_t *out, char *err_buf,
                                  size_t err_cap);

/* cleanse and release in-memory PEM buffers once loaded into transport */
void qlinq_vpn_credentials_clear_pem(qlinq_vpn_credentials_t *creds);

/* cleanse all sensitive buffers and free PEM memory */
void qlinq_vpn_credentials_destroy(qlinq_vpn_credentials_t *creds);

#endif /* QLINQ_VPN_CRYPTO_H */
