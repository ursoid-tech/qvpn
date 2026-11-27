#ifndef QLINQ_VPN_CRYPTO_H
#define QLINQ_VPN_CRYPTO_H

#include "qlinq_vpn.h"

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define QLINQ_VPN_AUTH_TOKEN_BYTES 32U
#define QLINQ_VPN_PUBKEY_SPKI_MAX 128U

typedef struct {
  char dir[PATH_MAX];
  char ca_cert_path[PATH_MAX];
  char cert_path[PATH_MAX];
  char key_path[PATH_MAX];
  uint8_t auth_token[QLINQ_VPN_AUTH_TOKEN_BYTES];
  uint8_t expected_peer_spki[QLINQ_VPN_PUBKEY_SPKI_MAX];
  size_t expected_peer_spki_len;
  uint8_t ca_spki[QLINQ_VPN_PUBKEY_SPKI_MAX];
  size_t ca_spki_len;
} qlinq_vpn_credentials_t;

/* deterministically materialize mTLS certs + auth token from 32-byte key */
bool qlinq_vpn_credentials_create(const uint8_t master_key[QLINQ_VPN_KEY_BYTES],
                                  qlinq_vpn_role_t role,
                                  const char *peer_ip_hint,
                                  qlinq_vpn_credentials_t *out, char *err_buf,
                                  size_t err_cap);

/* remove temporary PEM files once loaded into memory */
void qlinq_vpn_credentials_unlink_files(qlinq_vpn_credentials_t *creds);

/* zeroize sensitive buffers and remove temp directory */
void qlinq_vpn_credentials_destroy(qlinq_vpn_credentials_t *creds);

/* verify DER X.509 cert matches derived CA + expected peer public key */
bool qlinq_vpn_credentials_verify_peer_der(const qlinq_vpn_credentials_t *creds,
                                           const uint8_t *der, size_t der_len);

#endif /* QLINQ_VPN_CRYPTO_H */
