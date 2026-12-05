#include "crypto.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/buffer.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void set_err(char *buf, size_t cap, const char *msg) {
  if (buf && cap > 0) {
    snprintf(buf, cap, "%s", msg);
  }
}

static bool key_is_zero(const uint8_t key[QLINQ_VPN_KEY_BYTES]) {
  static const uint8_t zero[QLINQ_VPN_KEY_BYTES] = {0};
  return CRYPTO_memcmp(key, zero, QLINQ_VPN_KEY_BYTES) == 0;
}

bool qlinq_vpn_genkey(uint8_t key[QLINQ_VPN_KEY_BYTES]) {
  if (!key)
    return false;
  return RAND_bytes(key, QLINQ_VPN_KEY_BYTES) == 1;
}

bool qlinq_vpn_genkey_file(const char *path,
                           uint8_t key_out[QLINQ_VPN_KEY_BYTES]) {
  uint8_t local[QLINQ_VPN_KEY_BYTES];
  if (!path || !*path || !qlinq_vpn_genkey(local))
    return false;

  /* never overwrite existing files or symlink targets */
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) {
    OPENSSL_cleanse(local, sizeof(local));
    return false;
  }
  size_t written = 0;
  while (written < sizeof(local)) {
    ssize_t n = write(fd, local + written, sizeof(local) - written);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    written += (size_t)n;
  }
  bool ok = written == sizeof(local) && fsync(fd) == 0;
  if (close(fd) != 0)
    ok = false;
  if (ok && key_out)
    memcpy(key_out, local, sizeof(local));
  if (!ok)
    (void)unlink(path);
  OPENSSL_cleanse(local, sizeof(local));
  return ok;
}

void qlinq_vpn_encode_base64(const uint8_t key[QLINQ_VPN_KEY_BYTES],
                             char out[45]) {
  EVP_EncodeBlock((unsigned char *)out, key, QLINQ_VPN_KEY_BYTES);
  out[44] = '\0';
}

void qlinq_vpn_encode_hex(const uint8_t *buf, size_t len, char *out) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[i * 2] = hex[buf[i] >> 4];
    out[i * 2 + 1] = hex[buf[i] & 0x0f];
  }
  out[len * 2] = '\0';
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F')
    return 10 + (c - 'A');
  return -1;
}

bool qlinq_vpn_parse_key_text(const char *text,
                              uint8_t key_out[QLINQ_VPN_KEY_BYTES]) {
  if (!text || !key_out)
    return false;

  /* strip whitespace and normalize URL-safe base64 characters */
  char clean[128];
  size_t n = 0;
  for (const char *p = text; *p; p++) {
    if (isspace((unsigned char)*p))
      continue;
    if (n + 4 >= sizeof(clean))
      return false;
    char c = *p;
    if (c == '-')
      c = '+';
    else if (c == '_')
      c = '/';
    clean[n++] = c;
  }
  clean[n] = '\0';

  if (n == 64) {
    bool all_hex = true;
    for (size_t i = 0; i < 64; i++) {
      if (hex_nibble(clean[i]) < 0) {
        all_hex = false;
        break;
      }
    }
    if (all_hex) {
      for (size_t i = 0; i < QLINQ_VPN_KEY_BYTES; i++) {
        key_out[i] = (uint8_t)((hex_nibble(clean[i * 2]) << 4) |
                               hex_nibble(clean[i * 2 + 1]));
      }
      if (key_is_zero(key_out)) {
        OPENSSL_cleanse(key_out, QLINQ_VPN_KEY_BYTES);
        return false;
      }
      return true;
    }
  }

  /* pad unpadded 43-char base64 to 44 chars */
  if (n == 43) {
    clean[n++] = '=';
    clean[n] = '\0';
  }
  if (n != 44)
    return false;

  uint8_t decoded[48];
  int dec_len = EVP_DecodeBlock(decoded, (const unsigned char *)clean, (int)n);
  if (dec_len < (int)QLINQ_VPN_KEY_BYTES) {
    OPENSSL_cleanse(decoded, sizeof(decoded));
    return false;
  }
  if (clean[n - 1] == '=')
    dec_len--;
  if (clean[n - 2] == '=')
    dec_len--;
  bool ok = (dec_len == (int)QLINQ_VPN_KEY_BYTES) && !key_is_zero(decoded);
  if (ok)
    memcpy(key_out, decoded, QLINQ_VPN_KEY_BYTES);
  OPENSSL_cleanse(decoded, sizeof(decoded));
  return ok;
}

bool qlinq_vpn_load_key(const char *file_or_text,
                        uint8_t key_out[QLINQ_VPN_KEY_BYTES]) {
  if (!file_or_text || !*file_or_text || !key_out)
    return false;

  int fd = open(file_or_text, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd >= 0) {
    uint8_t buf[128];
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
      close(fd);
      return false;
    }
    size_t n = 0;
    bool complete = false;
    while (n < sizeof(buf)) {
      ssize_t got = read(fd, buf + n, sizeof(buf) - n);
      if (got < 0 && errno == EINTR)
        continue;
      if (got == 0) {
        complete = true;
        break;
      }
      if (got < 0)
        break;
      n += (size_t)got;
    }
    close(fd);
    if (!complete) {
      OPENSSL_cleanse(buf, sizeof(buf));
      return false;
    }
    if (n == QLINQ_VPN_KEY_BYTES) {
      if (key_is_zero(buf)) {
        OPENSSL_cleanse(buf, sizeof(buf));
        return false;
      }
      memcpy(key_out, buf, QLINQ_VPN_KEY_BYTES);
      OPENSSL_cleanse(buf, sizeof(buf));
      return true;
    }
    if (n > QLINQ_VPN_KEY_BYTES && !memchr(buf, '\0', n)) {
      buf[n] = '\0';
      bool ok = qlinq_vpn_parse_key_text((const char *)buf, key_out);
      OPENSSL_cleanse(buf, sizeof(buf));
      return ok;
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    return false;
  }

  return qlinq_vpn_parse_key_text(file_or_text, key_out);
}

static bool hkdf_expand_label(const uint8_t master[QLINQ_VPN_KEY_BYTES],
                              const char *info, uint8_t *out, size_t out_len) {
  static const uint8_t salt[] = "qlinq-vpn-hkdf-v1-salt";
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
  if (!pctx)
    return false;
  bool ok =
      EVP_PKEY_derive_init(pctx) == 1 &&
      EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) == 1 &&
      EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, (int)(sizeof(salt) - 1)) == 1 &&
      EVP_PKEY_CTX_set1_hkdf_key(pctx, master, QLINQ_VPN_KEY_BYTES) == 1 &&
      EVP_PKEY_CTX_add1_hkdf_info(pctx, (const unsigned char *)info,
                                  (int)strlen(info)) == 1 &&
      EVP_PKEY_derive(pctx, out, &out_len) == 1;
  EVP_PKEY_CTX_free(pctx);
  return ok;
}

bool qlinq_vpn_key_fingerprint(const uint8_t key[QLINQ_VPN_KEY_BYTES],
                               char hex_out[QLINQ_VPN_FINGERPRINT_HEX_LEN]) {
  if (!key || !hex_out)
    return false;
  uint8_t fp[32];
  if (!hkdf_expand_label(key, "qlinq-vpn-v1-public-fingerprint", fp,
                         sizeof(fp)))
    return false;
  qlinq_vpn_encode_hex(fp, sizeof(fp), hex_out);
  return true;
}

/* derive deterministic ECDSA P-256 keypair from 64-byte HKDF output */
static EVP_PKEY *derive_p256_key(const uint8_t master[QLINQ_VPN_KEY_BYTES],
                                 const char *label) {
  uint8_t seed[64];
  if (!hkdf_expand_label(master, label, seed, sizeof(seed))) {
    OPENSSL_cleanse(seed, sizeof(seed));
    return NULL;
  }

  EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  BN_CTX *bn_ctx = BN_CTX_new();
  BIGNUM *raw = BN_bin2bn(seed, sizeof(seed), NULL);
  BIGNUM *order_minus_one = BN_new();
  BIGNUM *priv = BN_new();
  EC_POINT *pub_pt = group ? EC_POINT_new(group) : NULL;
  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM *params = NULL;
  EVP_PKEY_CTX *from_ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
  EVP_PKEY *pkey = NULL;
  uint8_t pub_oct[65];

  OPENSSL_cleanse(seed, sizeof(seed));

  if (!group || !bn_ctx || !raw || !order_minus_one || !priv || !pub_pt ||
      !bld || !from_ctx)
    goto cleanup;

  const BIGNUM *order = EC_GROUP_get0_order(group);
  if (!order || !BN_copy(order_minus_one, order) ||
      !BN_sub_word(order_minus_one, 1) ||
      !BN_mod(priv, raw, order_minus_one, bn_ctx) || !BN_add_word(priv, 1))
    goto cleanup;

  if (!EC_POINT_mul(group, pub_pt, priv, NULL, NULL, bn_ctx))
    goto cleanup;

  size_t pub_len =
      EC_POINT_point2oct(group, pub_pt, POINT_CONVERSION_UNCOMPRESSED, pub_oct,
                         sizeof(pub_oct), bn_ctx);
  if (pub_len != sizeof(pub_oct))
    goto cleanup;

  if (!OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME,
                                       "prime256v1", 0) ||
      !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv) ||
      !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub_oct,
                                        pub_len))
    goto cleanup;

  params = OSSL_PARAM_BLD_to_param(bld);
  if (!params || EVP_PKEY_fromdata_init(from_ctx) <= 0 ||
      EVP_PKEY_fromdata(from_ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }

cleanup:
  if (params) {
    for (OSSL_PARAM *param = params; param->key; param++)
      OPENSSL_cleanse(param->data, param->data_size);
  }
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  EVP_PKEY_CTX_free(from_ctx);
  EC_POINT_free(pub_pt);
  BN_clear_free(priv);
  BN_clear_free(order_minus_one);
  BN_clear_free(raw);
  BN_CTX_free(bn_ctx);
  EC_GROUP_free(group);
  return pkey;
}

static bool compute_spki_sha256(EVP_PKEY *pkey,
                                uint8_t out[QLINQ_VPN_SPKI_SHA256_BYTES]) {
  unsigned char *der = NULL;
  int len = i2d_PUBKEY(pkey, &der);
  if (len <= 0) {
    OPENSSL_free(der);
    return false;
  }
  SHA256(der, (size_t)len, out);
  OPENSSL_free(der);
  return true;
}

static bool add_ext(X509 *issuer, X509 *subject, int nid, const char *val) {
  X509V3_CTX ctx;
  X509V3_set_ctx_nodb(&ctx);
  X509V3_set_ctx(&ctx, issuer, subject, NULL, NULL, 0);
  X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, (char *)val);
  if (!ext)
    return false;
  bool ok = X509_add_ext(subject, ext, -1) == 1;
  X509_EXTENSION_free(ext);
  return ok;
}

static X509 *build_x509(EVP_PKEY *subj_key, const char *cn, X509 *issuer_cert,
                        EVP_PKEY *issuer_key, const uint8_t serial_bytes[16],
                        bool is_ca, bool is_server, const char *san_str) {
  X509 *x = X509_new();
  BIGNUM *bn = BN_bin2bn(serial_bytes, 16, NULL);
  if (!x || !bn) {
    X509_free(x);
    BN_free(bn);
    return NULL;
  }
  /* force positive MSB < 0x80 for strict ASN.1 serial encoding */
  BN_clear_bit(bn, 127);
  BN_set_bit(bn, 126);

  if (!X509_set_version(x, 2) ||
      !BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) ||
      !ASN1_TIME_set_string(X509_getm_notBefore(x), "20240101000000Z") ||
      !ASN1_TIME_set_string(X509_getm_notAfter(x), "20991231235959Z") ||
      !X509_set_pubkey(x, subj_key))
    goto fail;

  X509_NAME *name = X509_get_subject_name(x);
  if (!name ||
      !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                  (const unsigned char *)cn, -1, -1, 0))
    goto fail;

  X509 *ca_ref = issuer_cert ? issuer_cert : x;
  if (!X509_set_issuer_name(x, X509_get_subject_name(ca_ref)))
    goto fail;

  if (is_ca) {
    if (!add_ext(ca_ref, x, NID_basic_constraints, "critical,CA:TRUE") ||
        !add_ext(ca_ref, x, NID_key_usage,
                 "critical,digitalSignature,keyCertSign,cRLSign") ||
        !add_ext(ca_ref, x, NID_subject_key_identifier, "hash"))
      goto fail;
  } else {
    if (!add_ext(ca_ref, x, NID_basic_constraints, "critical,CA:FALSE") ||
        !add_ext(ca_ref, x, NID_key_usage, "critical,digitalSignature") ||
        !add_ext(ca_ref, x, NID_ext_key_usage,
                 is_server ? "serverAuth" : "clientAuth") ||
        !add_ext(ca_ref, x, NID_subject_key_identifier, "hash") ||
        !add_ext(ca_ref, x, NID_authority_key_identifier, "keyid:always"))
      goto fail;
    if (san_str && *san_str &&
        !add_ext(ca_ref, x, NID_subject_alt_name, san_str))
      goto fail;
  }

  if (X509_sign(x, issuer_key, EVP_sha256()) <= 0)
    goto fail;

  BN_free(bn);
  return x;

fail:
  BN_free(bn);
  X509_free(x);
  return NULL;
}

static bool bio_take_pem(BIO *bio, bool sensitive, uint8_t **out,
                         size_t *out_len) {
  BUF_MEM *bm = NULL;
  BIO_get_mem_ptr(bio, &bm);
  if (!bm || !bm->data || bm->length == 0) {
    BIO_free(bio);
    return false;
  }
  uint8_t *copy = malloc(bm->length);
  if (!copy) {
    if (sensitive)
      OPENSSL_cleanse(bm->data, bm->length);
    BIO_free(bio);
    return false;
  }
  memcpy(copy, bm->data, bm->length);
  *out = copy;
  *out_len = bm->length;
  if (sensitive)
    OPENSSL_cleanse(bm->data, bm->length);
  BIO_free(bio);
  return true;
}

static bool x509_to_pem(X509 *cert, uint8_t **out, size_t *out_len) {
  BIO *bio = BIO_new(BIO_s_mem());
  if (!bio)
    return false;
  if (PEM_write_bio_X509(bio, cert) != 1) {
    BIO_free(bio);
    return false;
  }
  return bio_take_pem(bio, false, out, out_len);
}

static bool pkey_to_pem(EVP_PKEY *key, uint8_t **out, size_t *out_len) {
  BIO *bio = BIO_new(BIO_s_mem());
  if (!bio)
    return false;
  if (PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) != 1) {
    BUF_MEM *bm = NULL;
    BIO_get_mem_ptr(bio, &bm);
    if (bm && bm->data && bm->length > 0)
      OPENSSL_cleanse(bm->data, bm->length);
    BIO_free(bio);
    return false;
  }
  return bio_take_pem(bio, true, out, out_len);
}

static void free_pem_buf(uint8_t **buf, size_t *len) {
  if (*buf) {
    if (*len > 0)
      OPENSSL_cleanse(*buf, *len);
    free(*buf);
    *buf = NULL;
  }
  *len = 0;
}

bool qlinq_vpn_credentials_create(const uint8_t master_key[QLINQ_VPN_KEY_BYTES],
                                  qlinq_vpn_role_t role,
                                  qlinq_vpn_credentials_t *out, char *err_buf,
                                  size_t err_cap) {
  if (!master_key || !out || key_is_zero(master_key) ||
      (role != QLINQ_VPN_ROLE_CLIENT && role != QLINQ_VPN_ROLE_SERVER)) {
    set_err(err_buf, err_cap, "invalid or unprovisioned VPN key");
    return false;
  }
  memset(out, 0, sizeof(*out));

  if (!hkdf_expand_label(master_key, "qlinq-vpn-v1-auth-token", out->auth_token,
                         sizeof(out->auth_token))) {
    set_err(err_buf, err_cap, "HKDF auth token derivation failed");
    qlinq_vpn_credentials_destroy(out);
    return false;
  }

  uint8_t serials[48];
  if (!hkdf_expand_label(master_key, "qlinq-vpn-v1-cert-serials", serials,
                         sizeof(serials))) {
    set_err(err_buf, err_cap, "HKDF serial derivation failed");
    OPENSSL_cleanse(serials, sizeof(serials));
    qlinq_vpn_credentials_destroy(out);
    return false;
  }

  EVP_PKEY *ca_key = derive_p256_key(master_key, "qlinq-vpn-v1-ca-p256");
  EVP_PKEY *srv_key = derive_p256_key(master_key, "qlinq-vpn-v1-server-p256");
  EVP_PKEY *cli_key = derive_p256_key(master_key, "qlinq-vpn-v1-client-p256");
  X509 *ca_cert = NULL;
  X509 *own_cert = NULL;
  bool ok = false;

  if (!ca_key || !srv_key || !cli_key) {
    set_err(err_buf, err_cap, "failed to derive deterministic P-256 keys");
    goto cleanup;
  }

  if (!compute_spki_sha256(role == QLINQ_VPN_ROLE_SERVER ? cli_key : srv_key,
                           out->expected_peer_spki_sha256)) {
    set_err(err_buf, err_cap, "failed to hash expected peer public key");
    goto cleanup;
  }

  ca_cert = build_x509(ca_key, "qlinq-vpn-ca", NULL, ca_key, serials, true,
                       false, NULL);
  if (!ca_cert) {
    set_err(err_buf, err_cap, "failed to construct deterministic CA cert");
    goto cleanup;
  }

  if (role == QLINQ_VPN_ROLE_SERVER) {
    own_cert =
        build_x509(srv_key, "qlinq-vpn-server", ca_cert, ca_key, serials + 16,
                   false, true, "DNS:" QLINQ_VPN_TLS_SERVER_NAME);
  } else {
    own_cert =
        build_x509(cli_key, "qlinq-vpn-client", ca_cert, ca_key, serials + 32,
                   false, false, "DNS:qlinq-vpn-client.internal");
  }
  if (!own_cert) {
    set_err(err_buf, err_cap, "failed to construct leaf certificate");
    goto cleanup;
  }

  if (!x509_to_pem(ca_cert, &out->ca_cert_pem, &out->ca_cert_pem_len) ||
      !x509_to_pem(own_cert, &out->cert_pem, &out->cert_pem_len) ||
      !pkey_to_pem(role == QLINQ_VPN_ROLE_SERVER ? srv_key : cli_key,
                   &out->key_pem, &out->key_pem_len)) {
    set_err(err_buf, err_cap, "failed to encode in-memory TLS credentials");
    goto cleanup;
  }

  ok = true;

cleanup:
  OPENSSL_cleanse(serials, sizeof(serials));
  X509_free(own_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(cli_key);
  EVP_PKEY_free(srv_key);
  EVP_PKEY_free(ca_key);
  ERR_clear_error();
  if (!ok)
    qlinq_vpn_credentials_destroy(out);
  return ok;
}

void qlinq_vpn_credentials_clear_pem(qlinq_vpn_credentials_t *creds) {
  if (!creds)
    return;
  free_pem_buf(&creds->key_pem, &creds->key_pem_len);
  free_pem_buf(&creds->cert_pem, &creds->cert_pem_len);
  free_pem_buf(&creds->ca_cert_pem, &creds->ca_cert_pem_len);
}

void qlinq_vpn_credentials_destroy(qlinq_vpn_credentials_t *creds) {
  if (!creds)
    return;
  qlinq_vpn_credentials_clear_pem(creds);
  OPENSSL_cleanse(creds, sizeof(*creds));
}
