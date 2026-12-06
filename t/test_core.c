#include "qlinq_vpn.h"
#include "crypto.h"
#include "os.h"
#include "../clients/ios/QlinqVPNTunnel/QlinqVpnBridge.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <openssl/pem.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  uint8_t last_pkt[QLINQ_VPN_MAX_PACKET_SIZE];
  size_t last_len;
  size_t count;
} rx_box_t;

static void box_init(rx_box_t *b) {
  memset(b, 0, sizeof(*b));
  pthread_mutex_init(&b->mu, NULL);
  pthread_cond_init(&b->cv, NULL);
}

static void box_destroy(rx_box_t *b) {
  pthread_cond_destroy(&b->cv);
  pthread_mutex_destroy(&b->mu);
}

static void on_rx_packet(const uint8_t *pkt, size_t len, void *ud) {
  rx_box_t *b = ud;
  pthread_mutex_lock(&b->mu);
  if (len <= sizeof(b->last_pkt)) {
    memcpy(b->last_pkt, pkt, len);
    b->last_len = len;
    b->count++;
    pthread_cond_broadcast(&b->cv);
  }
  pthread_mutex_unlock(&b->mu);
}

typedef struct {
  rx_box_t rx;
  pthread_mutex_t mu;
  pthread_cond_t cv;
  bool saw_connected;
  bool saw_reconnecting;
} ios_test_ctx_t;

static void on_ios_rx_packet(const uint8_t *pkt, size_t len, int af, void *ud) {
  (void)af;
  ios_test_ctx_t *ctx = ud;
  on_rx_packet(pkt, len, &ctx->rx);
}

static void on_ios_state(int state, const char *detail, void *ud) {
  (void)detail;
  ios_test_ctx_t *ctx = ud;
  pthread_mutex_lock(&ctx->mu);
  if (state == QLINQ_VPN_STATE_CONNECTED)
    ctx->saw_connected = true;
  if (state == QLINQ_VPN_STATE_RECONNECTING)
    ctx->saw_reconnecting = true;
  pthread_cond_broadcast(&ctx->cv);
  pthread_mutex_unlock(&ctx->mu);
}

static bool box_wait_count(rx_box_t *b, size_t target, uint32_t timeout_ms) {
  struct timespec dl;
  clock_gettime(CLOCK_REALTIME, &dl);
  dl.tv_sec += timeout_ms / 1000U;
  dl.tv_nsec += (long)(timeout_ms % 1000U) * 1000000L;
  if (dl.tv_nsec >= 1000000000L) {
    dl.tv_sec++;
    dl.tv_nsec -= 1000000000L;
  }
  pthread_mutex_lock(&b->mu);
  while (b->count < target) {
    if (pthread_cond_timedwait(&b->cv, &b->mu, &dl) != 0)
      break;
  }
  bool ok = (b->count >= target);
  pthread_mutex_unlock(&b->mu);
  return ok;
}

static uint16_t ones_complement_sum(const uint8_t *buf, size_t len,
                                    uint32_t acc) {
  for (size_t i = 0; i + 1 < len; i += 2)
    acc += (uint32_t)((buf[i] << 8) | buf[i + 1]);
  if (len & 1U)
    acc += (uint32_t)(buf[len - 1] << 8);
  while (acc >> 16)
    acc = (acc & 0xffffU) + (acc >> 16);
  return (uint16_t)(~acc & 0xffffU);
}

static size_t build_ipv4_tcp_syn(uint8_t *out, uint16_t mss) {
  memset(out, 0, 44);
  out[0] = 0x45;
  out[2] = 0;
  out[3] = 44;
  out[8] = 64;
  out[9] = 6;
  out[12] = 192;
  out[13] = 168;
  out[14] = 192;
  out[15] = 1;
  out[16] = 192;
  out[17] = 168;
  out[18] = 192;
  out[19] = 254;
  uint16_t ip_csum = ones_complement_sum(out, 20, 0);
  out[10] = (uint8_t)(ip_csum >> 8);
  out[11] = (uint8_t)(ip_csum & 0xffU);

  uint8_t *tcp = out + 20;
  tcp[0] = 0xc0;
  tcp[1] = 0x01;
  tcp[2] = 0x01;
  tcp[3] = 0xbb;
  tcp[12] = 0x60;
  tcp[13] = 0x02;
  tcp[14] = 0xff;
  tcp[15] = 0xff;
  tcp[20] = 2;
  tcp[21] = 4;
  tcp[22] = (uint8_t)(mss >> 8);
  tcp[23] = (uint8_t)(mss & 0xffU);

  uint32_t pseudo = 0;
  for (int i = 12; i < 20; i += 2)
    pseudo += (uint32_t)((out[i] << 8) | out[i + 1]);
  pseudo += 6U + 24U;
  uint16_t tcp_csum = ones_complement_sum(tcp, 24, pseudo);
  tcp[16] = (uint8_t)(tcp_csum >> 8);
  tcp[17] = (uint8_t)(tcp_csum & 0xffU);
  return 44;
}

static uint32_t ipv4_tcp_pseudo_sum(const uint8_t *pkt, size_t tcp_len) {
  uint32_t pseudo = 6U + (uint32_t)tcp_len;
  for (size_t i = 12; i < 20; i += 2)
    pseudo += (uint32_t)((pkt[i] << 8) | pkt[i + 1]);
  return pseudo;
}

static uint32_t ipv6_tcp_pseudo_sum(const uint8_t *pkt, size_t tcp_len) {
  uint32_t pseudo = 6U + (uint32_t)tcp_len;
  for (size_t i = 8; i < 40; i += 2)
    pseudo += (uint32_t)((pkt[i] << 8) | pkt[i + 1]);
  return pseudo;
}

static void test_packet_boundaries(void) {
  uint8_t pkt[96], original[96], v4[64];
  size_t v4_len = build_ipv4_tcp_syn(v4, 1460);

  /* single NOP puts MSS on an odd checksum word boundary */
  memcpy(pkt, v4, v4_len);
  memmove(pkt + 41, pkt + 40, 4);
  pkt[40] = 1;
  memset(pkt + 45, 0, 3);
  pkt[3] = 48;
  pkt[32] = 0x70;
  pkt[36] = pkt[37] = 0;
  uint16_t checksum =
      ones_complement_sum(pkt + 20, 28, ipv4_tcp_pseudo_sum(pkt, 28));
  pkt[36] = (uint8_t)(checksum >> 8);
  pkt[37] = (uint8_t)checksum;
  assert(ones_complement_sum(pkt + 20, 28, ipv4_tcp_pseudo_sum(pkt, 28)) == 0);
  qlinq_vpn_clamp_tcp_mss(pkt, 48, 1380);
  assert(((pkt[43] << 8) | pkt[44]) == 1340);
  assert(ones_complement_sum(pkt + 20, 28, ipv4_tcp_pseudo_sum(pkt, 28)) == 0);

  /* IPv6 pseudo-header and 60-byte header budget */
  memset(pkt, 0, sizeof(pkt));
  pkt[0] = 0x60;
  pkt[5] = 24;
  pkt[6] = 6;
  pkt[7] = 64;
  assert(inet_pton(AF_INET6, "2001:db8::1", pkt + 8) == 1);
  assert(inet_pton(AF_INET6, "2001:db8::2", pkt + 24) == 1);
  memcpy(pkt + 40, v4 + 20, 24);
  pkt[56] = pkt[57] = 0;
  checksum = ones_complement_sum(pkt + 40, 24, ipv6_tcp_pseudo_sum(pkt, 24));
  pkt[56] = (uint8_t)(checksum >> 8);
  pkt[57] = (uint8_t)checksum;
  assert(qlinq_vpn_ip_packet_version(pkt, 64) == 6);
  qlinq_vpn_clamp_tcp_mss(pkt, 64, 1380);
  assert(((pkt[62] << 8) | pkt[63]) == 1320);
  assert(ones_complement_sum(pkt + 40, 24, ipv6_tcp_pseudo_sum(pkt, 24)) == 0);
  assert(qlinq_vpn_ip_packet_len(pkt, 63) == 0);

  /* leave IPv6 extension headers and fragments untouched */
  memmove(pkt + 48, pkt + 40, 24);
  memset(pkt + 40, 0, 8);
  pkt[5] = 32;
  pkt[6] = 0;
  pkt[40] = 6;
  memcpy(original, pkt, 72);
  qlinq_vpn_clamp_tcp_mss(pkt, 72, 1280);
  assert(memcmp(pkt, original, 72) == 0);
  pkt[6] = 44;
  pkt[43] = 1;
  memcpy(original, pkt, 72);
  qlinq_vpn_clamp_tcp_mss(pkt, 72, 1280);
  assert(memcmp(pkt, original, 72) == 0);

  static const uint16_t fragment_fields[] = {0x2000, 0x0001, 0x2001};
  for (size_t i = 0; i < sizeof(fragment_fields) / sizeof(fragment_fields[0]);
       i++) {
    memcpy(pkt, v4, v4_len);
    pkt[6] = (uint8_t)(fragment_fields[i] >> 8);
    pkt[7] = (uint8_t)fragment_fields[i];
    memcpy(original, pkt, v4_len);
    qlinq_vpn_clamp_tcp_mss(pkt, v4_len, 1280);
    assert(memcmp(pkt, original, v4_len) == 0);
  }

  /* truncated headers and malformed options must not mutate packets */
  for (size_t len = 0; len < v4_len; len++) {
    memcpy(pkt, v4, v4_len);
    qlinq_vpn_clamp_tcp_mss(pkt, len, 1280);
    assert(memcmp(pkt, v4, v4_len) == 0);
  }
  static const uint8_t bad_option_lengths[] = {0, 1, 5, 255};
  for (size_t i = 0; i < sizeof(bad_option_lengths); i++) {
    memcpy(pkt, v4, v4_len);
    pkt[41] = bad_option_lengths[i];
    memcpy(original, pkt, v4_len);
    qlinq_vpn_clamp_tcp_mss(pkt, v4_len, 1280);
    assert(memcmp(pkt, original, v4_len) == 0);
  }
  memcpy(pkt, v4, v4_len);
  pkt[32] = 0xf0;
  memcpy(original, pkt, v4_len);
  qlinq_vpn_clamp_tcp_mss(pkt, v4_len, 1280);
  assert(memcmp(pkt, original, v4_len) == 0);
  printf("ok 7 - IPv6, fragment, TCP option, and checksum boundaries\n");
}

static void test_keys_and_deterministic_mtls(void) {
  uint8_t k1[QLINQ_VPN_KEY_BYTES];
  uint8_t parsed[QLINQ_VPN_KEY_BYTES];
  char b64[45];
  char hex[65];
  char fp1[QLINQ_VPN_FINGERPRINT_HEX_LEN];
  char fp2[QLINQ_VPN_FINGERPRINT_HEX_LEN];

  char tmp_key[] = "/tmp/qlinq-vpn-test-key-XXXXXX";
  int fd = mkstemp(tmp_key);
  assert(fd >= 0);
  close(fd);
  unlink(tmp_key);

  assert(qlinq_vpn_genkey_file(tmp_key, k1));
  assert(!qlinq_vpn_genkey_file(tmp_key, parsed));
  struct stat key_stat;
  assert(stat(tmp_key, &key_stat) == 0);
  assert((key_stat.st_mode & 0777) == 0600);
  assert(qlinq_vpn_load_key(tmp_key, parsed));
  assert(memcmp(k1, parsed, QLINQ_VPN_KEY_BYTES) == 0);
  unlink(tmp_key);

  qlinq_vpn_encode_base64(k1, b64);
  assert(qlinq_vpn_parse_key_text(b64, parsed));
  assert(memcmp(k1, parsed, QLINQ_VPN_KEY_BYTES) == 0);

  /* reject existing symlinks and malformed or oversized key files */
  assert(symlink("/dev/null", tmp_key) == 0);
  assert(!qlinq_vpn_genkey_file(tmp_key, parsed));
  unlink(tmp_key);
  fd = open(tmp_key, O_WRONLY | O_CREAT | O_EXCL, 0600);
  assert(fd >= 0);
  char oversized[200];
  memset(oversized, ' ', sizeof(oversized));
  memcpy(oversized, b64, strlen(b64));
  oversized[sizeof(oversized) - 1] = '!';
  assert(write(fd, oversized, sizeof(oversized)) == sizeof(oversized));
  close(fd);
  assert(!qlinq_vpn_load_key(tmp_key, parsed));
  fd = open(tmp_key, O_WRONLY | O_TRUNC);
  assert(fd >= 0);
  char embedded_nul[48] = {0};
  memcpy(embedded_nul, b64, strlen(b64));
  embedded_nul[47] = '!';
  assert(write(fd, embedded_nul, sizeof(embedded_nul)) == sizeof(embedded_nul));
  close(fd);
  assert(!qlinq_vpn_load_key(tmp_key, parsed));
  unlink(tmp_key);

  qlinq_vpn_encode_hex(k1, QLINQ_VPN_KEY_BYTES, hex);
  assert(qlinq_vpn_parse_key_text(hex, parsed));
  assert(memcmp(k1, parsed, QLINQ_VPN_KEY_BYTES) == 0);

  assert(qlinq_vpn_key_fingerprint(k1, fp1));
  assert(qlinq_vpn_key_fingerprint(parsed, fp2));
  assert(strcmp(fp1, fp2) == 0);

  /* verify deterministic in-memory mTLS PEM derivation & SPKI SHA-256 pin */
  qlinq_vpn_credentials_t srv_c, cli_c, bad_c;
  char err[128] = {0};
  assert(qlinq_vpn_credentials_create(k1, QLINQ_VPN_ROLE_SERVER, &srv_c, err,
                                      sizeof(err)));
  assert(qlinq_vpn_credentials_create(k1, QLINQ_VPN_ROLE_CLIENT, &cli_c, err,
                                      sizeof(err)));
  assert(memcmp(srv_c.auth_token, cli_c.auth_token,
                QLINQ_VPN_AUTH_TOKEN_BYTES) == 0);
  assert(srv_c.ca_cert_pem && srv_c.ca_cert_pem_len > 0);
  assert(cli_c.ca_cert_pem && cli_c.ca_cert_pem_len > 0);
  assert(srv_c.cert_pem && srv_c.cert_pem_len > 0);
  assert(srv_c.key_pem && srv_c.key_pem_len > 0);
  assert(cli_c.cert_pem && cli_c.cert_pem_len > 0);
  assert(cli_c.key_pem && cli_c.key_pem_len > 0);

  uint8_t k_bad[QLINQ_VPN_KEY_BYTES];
  memcpy(k_bad, k1, QLINQ_VPN_KEY_BYTES);
  k_bad[0] ^= 0x01U;
  assert(qlinq_vpn_credentials_create(k_bad, QLINQ_VPN_ROLE_CLIENT, &bad_c, err,
                                      sizeof(err)));
  assert(memcmp(srv_c.auth_token, bad_c.auth_token,
                QLINQ_VPN_AUTH_TOKEN_BYTES) != 0);

  BIO *ca_bio = BIO_new_mem_buf(srv_c.ca_cert_pem, (int)srv_c.ca_cert_pem_len);
  assert(ca_bio);
  X509 *srv_ca = PEM_read_bio_X509(ca_bio, NULL, NULL, NULL);
  BIO_free(ca_bio);
  assert(srv_ca);
  EVP_PKEY *srv_ca_pub = X509_get_pubkey(srv_ca);
  assert(srv_ca_pub);

  BIO *bio = BIO_new_mem_buf(cli_c.cert_pem, (int)cli_c.cert_pem_len);
  assert(bio);
  X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
  BIO_free(bio);
  assert(cert);
  assert(X509_verify(cert, srv_ca_pub) == 1);
  unsigned char spki_digest[EVP_MAX_MD_SIZE];
  unsigned int spki_digest_len = 0;
  assert(ASN1_item_digest(ASN1_ITEM_rptr(X509_PUBKEY), EVP_sha256(),
                          X509_get_X509_PUBKEY(cert), spki_digest,
                          &spki_digest_len));
  assert(spki_digest_len == QLINQ_VPN_SPKI_SHA256_BYTES);
  assert(memcmp(srv_c.expected_peer_spki_sha256, spki_digest,
                QLINQ_VPN_SPKI_SHA256_BYTES) == 0);
  assert(memcmp(cli_c.expected_peer_spki_sha256, spki_digest,
                QLINQ_VPN_SPKI_SHA256_BYTES) != 0);
  assert(memcmp(bad_c.expected_peer_spki_sha256, spki_digest,
                QLINQ_VPN_SPKI_SHA256_BYTES) != 0);
  X509_free(cert);
  EVP_PKEY_free(srv_ca_pub);
  X509_free(srv_ca);

  qlinq_vpn_credentials_clear_pem(&srv_c);
  assert(!srv_c.ca_cert_pem && srv_c.ca_cert_pem_len == 0);
  assert(!srv_c.cert_pem && srv_c.cert_pem_len == 0);
  assert(!srv_c.key_pem && srv_c.key_pem_len == 0);
  assert(memcmp(srv_c.auth_token, cli_c.auth_token,
                QLINQ_VPN_AUTH_TOKEN_BYTES) == 0);

  qlinq_vpn_credentials_destroy(&srv_c);
  qlinq_vpn_credentials_destroy(&cli_c);
  qlinq_vpn_credentials_destroy(&bad_c);
  printf("ok 1 - key formats and deterministic mTLS derivation\n");
}

static void test_packet_and_mss_clamping(void) {
  char ip6[64];
  assert(qlinq_vpn_derive_ipv6_from_ipv4("192.168.192.1", ip6));
  assert(strcmp(ip6, "64:ff9b::c0a8:c001") == 0);

  uint8_t syn[64];
  size_t len = build_ipv4_tcp_syn(syn, 1460);
  assert(qlinq_vpn_ip_packet_version(syn, len) == 4);
  assert(qlinq_vpn_ip_packet_len(syn, len) == 44);

  qlinq_vpn_clamp_tcp_mss(syn, len, 1380);
  uint16_t clamped = (uint16_t)((syn[42] << 8) | syn[43]);
  assert(clamped == 1340);

  /* verify TCP checksum remains valid after in-place MSS clamp */
  uint32_t pseudo = 0;
  for (int i = 12; i < 20; i += 2)
    pseudo += (uint32_t)((syn[i] << 8) | syn[i + 1]);
  pseudo += 6U + 24U;
  assert(ones_complement_sum(syn + 20, 24, pseudo) == 0);
  printf("ok 2 - IPv4/IPv6 packet helpers and TCP MSS clamping\n");
}

static void test_tunnel_mode(qlinq_vpn_mode_t mode, uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  rx_box_t srv_rx, cli_rx;
  box_init(&srv_rx);
  box_init(&cli_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.mode = mode;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  /* verify handshake test succeeds with valid key and fails with wrong key */
  if (mode == QLINQ_VPN_MODE_FIXEDRATE || mode == QLINQ_VPN_MODE_AUTO) {
    qlinq_vpn_config_t probe_cfg;
    qlinq_vpn_config_init(&probe_cfg, QLINQ_VPN_ROLE_CLIENT);
    memcpy(probe_cfg.key, key, QLINQ_VPN_KEY_BYTES);
    snprintf(probe_cfg.server_host, sizeof(probe_cfg.server_host), "127.0.0.1");
    probe_cfg.port = port;
    probe_cfg.mode = mode;
    probe_cfg.multipath = false;
    probe_cfg.configure_os_network = false;
    probe_cfg.fwmark = 0;
    assert(qlinq_vpn_client_test(&probe_cfg, 5000, err, sizeof(err)) == 0);

    probe_cfg.key[7] ^= 0xffU;
    assert(qlinq_vpn_client_test(&probe_cfg, 3000, err, sizeof(err)) != 0);
  }

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "127.0.0.1");
  cli_cfg.port = port;
  cli_cfg.mode = mode;
  cli_cfg.multipath = false;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.tun_output = on_rx_packet;
  cli_cfg.tun_output_user_data = &cli_rx;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));
  assert(strcmp(qlinq_vpn_session_resolved_ip(cli), "127.0.0.1") == 0);

  uint8_t syn_pkt[64];
  size_t syn_len = build_ipv4_tcp_syn(syn_pkt, 1460);
  assert(qlinq_vpn_session_inject_packet(cli, syn_pkt, syn_len));
  assert(box_wait_count(&srv_rx, 1, 3000));
  assert(srv_rx.last_len == 44);
  uint16_t srv_mss =
      (uint16_t)((srv_rx.last_pkt[42] << 8) | srv_rx.last_pkt[43]);
  if (mode == QLINQ_VPN_MODE_RELIABLE || mode == QLINQ_VPN_MODE_AUTO)
    assert(srv_mss == 1340);
  else
    assert(srv_mss >= 1000 && srv_mss <= 1340);

  uint8_t reply_pkt[64];
  size_t reply_len = build_ipv4_tcp_syn(reply_pkt, 1420);
  assert(qlinq_vpn_session_inject_packet(srv, reply_pkt, reply_len));
  assert(box_wait_count(&cli_rx, 1, 3000));
  assert(cli_rx.last_len == 44);
  uint16_t cli_mss =
      (uint16_t)((cli_rx.last_pkt[42] << 8) | cli_rx.last_pkt[43]);
  if (mode == QLINQ_VPN_MODE_RELIABLE || mode == QLINQ_VPN_MODE_AUTO)
    assert(cli_mss == 1340);
  else
    assert(cli_mss >= 1000 && cli_mss <= 1340);

  qlinq_vpn_stats_t st;
  /* allow periodic stats sync to capture wire byte counters */
  struct timespec nap = {.tv_sec = 0, .tv_nsec = 60000000L};
  nanosleep(&nap, NULL);
  nanosleep(&nap, NULL);
  nanosleep(&nap, NULL);
  nanosleep(&nap, NULL);
  nanosleep(&nap, NULL);
  qlinq_vpn_session_get_stats(cli, &st);
  assert(st.connected);
  assert(!st.multipath_negotiated);
  assert(st.path_count >= 1);
  assert(st.active_paths >= 1);
  assert(st.paths[0].state == QLINQ_VPN_PATH_ACTIVE);
  assert(strcmp(st.paths[0].interface_name, "lo") == 0);
  assert(st.paths[0].tx_bytes > 0);
  assert(st.paths[0].rx_bytes > 0);

  char json_buf[2048];
  size_t jlen = qlinq_vpn_format_stats_json(&st, json_buf, sizeof(json_buf));
  assert(jlen > 0 && jlen < sizeof(json_buf));
  assert(strstr(json_buf, "\"interface\":\"lo\"") != NULL);
  assert(strstr(json_buf, "\"state\":\"active\"") != NULL);

  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&cli_rx);
  box_destroy(&srv_rx);
}

static void test_ios_bridge(uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  rx_box_t srv_rx;
  ios_test_ctx_t ios_ctx;
  memset(&ios_ctx, 0, sizeof(ios_ctx));
  box_init(&srv_rx);
  box_init(&ios_ctx.rx);
  pthread_mutex_init(&ios_ctx.mu, NULL);
  pthread_cond_init(&ios_ctx.cv, NULL);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  char resolved[128] = {0};
  qlinq_vpn_ios_handle_t *ios = qlinq_vpn_ios_start(
      "127.0.0.1", port, key, "reliable", false, 1380, on_ios_rx_packet,
      on_ios_state, &ios_ctx, err, sizeof(err));
  assert(ios != NULL);
  assert(qlinq_vpn_ios_wait_ready(ios, 5000, resolved, sizeof(resolved), err,
                                  sizeof(err)));
  assert(strcmp(resolved, "127.0.0.1") == 0);
  assert(qlinq_vpn_ios_is_connected(ios));
  assert(qlinq_vpn_ios_get_state(ios) == QLINQ_VPN_STATE_CONNECTED);
  pthread_mutex_lock(&ios_ctx.mu);
  assert(ios_ctx.saw_connected);
  pthread_mutex_unlock(&ios_ctx.mu);

  uint8_t pkt[64];
  size_t plen = build_ipv4_tcp_syn(pkt, 1460);
  assert(qlinq_vpn_ios_send_packet(ios, pkt, plen));
  assert(box_wait_count(&srv_rx, 1, 3000));

  assert(qlinq_vpn_session_inject_packet(srv, pkt, plen));
  assert(box_wait_count(&ios_ctx.rx, 1, 3000));

  char ios_json[2048];
  size_t ij_len = qlinq_vpn_ios_stats_json(ios, ios_json, sizeof(ios_json));
  assert(ij_len > 0 && strstr(ios_json, "\"connected\":true") != NULL);
  assert(strstr(ios_json, "\"paths\":[{") != NULL);

  /* stopping server must propagate RECONNECTING state through iOS bridge */
  qlinq_vpn_session_destroy(srv);
  struct timespec dl;
  clock_gettime(CLOCK_REALTIME, &dl);
  dl.tv_sec += 3;
  pthread_mutex_lock(&ios_ctx.mu);
  while (!ios_ctx.saw_reconnecting) {
    if (pthread_cond_timedwait(&ios_ctx.cv, &ios_ctx.mu, &dl) != 0)
      break;
  }
  bool got_reconnecting = ios_ctx.saw_reconnecting;
  pthread_mutex_unlock(&ios_ctx.mu);
  assert(got_reconnecting);
  assert(qlinq_vpn_ios_get_state(ios) == QLINQ_VPN_STATE_RECONNECTING);
  assert(!qlinq_vpn_ios_is_connected(ios));

  qlinq_vpn_ios_stop(ios);
  pthread_cond_destroy(&ios_ctx.cv);
  pthread_mutex_destroy(&ios_ctx.mu);
  box_destroy(&ios_ctx.rx);
  box_destroy(&srv_rx);
  printf("ok 4 - iOS C bridge packet flow and native state propagation\n");
}

static void test_iface_loop_filter(void) {
  qlinq_vpn_config_t cfg;
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_CLIENT);
  snprintf(cfg.tun_name, sizeof(cfg.tun_name), "corp0");

  /* allow physical wifi, ethernet, and non-loopback "lo*" names */
  assert(qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", "192.168.1.50", IFF_UP));
  assert(
      qlinq_vpn_iface_allowed(&cfg, "vpn0", "wlan0", "2001:db8::42", IFF_UP));
  assert(qlinq_vpn_iface_allowed(&cfg, "vpn0", "en0", "10.0.1.15", IFF_UP));
  assert(qlinq_vpn_iface_allowed(&cfg, "vpn0", "lon0", "172.16.4.9", IFF_UP));

  /* cellular raw-IP bearers allowed even with IFF_POINTOPOINT */
  unsigned int ptp_up = IFF_UP | IFF_POINTOPOINT;
  assert(
      qlinq_vpn_iface_allowed(&cfg, "vpn0", "pdp_ip0", "100.64.10.2", ptp_up));
  assert(qlinq_vpn_iface_allowed(&cfg, "vpn0", "rmnet_data0", "2001:db8:1::9",
                                 ptp_up));
  assert(qlinq_vpn_iface_allowed(&cfg, "vpn0", "ccmni0", "100.80.1.3", ptp_up));
  assert(qlinq_vpn_iface_allowed(&cfg, "vpn0", "wwan0", "100.90.2.4", ptp_up));

  /* non-cellular IFF_POINTOPOINT tunnels rejected */
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "ppp0", "100.64.10.2", ptp_up));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth9", "100.64.10.2", ptp_up));

  /* self-tunnel loop guards: runtime name, configured name, and tunnel IPs */
  assert(
      !qlinq_vpn_iface_allowed(&cfg, "vpn0", "vpn0", "198.51.100.2", IFF_UP));
  assert(
      !qlinq_vpn_iface_allowed(&cfg, "vpn0", "corp0", "198.51.100.2", IFF_UP));
  assert(
      !qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", cfg.local_tun_ip, IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", cfg.local_tun_ip6,
                                  IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", "64:ff9b::0102:0304",
                                  IFF_UP));

  /* loopback, link-local, unspecified, and down interfaces rejected */
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "lo", "192.168.1.50", IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "lo0", "192.168.1.50", IFF_UP));
  assert(
      !qlinq_vpn_iface_allowed(&cfg, "vpn0", "lo:0", "192.168.1.50", IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", "127.0.0.1", IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", "::1", IFF_UP));
  assert(
      !qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", "169.254.12.34", IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", "fe80::1", IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", "192.168.1.50", 0));

  /* reject L2/L3 VPNs, overlays, IPsec/XFRM, CLAT, P2P, and bridges */
  static const char *const blocked[] = {"tun0",
                                        "utun4",
                                        "tap0",
                                        "vtap0",
                                        "ql0",
                                        "qlinqvpn0",
                                        "wg0",
                                        "zt0",
                                        "tailscale0",
                                        "ts0",
                                        "nebula0",
                                        "warp0",
                                        "CloudflareWARP",
                                        "xfrm0",
                                        "ipsec0",
                                        "vti0",
                                        "vxlan0",
                                        "geneve0",
                                        "gretap0",
                                        "gre0",
                                        "sit0",
                                        "gif0",
                                        "stf0",
                                        "enc0",
                                        "clat4",
                                        "v4-rmnet0",
                                        "r_rmnet0",
                                        "ims0",
                                        "dummy0",
                                        "awdl0",
                                        "llw0",
                                        "anpi0",
                                        "ap1",
                                        "bridge0",
                                        "docker0",
                                        "br-9a12",
                                        "veth42",
                                        "virbr0",
                                        "cni0",
                                        "flannel.1",
                                        "cali123",
                                        "podman0",
                                        "vmnet8"};
  for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
    assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", blocked[i], "10.20.30.40",
                                    IFF_UP));
  }

  /* explicit uplink allowlist permits custom WAN bridge while keeping loop
   * guards */
  snprintf(cfg.uplinks[0], sizeof(cfg.uplinks[0]), "br-wan");
  cfg.uplink_count = 1;
  assert(
      qlinq_vpn_iface_allowed(&cfg, "vpn0", "br-wan", "203.0.113.7", IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "eth0", "203.0.113.7", IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "br-wan", "br-wan", "203.0.113.7",
                                  IFF_UP));
  assert(!qlinq_vpn_iface_allowed(&cfg, "vpn0", "br-wan", cfg.local_tun_ip,
                                  IFF_UP));
  printf("ok 5 - multipath interface loop and overlay filter\n");
}

static void on_failure_state(qlinq_vpn_state_t state, const char *detail,
                             void *user_data) {
  (void)detail;
  if (state == QLINQ_VPN_STATE_FAILED)
    (*(unsigned *)user_data)++;
}

typedef struct {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  unsigned connected_count;
  unsigned reconnecting_count;
  unsigned failed_count;
  char last_detail[128];
} state_counter_t;

static void on_state_counter(qlinq_vpn_state_t state, const char *detail,
                             void *user_data) {
  state_counter_t *c = user_data;
  pthread_mutex_lock(&c->mu);
  if (state == QLINQ_VPN_STATE_CONNECTED)
    c->connected_count++;
  if (state == QLINQ_VPN_STATE_RECONNECTING)
    c->reconnecting_count++;
  if (state == QLINQ_VPN_STATE_FAILED) {
    c->failed_count++;
    snprintf(c->last_detail, sizeof(c->last_detail), "%s",
             detail ? detail : "");
  }
  pthread_cond_broadcast(&c->cv);
  pthread_mutex_unlock(&c->mu);
}

static void test_session_validation_and_cleanup(void) {
  qlinq_vpn_config_t cfg;
  char err[256] = {0};
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_CLIENT);
  assert(cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  cfg.configure_os_network = false;

  /* unprovisioned all-zero key must be rejected across entry points */
  snprintf(cfg.server_host, sizeof(cfg.server_host), "127.0.0.1");
  assert(!qlinq_vpn_session_start(&cfg, err, sizeof(err)));
  assert(strstr(err, "not provisioned") != NULL);
  assert(qlinq_vpn_client_test(&cfg, 1000, err, sizeof(err)) != 0);
  assert(qlinq_vpn_run(&cfg, NULL, err, sizeof(err)) != 0);

  uint8_t zero_parsed[QLINQ_VPN_KEY_BYTES];
  assert(!qlinq_vpn_parse_key_text(
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", zero_parsed));
  assert(!qlinq_vpn_parse_key_text(
      "0000000000000000000000000000000000000000000000000000000000000000",
      zero_parsed));

  assert(qlinq_vpn_genkey(cfg.key));
  memset(cfg.server_host, 0, sizeof(cfg.server_host));

  cfg.uplink_count = QLINQ_VPN_MAX_UPLINKS + 1;
  assert(!qlinq_vpn_session_start(&cfg, err, sizeof(err)));
  cfg.uplink_count = 0;
  memset(cfg.server_host, 'x', sizeof(cfg.server_host));
  assert(!qlinq_vpn_session_start(&cfg, err, sizeof(err)));
  memset(cfg.server_host, 0, sizeof(cfg.server_host));
  cfg.mode = (qlinq_vpn_mode_t)99;
  assert(!qlinq_vpn_session_start(&cfg, err, sizeof(err)));
  cfg.mode = QLINQ_VPN_MODE_RELIABLE;

  int tun_pipe[2];
  assert(pipe(tun_pipe) == 0);
  cfg.borrowed_tun_fd = tun_pipe[0];
  cfg.close_borrowed_tun = true;
  unsigned failures = 0;
  cfg.state_cb = on_failure_state;
  cfg.state_user_data = &failures;
  /* missing server host fails before TUN or credential init */
  qlinq_vpn_session_t *s = qlinq_vpn_session_start(&cfg, err, sizeof(err));
  assert(s);
  assert(!qlinq_vpn_session_wait_connected(s, 5000, err, sizeof(err)));
  qlinq_vpn_session_destroy(s);
  assert(failures == 1);
  assert(fcntl(tun_pipe[0], F_GETFD) == -1 && errno == EBADF);
  close(tun_pipe[1]);
  printf(
      "ok 6 - key provisioning, session validation, and descriptor cleanup\n");
}

static void test_delivery_mode_compatibility(uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  rx_box_t srv_rx, cli_rx;
  box_init(&srv_rx);
  box_init(&cli_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.mode = QLINQ_VPN_MODE_FIXEDRATE;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  /* connect valid fixedrate client first */
  qlinq_vpn_config_t good_cfg;
  qlinq_vpn_config_init(&good_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(good_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(good_cfg.server_host, sizeof(good_cfg.server_host), "127.0.0.1");
  good_cfg.port = port;
  good_cfg.mode = QLINQ_VPN_MODE_FIXEDRATE;
  good_cfg.multipath = false;
  good_cfg.configure_os_network = false;
  good_cfg.fwmark = 0;
  good_cfg.tun_output = on_rx_packet;
  good_cfg.tun_output_user_data = &cli_rx;

  qlinq_vpn_session_t *good_cli =
      qlinq_vpn_session_start(&good_cfg, err, sizeof(err));
  assert(good_cli != NULL);
  assert(qlinq_vpn_session_wait_connected(good_cli, 5000, err, sizeof(err)));

  /* mismatched handshake test must fail with mode mismatch */
  qlinq_vpn_config_t bad_cfg = good_cfg;
  bad_cfg.mode = QLINQ_VPN_MODE_RELIABLE;
  bad_cfg.tun_output = NULL;
  assert(qlinq_vpn_client_test(&bad_cfg, 3000, err, sizeof(err)) != 0);
  assert(strstr(err, "delivery mode") != NULL);
  bad_cfg.mode = QLINQ_VPN_MODE_AUTO;
  assert(qlinq_vpn_client_test(&bad_cfg, 3000, err, sizeof(err)) != 0);
  assert(strstr(err, "delivery mode") != NULL);
  bad_cfg.mode = QLINQ_VPN_MODE_RELIABLE;

  /* mismatched session must fail without ever reporting CONNECTED */
  state_counter_t bad_states = {0};
  pthread_mutex_init(&bad_states.mu, NULL);
  pthread_cond_init(&bad_states.cv, NULL);
  bad_cfg.state_cb = on_state_counter;
  bad_cfg.state_user_data = &bad_states;
  qlinq_vpn_session_t *bad_cli =
      qlinq_vpn_session_start(&bad_cfg, err, sizeof(err));
  assert(bad_cli != NULL);
  assert(!qlinq_vpn_session_wait_connected(bad_cli, 3000, err, sizeof(err)));
  assert(strstr(err, "delivery mode") != NULL);
  pthread_mutex_lock(&bad_states.mu);
  assert(bad_states.connected_count == 0);
  assert(bad_states.failed_count == 1);
  pthread_mutex_unlock(&bad_states.mu);
  qlinq_vpn_session_destroy(bad_cli);
  pthread_cond_destroy(&bad_states.cv);
  pthread_mutex_destroy(&bad_states.mu);

  /* original compatible client must still pass bidirectional traffic */
  uint8_t pkt[64];
  size_t plen = build_ipv4_tcp_syn(pkt, 1460);
  assert(qlinq_vpn_session_inject_packet(good_cli, pkt, plen));
  assert(box_wait_count(&srv_rx, 1, 3000));
  assert(qlinq_vpn_session_inject_packet(srv, pkt, plen));
  assert(box_wait_count(&cli_rx, 1, 3000));

  qlinq_vpn_session_destroy(good_cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&cli_rx);
  box_destroy(&srv_rx);
  printf("ok 8 - delivery-mode compatibility verified before Connected\n");
}

static void test_tun_fd_burst_retention(uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
  int sndbuf = 512 * 1024;
  (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
  (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf));

  rx_box_t srv_rx;
  box_init(&srv_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.mode = QLINQ_VPN_MODE_RELIABLE;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "127.0.0.1");
  cli_cfg.port = port;
  cli_cfg.mode = QLINQ_VPN_MODE_RELIABLE;
  cli_cfg.multipath = false;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.borrowed_tun_fd = sv[1];
  cli_cfg.close_borrowed_tun = true;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  const size_t total = 96U;
  uint8_t pkt[64];
  size_t plen = build_ipv4_tcp_syn(pkt, 1460);
  for (size_t i = 0; i < total; i++) {
    assert(write(sv[0], pkt, plen) == (ssize_t)plen);
  }
  assert(box_wait_count(&srv_rx, total, 5000));

  qlinq_vpn_stats_t st;
  qlinq_vpn_session_get_stats(cli, &st);
  assert(st.dropped_packets == 0);

  close(sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&srv_rx);
  printf("ok 9 - TUN descriptor forwarding retains packets without drops\n");
}

#ifdef __linux__
static qlinq_vpn_test_iface_t make_test_iface(const char *ip, uint32_t idx,
                                              const char *name) {
  qlinq_vpn_test_iface_t item;
  memset(&item, 0, sizeof(item));
  struct sockaddr_in *sin = (struct sockaddr_in *)&item.addr;
  sin->sin_family = AF_INET;
  assert(inet_pton(AF_INET, ip, &sin->sin_addr) == 1);
  item.ifindex = idx;
  snprintf(item.ifname, sizeof(item.ifname), "%s", name);
  return item;
}

static bool stats_has_addr(const qlinq_vpn_stats_t *st, const char *addr) {
  for (size_t i = 0; i < st->path_count; i++) {
    if (strcmp(st->paths[i].local_address, addr) == 0)
      return true;
  }
  return false;
}

static void test_multipath_handoff(uint16_t port) {
  /* probe whether alternate 127.0.0.x addresses are bindable on lo */
  int probe = socket(AF_INET, SOCK_DGRAM, 0);
  assert(probe >= 0);
  struct sockaddr_in test_sin;
  memset(&test_sin, 0, sizeof(test_sin));
  test_sin.sin_family = AF_INET;
  assert(inet_pton(AF_INET, "127.0.0.2", &test_sin.sin_addr) == 1);
  if (bind(probe, (const struct sockaddr *)&test_sin, sizeof(test_sin)) != 0) {
    close(probe);
    printf("ok 10 - SKIP multipath handoff test (127.0.0.2 not bindable)\n");
    return;
  }
  close(probe);

  uint32_t lo_idx = if_nametoindex("lo");
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  /* fill all 4 path slots: wildcard slot 0 + 3 discovered interfaces */
  qlinq_vpn_test_iface_t initial[3] = {
      make_test_iface("127.0.0.2", lo_idx, "lo"),
      make_test_iface("127.0.0.3", lo_idx, "lo"),
      make_test_iface("127.0.0.4", lo_idx, "lo"),
  };
  qlinq_vpn_test_set_ifaces(initial, 3, true);

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "127.0.0.1");
  cli_cfg.port = port;
  cli_cfg.multipath = true;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  qlinq_vpn_stats_t st;
  bool full = false;
  for (int i = 0; i < 30; i++) {
    qlinq_vpn_session_get_stats(cli, &st);
    if (st.path_count == 4 && stats_has_addr(&st, "127.0.0.2")) {
      assert(st.multipath_negotiated);
      full = true;
      break;
    }
    struct timespec nap = {.tv_sec = 0, .tv_nsec = 100000000L};
    nanosleep(&nap, NULL);
  }
  assert(full);

  /* replace 127.0.0.2 with 127.0.0.5; vanished slot must retire so .5 joins */
  qlinq_vpn_test_iface_t handoff[3] = {
      make_test_iface("127.0.0.3", lo_idx, "lo"),
      make_test_iface("127.0.0.4", lo_idx, "lo"),
      make_test_iface("127.0.0.5", lo_idx, "lo"),
  };
  qlinq_vpn_test_set_ifaces(handoff, 3, true);

  bool switched = false;
  for (int i = 0; i < 65; i++) {
    qlinq_vpn_session_get_stats(cli, &st);
    if (!stats_has_addr(&st, "127.0.0.2") && stats_has_addr(&st, "127.0.0.5")) {
      switched = true;
      break;
    }
    struct timespec nap = {.tv_sec = 0, .tv_nsec = 100000000L};
    nanosleep(&nap, NULL);
  }
  qlinq_vpn_test_set_ifaces(NULL, 0, false);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  assert(switched);
  printf("ok 10 - multipath scan retires vanished paths and admits handoff\n");
}
#endif

static void test_client_replacement_terminal(uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  rx_box_t srv_rx, cli1_rx, cli2_rx;
  box_init(&srv_rx);
  box_init(&cli1_rx);
  box_init(&cli2_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  state_counter_t cli1_states = {0};
  pthread_mutex_init(&cli1_states.mu, NULL);
  pthread_cond_init(&cli1_states.cv, NULL);

  qlinq_vpn_config_t cli1_cfg;
  qlinq_vpn_config_init(&cli1_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli1_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli1_cfg.server_host, sizeof(cli1_cfg.server_host), "127.0.0.1");
  cli1_cfg.port = port;
  cli1_cfg.multipath = false;
  cli1_cfg.configure_os_network = false;
  cli1_cfg.fwmark = 0;
  cli1_cfg.tun_output = on_rx_packet;
  cli1_cfg.tun_output_user_data = &cli1_rx;
  cli1_cfg.state_cb = on_state_counter;
  cli1_cfg.state_user_data = &cli1_states;

  qlinq_vpn_session_t *cli1 =
      qlinq_vpn_session_start(&cli1_cfg, err, sizeof(err));
  assert(cli1 != NULL);
  assert(qlinq_vpn_session_wait_connected(cli1, 5000, err, sizeof(err)));

  /* connect replacement client; displaced cli1 must fail terminally */
  qlinq_vpn_config_t cli2_cfg = cli1_cfg;
  cli2_cfg.tun_output_user_data = &cli2_rx;
  cli2_cfg.state_cb = NULL;
  cli2_cfg.state_user_data = NULL;
  qlinq_vpn_session_t *cli2 =
      qlinq_vpn_session_start(&cli2_cfg, err, sizeof(err));
  assert(cli2 != NULL);
  assert(qlinq_vpn_session_wait_connected(cli2, 5000, err, sizeof(err)));

  struct timespec dl;
  clock_gettime(CLOCK_REALTIME, &dl);
  dl.tv_sec += 3;
  pthread_mutex_lock(&cli1_states.mu);
  while (cli1_states.failed_count == 0) {
    if (pthread_cond_timedwait(&cli1_states.cv, &cli1_states.mu, &dl) != 0)
      break;
  }
  assert(cli1_states.failed_count >= 1);
  assert(cli1_states.reconnecting_count == 0);
  assert(strstr(cli1_states.last_detail, "replaced") != NULL);
  pthread_mutex_unlock(&cli1_states.mu);

  /* wait past initial reconnect backoff to ensure cli1 never steals cli2 */
  struct timespec settle = {.tv_sec = 0, .tv_nsec = 450000000L};
  nanosleep(&settle, NULL);

  qlinq_vpn_stats_t st1, st2;
  qlinq_vpn_session_get_stats(cli1, &st1);
  qlinq_vpn_session_get_stats(cli2, &st2);
  assert(!st1.connected && st1.reconnects == 0);
  assert(st2.connected);

  uint8_t pkt[64];
  size_t plen = build_ipv4_tcp_syn(pkt, 1460);
  assert(qlinq_vpn_session_inject_packet(cli2, pkt, plen));
  assert(box_wait_count(&srv_rx, 1, 3000));
  assert(qlinq_vpn_session_inject_packet(srv, pkt, plen));
  assert(box_wait_count(&cli2_rx, 1, 3000));

  qlinq_vpn_session_destroy(cli1);
  pthread_mutex_lock(&cli1_states.mu);
  assert(cli1_states.failed_count == 1);
  pthread_mutex_unlock(&cli1_states.mu);
  qlinq_vpn_session_destroy(cli2);
  qlinq_vpn_session_destroy(srv);
  pthread_cond_destroy(&cli1_states.cv);
  pthread_mutex_destroy(&cli1_states.mu);
  box_destroy(&cli2_rx);
  box_destroy(&cli1_rx);
  box_destroy(&srv_rx);
  printf("ok 11 - displaced client terminates without reconnect ping-pong\n");
}

static uint64_t test_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void test_permanent_tls_failure_no_retry(uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  qlinq_vpn_config_t bad_cfg;
  qlinq_vpn_config_init(&bad_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(bad_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  bad_cfg.key[0] ^= 0xffU;
  snprintf(bad_cfg.server_host, sizeof(bad_cfg.server_host), "127.0.0.1");
  bad_cfg.port = port;
  bad_cfg.multipath = false;
  bad_cfg.configure_os_network = false;
  bad_cfg.fwmark = 0;

  /* wrong key must fail handshake probe immediately without waiting 4s */
  uint64_t t0 = test_now_ms();
  assert(qlinq_vpn_client_test(&bad_cfg, 4000, err, sizeof(err)) != 0);
  uint64_t elapsed = test_now_ms() - t0;
  assert(elapsed < 1500ULL);
  assert(strstr(err, "timed out") == NULL);

  /* normal client session with wrong key must fail terminally once, no retries
   */
  state_counter_t states = {0};
  pthread_mutex_init(&states.mu, NULL);
  pthread_cond_init(&states.cv, NULL);
  bad_cfg.state_cb = on_state_counter;
  bad_cfg.state_user_data = &states;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&bad_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(!qlinq_vpn_session_wait_connected(cli, 3000, err, sizeof(err)));
  assert(strstr(err, "timed out") == NULL);

  struct timespec settle = {.tv_sec = 0, .tv_nsec = 400000000L};
  nanosleep(&settle, NULL);
  qlinq_vpn_stats_t st;
  qlinq_vpn_session_get_stats(cli, &st);
  assert(!st.connected && st.reconnects == 0);

  qlinq_vpn_session_destroy(cli);
  pthread_mutex_lock(&states.mu);
  assert(states.connected_count == 0);
  assert(states.reconnecting_count == 0);
  assert(states.failed_count == 1);
  pthread_mutex_unlock(&states.mu);

  qlinq_vpn_session_destroy(srv);
  pthread_cond_destroy(&states.cv);
  pthread_mutex_destroy(&states.mu);
  printf("ok 12 - permanent TLS key failure terminates once without retry\n");
}

static void test_spoofed_source_busy_and_detached_tun(uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
  int tiny = 4096;
  (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &tiny, sizeof(tiny));
  (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &tiny, sizeof(tiny));
  assert(qlinq_vpn_os_set_nonblocking(sv[0]));

  rx_box_t srv_rx;
  box_init(&srv_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.mode = QLINQ_VPN_MODE_RELIABLE;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  state_counter_t cli_states = {0};
  pthread_mutex_init(&cli_states.mu, NULL);
  pthread_cond_init(&cli_states.cv, NULL);

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "127.0.0.1");
  cli_cfg.port = port;
  cli_cfg.mode = QLINQ_VPN_MODE_RELIABLE;
  cli_cfg.multipath = false;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.borrowed_tun_fd = sv[1];
  cli_cfg.close_borrowed_tun = true;
  cli_cfg.state_cb = on_state_counter;
  cli_cfg.state_user_data = &cli_states;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  /* server must drop inner packets with spoofed source IPv4 */
  uint8_t spoof[64];
  size_t slen = build_ipv4_tcp_syn(spoof, 1460);
  spoof[12] = 10;
  spoof[13] = 99;
  spoof[14] = 99;
  spoof[15] = 99;
  assert(qlinq_vpn_session_inject_packet(cli, spoof, slen));

  uint8_t valid[64];
  size_t vlen = build_ipv4_tcp_syn(valid, 1460);
  assert(qlinq_vpn_session_inject_packet(cli, valid, vlen));
  assert(box_wait_count(&srv_rx, 1, 3000));
  assert(srv_rx.last_pkt[12] == 192 && srv_rx.last_pkt[15] == 1);

  /* burst packets from server into constrained client TUN buffer */
  const size_t burst = 64U;
  uint8_t big_pkt[512];
  memset(big_pkt, 0, sizeof(big_pkt));
  big_pkt[0] = 0x45;
  big_pkt[2] = (uint8_t)(sizeof(big_pkt) >> 8);
  big_pkt[3] = (uint8_t)(sizeof(big_pkt) & 0xffU);
  big_pkt[8] = 64;
  big_pkt[9] = 17;
  big_pkt[12] = 192;
  big_pkt[13] = 168;
  big_pkt[14] = 192;
  big_pkt[15] = 254;
  big_pkt[16] = 192;
  big_pkt[17] = 168;
  big_pkt[18] = 192;
  big_pkt[19] = 1;
  for (size_t i = 0; i < burst; i++)
    assert(qlinq_vpn_session_inject_packet(srv, big_pkt, sizeof(big_pkt)));

  size_t drained = 0;
  uint8_t rbuf[1024];
  uint64_t dl_ms = test_now_ms() + 3000ULL;
  while (drained < burst && test_now_ms() < dl_ms) {
    ssize_t n = read(sv[0], rbuf, sizeof(rbuf));
    if (n == (ssize_t)sizeof(big_pkt)) {
      drained++;
      continue;
    }
    struct timespec nap = {.tv_sec = 0, .tv_nsec = 10000000L};
    nanosleep(&nap, NULL);
  }
  assert(drained == burst);
  close(sv[0]);

  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);

  /* verify detached stream/pipe TUN propagates terminal FAILED instead of spin
   */
  int pfd[2];
  assert(pipe(pfd) == 0);
  srv = qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  state_counter_t det_states = {0};
  pthread_mutex_init(&det_states.mu, NULL);
  pthread_cond_init(&det_states.cv, NULL);
  cli_cfg.borrowed_tun_fd = pfd[0];
  cli_cfg.close_borrowed_tun = true;
  cli_cfg.state_user_data = &det_states;
  cli = qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  /* close write end of pipe to trigger EOF / POLLHUP on TUN fd */
  close(pfd[1]);
  struct timespec dl;
  clock_gettime(CLOCK_REALTIME, &dl);
  dl.tv_sec += 3;
  pthread_mutex_lock(&det_states.mu);
  while (det_states.failed_count == 0) {
    if (pthread_cond_timedwait(&det_states.cv, &det_states.mu, &dl) != 0)
      break;
  }
  assert(det_states.failed_count == 1);
  assert(strstr(det_states.last_detail, "TUN") != NULL);
  pthread_mutex_unlock(&det_states.mu);

  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  pthread_cond_destroy(&det_states.cv);
  pthread_mutex_destroy(&det_states.mu);
  pthread_cond_destroy(&cli_states.cv);
  pthread_mutex_destroy(&cli_states.mu);
  box_destroy(&srv_rx);
  printf("ok 13 - spoofed inner source filter, busy TUN queue, and detached "
         "TUN failure\n");
}

typedef struct {
  qlinq_vpn_ios_handle_t *h;
  bool ready;
} ios_wait_arg_t;

static void *ios_wait_worker(void *arg) {
  ios_wait_arg_t *w = arg;
  char ip[128] = {0};
  char err[256] = {0};
  w->ready =
      qlinq_vpn_ios_wait_ready(w->h, 8000, ip, sizeof(ip), err, sizeof(err));
  return NULL;
}

static void test_dns_deadline_and_ios_async_cancel(void) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  qlinq_vpn_test_set_resolve_delay_ms(400U);

  qlinq_vpn_config_t cfg;
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cfg.server_host, sizeof(cfg.server_host), "localhost");
  cfg.port = 29499;
  cfg.multipath = false;
  cfg.configure_os_network = false;
  cfg.fwmark = 0;

  char err[256] = {0};
  uint64_t t0 = test_now_ms();
  assert(qlinq_vpn_client_test(&cfg, 80U, err, sizeof(err)) != 0);
  uint64_t elapsed = test_now_ms() - t0;
  assert(elapsed < 300ULL);
  assert(strstr(err, "timed out") != NULL);

  /* iOS async cancellation must interrupt stalled DNS / readiness wait */
  t0 = test_now_ms();
  qlinq_vpn_ios_handle_t *ios =
      qlinq_vpn_ios_start("localhost", 29499, key, "fixedrate", false, 1380,
                          NULL, NULL, NULL, err, sizeof(err));
  assert(ios != NULL);
  ios_wait_arg_t warg = {.h = ios, .ready = true};
  pthread_t th;
  assert(pthread_create(&th, NULL, ios_wait_worker, &warg) == 0);
  struct timespec short_nap = {.tv_sec = 0, .tv_nsec = 30000000L};
  nanosleep(&short_nap, NULL);
  qlinq_vpn_ios_cancel(ios);
  assert(pthread_join(th, NULL) == 0);
  assert(!warg.ready);
  qlinq_vpn_ios_stop(ios);
  elapsed = test_now_ms() - t0;
  assert(elapsed < 300ULL);

  qlinq_vpn_test_set_resolve_delay_ms(0U);
  /* let detached test resolver threads complete cleanly before exit */
  struct timespec drain_nap = {.tv_sec = 0, .tv_nsec = 450000000L};
  nanosleep(&drain_nap, NULL);
  printf(
      "ok 14 - stalled DNS honors handshake deadline and async iOS cancel\n");
}

static void test_ipv6_resolution_and_tunnel(uint16_t port) {
  int probe6 = socket(AF_INET6, SOCK_DGRAM, 0);
  if (probe6 < 0) {
    printf("ok 15 - SKIP IPv6 resolution test (AF_INET6 unavailable)\n");
    return;
  }
  struct sockaddr_in6 sin6;
  memset(&sin6, 0, sizeof(sin6));
  sin6.sin6_family = AF_INET6;
  sin6.sin6_addr = in6addr_loopback;
  if (bind(probe6, (const struct sockaddr *)&sin6, sizeof(sin6)) != 0) {
    close(probe6);
    printf("ok 15 - SKIP IPv6 resolution test (::1 not bindable)\n");
    return;
  }
  close(probe6);

  char num_ip[128] = {0};
  struct sockaddr_storage ss;
  assert(qlinq_vpn_os_resolve_host("[::1]", port, num_ip, &ss, NULL));
  assert(strcmp(num_ip, "::1") == 0 && ss.ss_family == AF_INET6);
  assert(qlinq_vpn_os_resolve_host("::1", port, num_ip, &ss, NULL));
  assert(strcmp(num_ip, "::1") == 0 && ss.ss_family == AF_INET6);

  /* IPv6-only hostname (when present in /etc/hosts) must preserve AF_INET6 */
  if (qlinq_vpn_os_resolve_host("ip6-localhost", port, num_ip, &ss, NULL)) {
    assert(ss.ss_family == AF_INET6 && strchr(num_ip, '%') == NULL);
  }

  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  rx_box_t srv_rx, cli_rx;
  box_init(&srv_rx);
  box_init(&cli_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  assert(srv_cfg.mode == QLINQ_VPN_MODE_RELIABLE);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "::1");
  srv_cfg.port = port;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "[::1]");
  cli_cfg.port = port;
  cli_cfg.multipath = false;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.tun_output = on_rx_packet;
  cli_cfg.tun_output_user_data = &cli_rx;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));
  assert(strcmp(qlinq_vpn_session_resolved_ip(cli), "::1") == 0);

  uint8_t pkt[64];
  size_t plen = build_ipv4_tcp_syn(pkt, 1460);
  assert(qlinq_vpn_session_inject_packet(cli, pkt, plen));
  assert(box_wait_count(&srv_rx, 1, 3000));
  assert(qlinq_vpn_session_inject_packet(srv, pkt, plen));
  assert(box_wait_count(&cli_rx, 1, 3000));

  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&cli_rx);
  box_destroy(&srv_rx);
  printf("ok 15 - IPv6 server candidate preservation and end-to-end tunnel\n");
}

static size_t build_ipv4_l4_pkt(uint8_t *out, uint8_t proto, size_t total_len,
                                uint8_t src_last, uint8_t dst_last) {
  memset(out, 0x5a, total_len);
  memset(out, 0, 20);
  out[0] = 0x45;
  out[2] = (uint8_t)(total_len >> 8);
  out[3] = (uint8_t)(total_len & 0xffU);
  out[8] = 64;
  out[9] = proto;
  out[12] = 192;
  out[13] = 168;
  out[14] = 192;
  out[15] = src_last;
  out[16] = 192;
  out[17] = 168;
  out[18] = 192;
  out[19] = dst_last;
  uint16_t csum = ones_complement_sum(out, 20, 0);
  out[10] = (uint8_t)(csum >> 8);
  out[11] = (uint8_t)(csum & 0xffU);
  return total_len;
}

static void test_auto_mode_lane_routing(uint16_t port) {
  qlinq_vpn_mode_t parsed = QLINQ_VPN_MODE_FIXEDRATE;
  assert(qlinq_vpn_mode_parse("auto", &parsed) &&
         parsed == QLINQ_VPN_MODE_AUTO);
  assert(strcmp(qlinq_vpn_mode_name(QLINQ_VPN_MODE_AUTO), "auto") == 0);

  /* verify L3/L4 packet classifier across TCP, UDP, ICMP, and fragments */
  uint8_t p4[1500];
  build_ipv4_l4_pkt(p4, 6, 64, 1, 254);
  assert(qlinq_vpn_classify_packet(p4, 64) == QLINQ_VPN_PKT_STREAM);
  build_ipv4_l4_pkt(p4, 17, 120, 1, 254);
  assert(qlinq_vpn_classify_packet(p4, 120) == QLINQ_VPN_PKT_DATAGRAM);
  p4[6] = 0x20;
  p4[7] = 0x00;
  assert(qlinq_vpn_classify_packet(p4, 120) == QLINQ_VPN_PKT_STREAM);
  build_ipv4_l4_pkt(p4, 1, 64, 1, 254);
  assert(qlinq_vpn_classify_packet(p4, 64) == QLINQ_VPN_PKT_DATAGRAM);

  uint8_t p6[128];
  memset(p6, 0, sizeof(p6));
  p6[0] = 0x60;
  p6[5] = 24;
  p6[7] = 64;
  p6[6] = 6;
  assert(qlinq_vpn_classify_packet(p6, 64) == QLINQ_VPN_PKT_STREAM);
  p6[6] = 17;
  assert(qlinq_vpn_classify_packet(p6, 64) == QLINQ_VPN_PKT_DATAGRAM);
  p6[6] = 58;
  assert(qlinq_vpn_classify_packet(p6, 64) == QLINQ_VPN_PKT_DATAGRAM);
  p6[6] = 44;
  assert(qlinq_vpn_classify_packet(p6, 64) == QLINQ_VPN_PKT_STREAM);

  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  rx_box_t srv_rx, cli_rx;
  box_init(&srv_rx);
  box_init(&cli_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.mtu = 1460;
  srv_cfg.mode = QLINQ_VPN_MODE_AUTO;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  char err[256] = {0};
  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  /* single-track reliable client must be rejected by auto server */
  qlinq_vpn_config_t mismatch_cfg;
  qlinq_vpn_config_init(&mismatch_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(mismatch_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(mismatch_cfg.server_host, sizeof(mismatch_cfg.server_host),
           "127.0.0.1");
  mismatch_cfg.port = port;
  mismatch_cfg.mode = QLINQ_VPN_MODE_RELIABLE;
  mismatch_cfg.multipath = false;
  mismatch_cfg.configure_os_network = false;
  mismatch_cfg.fwmark = 0;
  assert(qlinq_vpn_client_test(&mismatch_cfg, 3000, err, sizeof(err)) != 0);
  assert(strstr(err, "delivery mode") != NULL);

  qlinq_vpn_config_t cli_cfg = mismatch_cfg;
  cli_cfg.mtu = 1460;
  cli_cfg.mode = QLINQ_VPN_MODE_AUTO;
  cli_cfg.tun_output = on_rx_packet;
  cli_cfg.tun_output_user_data = &cli_rx;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  /* 1. TCP goes over reliable stream lane (0 datagram objects recovered) */
  uint8_t syn[64];
  size_t syn_len = build_ipv4_tcp_syn(syn, 1460);
  assert(qlinq_vpn_session_inject_packet(cli, syn, syn_len));
  assert(box_wait_count(&srv_rx, 1, 3000));

  /* 2. UDP and ICMP fitting a single symbol go over datagram lane */
  build_ipv4_l4_pkt(p4, 17, 120, 1, 254);
  assert(qlinq_vpn_session_inject_packet(cli, p4, 120));
  build_ipv4_l4_pkt(p4, 1, 64, 1, 254);
  assert(qlinq_vpn_session_inject_packet(cli, p4, 64));
  assert(box_wait_count(&srv_rx, 3, 3000));

  /* 3. oversized UDP (> datagram symbol cap) spills cleanly to stream lane */
  build_ipv4_l4_pkt(p4, 17, 1440, 1, 254);
  assert(qlinq_vpn_session_inject_packet(cli, p4, 1440));
  assert(box_wait_count(&srv_rx, 4, 3000));
  assert(srv_rx.last_len == 1440);

  struct timespec settle = {.tv_sec = 0, .tv_nsec = 300000000L};
  nanosleep(&settle, NULL);
  qlinq_vpn_stats_t srv_st;
  qlinq_vpn_session_get_stats(srv, &srv_st);
  assert(srv_st.rx_packets == 4);
  assert(srv_st.dropped_packets == 0);
  assert(srv_st.fec_recovered == 2);

  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&cli_rx);
  box_destroy(&srv_rx);
  printf("ok 16 - auto mode splits TCP/oversized onto stream and UDP/ICMP onto "
         "datagram\n");
}

int main(void) {
  test_keys_and_deterministic_mtls();
  test_packet_and_mss_clamping();
  test_tunnel_mode(QLINQ_VPN_MODE_FIXEDRATE, 29441);
  test_tunnel_mode(QLINQ_VPN_MODE_DATAGRAM, 29442);
  test_tunnel_mode(QLINQ_VPN_MODE_RATELESS, 29443);
  test_tunnel_mode(QLINQ_VPN_MODE_RELIABLE, 29444);
  test_tunnel_mode(QLINQ_VPN_MODE_AUTO, 29453);
  printf("ok 3 - end-to-end encrypted tunnel (fixedrate, datagram, rateless, "
         "reliable, auto)\n");
  test_ios_bridge(29445);
  test_iface_loop_filter();
  test_session_validation_and_cleanup();
  test_packet_boundaries();
  test_delivery_mode_compatibility(29446);
  test_tun_fd_burst_retention(29447);
#ifdef __linux__
  test_multipath_handoff(29448);
#endif
  test_client_replacement_terminal(29449);
  test_permanent_tls_failure_no_retry(29450);
  test_spoofed_source_busy_and_detached_tun(29451);
  test_dns_deadline_and_ios_async_cancel();
  test_ipv6_resolution_and_tunnel(29452);
  test_auto_mode_lane_routing(29454);
  return 0;
}
