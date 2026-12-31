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
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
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

  char json_buf[8192];
  size_t jlen = qlinq_vpn_format_stats_json(&st, json_buf, sizeof(json_buf));
  assert(jlen > 0 && jlen < sizeof(json_buf));
  assert(strstr(json_buf, "\"interface\":\"lo\"") != NULL);
  assert(strstr(json_buf, "\"state\":\"active\"") != NULL);
  assert(strstr(json_buf, "\"fec_pending_objects\":") != NULL);
  assert(strstr(json_buf, "\"fec_oldest_pending_age_ms\":") != NULL);
  assert(strstr(json_buf, "\"fec_assembly_ms_total\":") != NULL);
  assert(strstr(json_buf, "\"fec_assembly_ms_max\":") != NULL);
  assert(strstr(json_buf, "\"datagram_admission_waits\":") != NULL);
  assert(strstr(json_buf, "\"datagram_admission_wait_max_ns\":") != NULL);
  assert(strstr(json_buf, "\"publish_backpressure\":") != NULL);
  assert(strstr(json_buf, "\"repair_requests_sent\":") != NULL);
  assert(strstr(json_buf, "\"recovery_checkpoints_pending\":") != NULL);
  assert(strstr(json_buf, "\"tls_group\":") != NULL);
  assert(strstr(json_buf, "\"egress_confined\":") != NULL);
  assert(strstr(json_buf, "\"ewma_latency_ms\":") != NULL);
  assert(st.tls_group[0] != '\0');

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

typedef struct {
  atomic_int protect_calls;
  atomic_int bind_calls;
} test_sock_hooks_t;

static int test_protect_fd_cb(int fd, void *user_data) {
  test_sock_hooks_t *h = user_data;
  if (fd < 0)
    return -1;
  atomic_fetch_add(&h->protect_calls, 1);
  return 0;
}

static int test_bind_iface_cb(int fd, const char *ifname, void *user_data) {
  test_sock_hooks_t *h = user_data;
  if (fd < 0 || !ifname || !*ifname)
    return -1;
  atomic_fetch_add(&h->bind_calls, 1);
  return 0;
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
    printf(
        "ok 10 - SKIP multipath socket-hook test (127.0.0.2 not bindable)\n");
    return;
  }
  close(probe);

  uint32_t lo_idx = if_nametoindex("lo");
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  rx_box_t srv_rx;
  box_init(&srv_rx);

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

  /* fill all 4 path slots: wildcard slot 0 + 3 alternate addresses */
  qlinq_vpn_test_iface_t initial[3] = {
      make_test_iface("127.0.0.2", lo_idx, "lo"),
      make_test_iface("127.0.0.3", lo_idx, "lo"),
      make_test_iface("127.0.0.4", lo_idx, "lo"),
  };
  qlinq_vpn_test_set_ifaces(initial, 3, true);

  test_sock_hooks_t hooks;
  atomic_init(&hooks.protect_calls, 0);
  atomic_init(&hooks.bind_calls, 0);

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "127.0.0.1");
  cli_cfg.port = port;
  cli_cfg.multipath = true;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.protect_fd = test_protect_fd_cb;
  cli_cfg.protect_user_data = &hooks;
  cli_cfg.bind_iface = test_bind_iface_cb;
  cli_cfg.bind_iface_user_data = &hooks;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  qlinq_vpn_stats_t st;
  bool full = false;
  for (int i = 0; i < 30; i++) {
    qlinq_vpn_session_get_stats(cli, &st);
    if (st.path_count == 4 && stats_has_addr(&st, "127.0.0.2") &&
        stats_has_addr(&st, "127.0.0.3") && stats_has_addr(&st, "127.0.0.4")) {
      assert(st.multipath_negotiated);
      full = true;
      break;
    }
    struct timespec nap = {.tv_sec = 0, .tv_nsec = 100000000L};
    nanosleep(&nap, NULL);
  }
  assert(full);
  assert(atomic_load(&hooks.protect_calls) >= 4);
  assert(atomic_load(&hooks.bind_calls) >= 3);

  uint8_t pkt[96];
  size_t pkt_len = build_ipv4_tcp_syn(pkt, 1460);
  assert(qlinq_vpn_session_inject_packet(cli, pkt, pkt_len));
  assert(box_wait_count(&srv_rx, 1, 3000));

  qlinq_vpn_test_set_ifaces(NULL, 0, false);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&srv_rx);
  printf("ok 10 - multipath socket hooks and 4-path tunnel via qlinq.h\n");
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

  /* TLS policy mismatch (require-hybrid vs classical) must also terminate once
   * without retry (0x31 protocol close when hybrid is available, or init fail)
   */
  qlinq_vpn_config_t pq_cfg;
  qlinq_vpn_config_init(&pq_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(pq_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(pq_cfg.server_host, sizeof(pq_cfg.server_host), "127.0.0.1");
  pq_cfg.port = port;
  pq_cfg.pq = QLINQ_VPN_PQ_REQUIRE_HYBRID;
  pq_cfg.multipath = false;
  pq_cfg.configure_os_network = false;
  pq_cfg.fwmark = 0;

  t0 = test_now_ms();
  assert(qlinq_vpn_client_test(&pq_cfg, 4000, err, sizeof(err)) != 0);
  elapsed = test_now_ms() - t0;
  assert(elapsed < 1500ULL);
  assert(strstr(err, "timed out") == NULL);

  pthread_cond_destroy(&states.cv);
  pthread_mutex_destroy(&states.mu);
  memset(&states, 0, sizeof(states));
  pthread_mutex_init(&states.mu, NULL);
  pthread_cond_init(&states.cv, NULL);
  pq_cfg.state_cb = on_state_counter;
  pq_cfg.state_user_data = &states;

  cli = qlinq_vpn_session_start(&pq_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(!qlinq_vpn_session_wait_connected(cli, 3000, err, sizeof(err)));
  assert(strstr(err, "timed out") == NULL);

  nanosleep(&settle, NULL);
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
  printf("ok 12 - permanent TLS key and policy failures terminate once without "
         "retry\n");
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
  assert(!qlinq_vpn_mode_parse("fec", &parsed));
  assert(!qlinq_vpn_mode_parse("harq", &parsed));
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

typedef struct {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  uint8_t pkts[16][QLINQ_VPN_MAX_PACKET_SIZE];
  size_t lens[16];
  size_t count;
} rx_seq_box_t;

static void on_rx_seq_packet(const uint8_t *pkt, size_t len, void *ud) {
  rx_seq_box_t *b = ud;
  pthread_mutex_lock(&b->mu);
  if (b->count < 16U && len <= QLINQ_VPN_MAX_PACKET_SIZE) {
    memcpy(b->pkts[b->count], pkt, len);
    b->lens[b->count] = len;
    b->count++;
    pthread_cond_broadcast(&b->cv);
  }
  pthread_mutex_unlock(&b->mu);
}

static bool seq_box_wait(rx_seq_box_t *b, size_t target, uint32_t timeout_ms) {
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

static void test_fixedrate_fragmented_mtu_delivery(uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  rx_seq_box_t srv_rx = {0}, cli_rx = {0};
  pthread_mutex_init(&srv_rx.mu, NULL);
  pthread_cond_init(&srv_rx.cv, NULL);
  pthread_mutex_init(&cli_rx.mu, NULL);
  pthread_cond_init(&cli_rx.cv, NULL);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.mtu = 1420;
  srv_cfg.mode = QLINQ_VPN_MODE_FIXEDRATE;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_seq_packet;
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
  cli_cfg.mtu = 1420;
  cli_cfg.mode = QLINQ_VPN_MODE_FIXEDRATE;
  cli_cfg.multipath = false;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.tun_output = on_rx_seq_packet;
  cli_cfg.tun_output_user_data = &cli_rx;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  /* 1,380 B and 1,416 B inner UDP packets (with trailing 0x00 bytes) plus a
   * 4-packet sub-MTU burst exercise fragmentation, coalescing, & dedup */
  const size_t expected_lens[6] = {1380, 1416, 180, 180, 180, 180};
  uint8_t sent_c2s[6][1500];
  uint8_t sent_s2c[6][1500];
  for (size_t i = 0; i < 6; i++) {
    build_ipv4_l4_pkt(sent_c2s[i], 17, expected_lens[i], 1, 254);
    sent_c2s[i][28] = (uint8_t)(0x10U + i);
    if (expected_lens[i] >= 1380U)
      memset(sent_c2s[i] + expected_lens[i] - 24U, 0, 24U);
    assert(qlinq_vpn_session_inject_packet(cli, sent_c2s[i], expected_lens[i]));

    build_ipv4_l4_pkt(sent_s2c[i], 17, expected_lens[i], 254, 1);
    sent_s2c[i][28] = (uint8_t)(0x80U + i);
    if (expected_lens[i] >= 1380U)
      memset(sent_s2c[i] + expected_lens[i] - 24U, 0, 24U);
    assert(qlinq_vpn_session_inject_packet(srv, sent_s2c[i], expected_lens[i]));
  }

  assert(seq_box_wait(&srv_rx, 6, 3000));
  assert(seq_box_wait(&cli_rx, 6, 3000));

  /* let trailing proactive parity and periodic stats snapshots settle */
  struct timespec settle = {.tv_sec = 0, .tv_nsec = 200000000L};
  nanosleep(&settle, NULL);

  qlinq_vpn_stats_t srv_st = {0}, cli_st = {0};
  for (int wait_i = 0; wait_i < 40; wait_i++) {
    qlinq_vpn_session_get_stats(srv, &srv_st);
    qlinq_vpn_session_get_stats(cli, &cli_st);
    if (srv_st.rx_packets >= 6U && cli_st.rx_packets >= 6U)
      break;
    struct timespec poll_nap = {.tv_sec = 0, .tv_nsec = 25000000L};
    nanosleep(&poll_nap, NULL);
  }

  assert(srv_rx.count == 6U && cli_rx.count == 6U);
  for (size_t i = 0; i < 6; i++) {
    assert(srv_rx.lens[i] == expected_lens[i]);
    assert(memcmp(srv_rx.pkts[i], sent_c2s[i], expected_lens[i]) == 0);
    assert(cli_rx.lens[i] == expected_lens[i]);
    assert(memcmp(cli_rx.pkts[i], sent_s2c[i], expected_lens[i]) == 0);
  }
  assert(srv_st.rx_packets == 6U && srv_st.dropped_packets == 0U);
  assert(cli_st.rx_packets == 6U && cli_st.dropped_packets == 0U);

  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  pthread_cond_destroy(&cli_rx.cv);
  pthread_mutex_destroy(&cli_rx.mu);
  pthread_cond_destroy(&srv_rx.cv);
  pthread_mutex_destroy(&srv_rx.mu);
  printf("ok 17 - fixedrate fragmented 1380/1416 B MTU packets and coalesced "
         "bursts deliver once\n");
}

static void test_ecn_ce_and_fq_multiflow_burst(uint16_t port) {
  /* verify IPv4 ECN-CE marking and RFC 1624 incremental header checksum */
  uint8_t p4[64];
  build_ipv4_l4_pkt(p4, 6, sizeof(p4), 1, 254);
  assert(ones_complement_sum(p4, 20, 0) == 0);
  assert(!qlinq_vpn_mark_ip_ecn_ce(p4, sizeof(p4)));
  assert((p4[1] & 0x03U) == 0U);

  /* set DSCP 0x2e (EF) + ECT(0) (0x02) and recompute baseline checksum */
  p4[1] = (uint8_t)((0x2eU << 2) | 0x02U);
  p4[10] = 0;
  p4[11] = 0;
  uint16_t csum = ones_complement_sum(p4, 20, 0);
  p4[10] = (uint8_t)(csum >> 8);
  p4[11] = (uint8_t)(csum & 0xffU);
  assert(ones_complement_sum(p4, 20, 0) == 0);
  assert(qlinq_vpn_mark_ip_ecn_ce(p4, sizeof(p4)));
  assert(p4[1] == (uint8_t)((0x2eU << 2) | 0x03U));
  assert(ones_complement_sum(p4, 20, 0) == 0);
  /* idempotent on already-CE packet */
  assert(qlinq_vpn_mark_ip_ecn_ce(p4, sizeof(p4)));
  assert(ones_complement_sum(p4, 20, 0) == 0);

  /* verify IPv6 ECN-CE marking preserves DSCP and flow label bits */
  uint8_t p6[64];
  memset(p6, 0, sizeof(p6));
  p6[0] = 0x6a;
  p6[1] = 0x0f;
  p6[5] = 24;
  p6[6] = 6;
  p6[7] = 64;
  assert(!qlinq_vpn_mark_ip_ecn_ce(p6, sizeof(p6)));
  p6[1] = 0x1f; /* ECT(1) + flow label high nibble 0xf */
  assert(qlinq_vpn_mark_ip_ecn_ce(p6, sizeof(p6)));
  assert(p6[0] == 0x6a && p6[1] == 0x3f);

  /* verify multi-flow TCP + sparse ICMP burst through TUN fq-codel */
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

  uint8_t tcp_pkt[1380];
  uint8_t icmp_pkt[64];
  build_ipv4_l4_pkt(icmp_pkt, 1, sizeof(icmp_pkt), 1, 254);
  const size_t tcp_count = 128U;
  const size_t icmp_count = 8U;
  for (size_t i = 0; i < tcp_count; i++) {
    build_ipv4_l4_pkt(tcp_pkt, 6, sizeof(tcp_pkt), 1, 254);
    /* spread across 4 distinct TCP source ports */
    tcp_pkt[20] = 0xc0;
    tcp_pkt[21] = (uint8_t)(i & 3U);
    tcp_pkt[22] = 0x14;
    tcp_pkt[23] = 0x51;
    tcp_pkt[32] = 0x50;
    assert(qlinq_vpn_os_tun_write(sv[0], tcp_pkt, sizeof(tcp_pkt)) ==
           (ssize_t)sizeof(tcp_pkt));
    if ((i & 15U) == 15U) {
      assert(qlinq_vpn_os_tun_write(sv[0], icmp_pkt, sizeof(icmp_pkt)) ==
             (ssize_t)sizeof(icmp_pkt));
    }
  }
  assert(box_wait_count(&srv_rx, tcp_count + icmp_count, 5000));

  qlinq_vpn_stats_t st;
  qlinq_vpn_session_get_stats(cli, &st);
  assert(st.dropped_packets == 0);

  close(sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&srv_rx);
  printf("ok 18 - ECN-CE marking and multi-flow TUN FQ-CoDel forwarding\n");
}

static size_t build_ipv4_udp_port_pkt(uint8_t *out, size_t total_len,
                                      uint8_t src_last, uint8_t dst_last,
                                      uint16_t sport, uint16_t dport) {
  build_ipv4_l4_pkt(out, 17U, total_len, src_last, dst_last);
  uint16_t udp_len = (uint16_t)(total_len - 20U);
  out[20] = (uint8_t)(sport >> 8);
  out[21] = (uint8_t)(sport & 0xffU);
  out[22] = (uint8_t)(dport >> 8);
  out[23] = (uint8_t)(dport & 0xffU);
  out[24] = (uint8_t)(udp_len >> 8);
  out[25] = (uint8_t)(udp_len & 0xffU);
  out[26] = 0;
  out[27] = 0;
  return total_len;
}

typedef struct {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  size_t total_rx;
  size_t stream_9999_rx;
  size_t media_5004_rx;
  size_t dgram_53_rx;
  size_t stream_at_last_media;
} lane_iso_box_t;

static void on_rx_lane_iso(const uint8_t *pkt, size_t len, void *ud) {
  lane_iso_box_t *b = ud;
  uint16_t sp = 0, dp = 0;
  bool is_udp = qlinq_vpn_udp_ports(pkt, len, &sp, &dp);
  pthread_mutex_lock(&b->mu);
  b->total_rx++;
  if (is_udp && dp == 9999U) {
    b->stream_9999_rx++;
  } else if (is_udp && dp == 5004U) {
    b->media_5004_rx++;
    b->stream_at_last_media = b->stream_9999_rx;
  } else if (is_udp && dp == 53U) {
    b->dgram_53_rx++;
  }
  pthread_cond_broadcast(&b->cv);
  pthread_mutex_unlock(&b->mu);
}

static bool lane_iso_wait(lane_iso_box_t *b, size_t target,
                          uint32_t timeout_ms) {
  struct timespec dl;
  clock_gettime(CLOCK_REALTIME, &dl);
  dl.tv_sec += timeout_ms / 1000U;
  dl.tv_nsec += (long)(timeout_ms % 1000U) * 1000000L;
  if (dl.tv_nsec >= 1000000000L) {
    dl.tv_sec++;
    dl.tv_nsec -= 1000000000L;
  }
  pthread_mutex_lock(&b->mu);
  while (b->total_rx < target) {
    if (pthread_cond_timedwait(&b->cv, &b->mu, &dl) != 0)
      break;
  }
  bool ok = (b->total_rx >= target);
  pthread_mutex_unlock(&b->mu);
  return ok;
}

static void set_ipv4_dscp(uint8_t *pkt, uint8_t dscp) {
  pkt[1] = (uint8_t)((dscp << 2) | (pkt[1] & 0x03U));
  pkt[10] = 0;
  pkt[11] = 0;
  uint16_t csum = ones_complement_sum(pkt, 20, 0);
  pkt[10] = (uint8_t)(csum >> 8);
  pkt[11] = (uint8_t)(csum & 0xffU);
}

static void wait_stats_tx(qlinq_vpn_session_t *s, qlinq_vpn_stats_t *out,
                          uint64_t min_tx, uint32_t timeout_ms) {
  struct timespec nap = {.tv_sec = 0, .tv_nsec = 20000000L};
  for (uint32_t elapsed = 0; elapsed <= timeout_ms; elapsed += 20U) {
    qlinq_vpn_session_get_stats(s, out);
    if (out->tx_packets >= min_tx)
      return;
    nanosleep(&nap, NULL);
  }
}

static void wait_stats_rx(qlinq_vpn_session_t *s, qlinq_vpn_stats_t *out,
                          uint64_t min_rx, uint32_t timeout_ms) {
  struct timespec nap = {.tv_sec = 0, .tv_nsec = 20000000L};
  for (uint32_t elapsed = 0; elapsed <= timeout_ms; elapsed += 20U) {
    qlinq_vpn_session_get_stats(s, out);
    if (out->rx_packets >= min_rx)
      return;
    nanosleep(&nap, NULL);
  }
}

static void wait_stats_rx_expired(qlinq_vpn_session_t *s,
                                  qlinq_vpn_stats_t *out, uint64_t min_expired,
                                  uint32_t timeout_ms) {
  struct timespec nap = {.tv_sec = 0, .tv_nsec = 20000000L};
  for (uint32_t elapsed = 0; elapsed <= timeout_ms; elapsed += 20U) {
    qlinq_vpn_session_get_stats(s, out);
    if (out->rx_expired_in_tun_ring >= min_expired)
      return;
    nanosleep(&nap, NULL);
  }
}

static void test_auto_media_lane_policy_and_expiry(uint16_t port) {
  /* verify UDP port extraction across IPv4, IPv6 ext headers, fragments, TCP */
  uint8_t p4[1440];
  build_ipv4_udp_port_pkt(p4, 120U, 1U, 254U, 49152U, 5004U);
  uint16_t sp = 0, dp = 0;
  assert(qlinq_vpn_udp_ports(p4, 120U, &sp, &dp) && sp == 49152U &&
         dp == 5004U);
  p4[6] = 0x20U;
  assert(!qlinq_vpn_udp_ports(p4, 120U, &sp, &dp));
  build_ipv4_l4_pkt(p4, 6U, 64U, 1U, 254U);
  assert(!qlinq_vpn_udp_ports(p4, 64U, &sp, &dp));

  uint8_t p6[96];
  memset(p6, 0, sizeof(p6));
  p6[0] = 0x60U;
  p6[5] = 24U;
  p6[6] = 17U;
  p6[7] = 64U;
  p6[40] = 0x13U;
  p6[41] = 0x8cU;
  p6[42] = 0x13U;
  p6[43] = 0x8eU;
  assert(qlinq_vpn_udp_ports(p6, 64U, &sp, &dp) && sp == 5004U && dp == 5006U);

  /* hop-by-hop (8B) + destination options (8B) + atomic fragment (8B) -> UDP */
  memset(p6, 0, sizeof(p6));
  p6[0] = 0x60U;
  p6[5] = 48U;
  p6[6] = 0U;
  p6[7] = 64U;
  p6[40] = 60U;
  p6[41] = 0U;
  p6[48] = 44U;
  p6[49] = 0U;
  p6[56] = 17U;
  p6[58] = 0x00U;
  p6[59] = 0x00U;
  p6[64] = 0x13U;
  p6[65] = 0x8cU;
  p6[66] = 0x13U;
  p6[67] = 0x90U;
  p6[69] = 24U;
  assert(qlinq_vpn_classify_packet(p6, 88U) == QLINQ_VPN_PKT_DATAGRAM);
  assert(qlinq_vpn_udp_ports(p6, 88U, &sp, &dp) && sp == 5004U && dp == 5008U);
  /* non-atomic IPv6 fragment (M=1 or non-zero offset) must not match UDP */
  p6[59] = 0x01U;
  assert(qlinq_vpn_classify_packet(p6, 88U) == QLINQ_VPN_PKT_STREAM);
  assert(!qlinq_vpn_udp_ports(p6, 88U, &sp, &dp));
  p6[58] = 0x00U;
  p6[59] = 0x08U;
  assert(!qlinq_vpn_udp_ports(p6, 88U, &sp, &dp));

  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));
  char err[256] = {0};

  /* proactive confidence 1..49 and >99 must fail validation up front */
  qlinq_vpn_config_t bad_conf;
  qlinq_vpn_config_init(&bad_conf, QLINQ_VPN_ROLE_CLIENT);
  memcpy(bad_conf.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(bad_conf.server_host, sizeof(bad_conf.server_host), "127.0.0.1");
  bad_conf.port = port;
  bad_conf.mode = QLINQ_VPN_MODE_AUTO;
  bad_conf.auto_media_lane = true;
  bad_conf.multipath = false;
  bad_conf.configure_os_network = false;
  bad_conf.fwmark = 0;
  for (uint8_t c = 1U; c <= 100U;
       c = (c == 1U ? 49U : (c == 49U ? 100U : 101U))) {
    bad_conf.media_proactive_confidence = c;
    assert(qlinq_vpn_client_test(&bad_conf, 500, err, sizeof(err)) != 0);
    assert(qlinq_vpn_session_start(&bad_conf, err, sizeof(err)) == NULL);
  }

  /* 1. live mismatched --media-lane client must not displace stock auto peer */
  rx_box_t stock_srv_rx, stock_cli_rx;
  box_init(&stock_srv_rx);
  box_init(&stock_cli_rx);

  qlinq_vpn_config_t stock_srv;
  qlinq_vpn_config_init(&stock_srv, QLINQ_VPN_ROLE_SERVER);
  memcpy(stock_srv.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(stock_srv.bind_ip, sizeof(stock_srv.bind_ip), "127.0.0.1");
  stock_srv.port = port;
  stock_srv.mode = QLINQ_VPN_MODE_AUTO;
  stock_srv.multipath = false;
  stock_srv.configure_os_network = false;
  stock_srv.tun_output = on_rx_packet;
  stock_srv.tun_output_user_data = &stock_srv_rx;

  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&stock_srv, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  qlinq_vpn_config_t live_stock_cli;
  qlinq_vpn_config_init(&live_stock_cli, QLINQ_VPN_ROLE_CLIENT);
  memcpy(live_stock_cli.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(live_stock_cli.server_host, sizeof(live_stock_cli.server_host),
           "127.0.0.1");
  live_stock_cli.port = port;
  live_stock_cli.mode = QLINQ_VPN_MODE_AUTO;
  live_stock_cli.multipath = false;
  live_stock_cli.configure_os_network = false;
  live_stock_cli.fwmark = 0;
  live_stock_cli.tun_output = on_rx_packet;
  live_stock_cli.tun_output_user_data = &stock_cli_rx;

  qlinq_vpn_session_t *good_stock =
      qlinq_vpn_session_start(&live_stock_cli, err, sizeof(err));
  assert(good_stock != NULL);
  assert(qlinq_vpn_session_wait_connected(good_stock, 5000, err, sizeof(err)));

  qlinq_vpn_config_t media_cli = live_stock_cli;
  media_cli.auto_media_lane = true;
  media_cli.tun_output = NULL;
  media_cli.tun_output_user_data = NULL;
  assert(qlinq_vpn_client_test(&media_cli, 3000, err, sizeof(err)) != 0);
  assert(strstr(err, "delivery mode") != NULL);

  state_counter_t bad_media_st = {0};
  pthread_mutex_init(&bad_media_st.mu, NULL);
  pthread_cond_init(&bad_media_st.cv, NULL);
  media_cli.state_cb = on_state_counter;
  media_cli.state_user_data = &bad_media_st;
  qlinq_vpn_session_t *bad_media =
      qlinq_vpn_session_start(&media_cli, err, sizeof(err));
  assert(bad_media != NULL);
  assert(!qlinq_vpn_session_wait_connected(bad_media, 3000, err, sizeof(err)));
  assert(strstr(err, "delivery mode") != NULL);
  pthread_mutex_lock(&bad_media_st.mu);
  assert(bad_media_st.connected_count == 0 && bad_media_st.failed_count == 1);
  pthread_mutex_unlock(&bad_media_st.mu);
  qlinq_vpn_session_destroy(bad_media);
  pthread_cond_destroy(&bad_media_st.cv);
  pthread_mutex_destroy(&bad_media_st.mu);
  media_cli.state_cb = NULL;
  media_cli.state_user_data = NULL;

  uint8_t ping_pkt[64];
  size_t ping_len = build_ipv4_tcp_syn(ping_pkt, 1460);
  assert(qlinq_vpn_session_inject_packet(good_stock, ping_pkt, ping_len));
  assert(box_wait_count(&stock_srv_rx, 1U, 3000U));
  assert(qlinq_vpn_session_inject_packet(srv, ping_pkt, ping_len));
  assert(box_wait_count(&stock_cli_rx, 1U, 3000U));
  qlinq_vpn_session_destroy(good_stock);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&stock_cli_rx);
  box_destroy(&stock_srv_rx);

  /* 2. two-peer auto_media_lane + live stock mismatch + FQ lane isolation */
  lane_iso_box_t iso_rx = {0};
  pthread_mutex_init(&iso_rx.mu, NULL);
  pthread_cond_init(&iso_rx.cv, NULL);

  qlinq_vpn_config_t media_srv = stock_srv;
  media_srv.port = (uint16_t)(port + 1U);
  media_srv.mtu = 1460U;
  media_srv.auto_media_lane = true;
  media_srv.media_proactive_confidence = 95U;
  media_srv.tun_output = on_rx_lane_iso;
  media_srv.tun_output_user_data = &iso_rx;

  srv = qlinq_vpn_session_start(&media_srv, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  int cli_sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, cli_sv) == 0);
  int big_buf = 1024 * 1024;
  (void)setsockopt(cli_sv[0], SOL_SOCKET, SO_SNDBUF, &big_buf, sizeof(big_buf));
  (void)setsockopt(cli_sv[1], SOL_SOCKET, SO_RCVBUF, &big_buf, sizeof(big_buf));

  media_cli.port = media_srv.port;
  media_cli.mtu = 1460U;
  media_cli.media_proactive_confidence = 95U;
  media_cli.media_video_budget_ms = 60U;
  media_cli.borrowed_tun_fd = cli_sv[1];
  media_cli.close_borrowed_tun = true;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&media_cli, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  /* live stock auto client must fail fast without displacing active media peer
   */
  qlinq_vpn_config_t stock_cli = live_stock_cli;
  stock_cli.port = media_srv.port;
  stock_cli.tun_output = NULL;
  stock_cli.tun_output_user_data = NULL;
  assert(qlinq_vpn_client_test(&stock_cli, 3000, err, sizeof(err)) != 0);
  assert(strstr(err, "delivery mode") != NULL);

  state_counter_t bad_stock_st = {0};
  pthread_mutex_init(&bad_stock_st.mu, NULL);
  pthread_cond_init(&bad_stock_st.cv, NULL);
  stock_cli.state_cb = on_state_counter;
  stock_cli.state_user_data = &bad_stock_st;
  qlinq_vpn_session_t *bad_stock =
      qlinq_vpn_session_start(&stock_cli, err, sizeof(err));
  assert(bad_stock != NULL);
  assert(!qlinq_vpn_session_wait_connected(bad_stock, 3000, err, sizeof(err)));
  assert(strstr(err, "delivery mode") != NULL);
  pthread_mutex_lock(&bad_stock_st.mu);
  assert(bad_stock_st.connected_count == 0 && bad_stock_st.failed_count == 1);
  pthread_mutex_unlock(&bad_stock_st.mu);
  qlinq_vpn_session_destroy(bad_stock);
  pthread_cond_destroy(&bad_stock_st.cv);
  pthread_mutex_destroy(&bad_stock_st.mu);

  /* active media client must still receive S->C and route C->S across 3 lanes
   */
  assert(qlinq_vpn_session_inject_packet(srv, ping_pkt, ping_len));
  struct pollfd cli_pfd = {.fd = cli_sv[0], .events = POLLIN};
  assert(poll(&cli_pfd, 1, 3000) == 1 && (cli_pfd.revents & POLLIN));
  uint8_t rx_ping[128];
  assert(qlinq_vpn_os_tun_read(cli_sv[0], rx_ping, sizeof(rx_ping)) ==
         (ssize_t)ping_len);

  uint8_t rtp_sub[1100], rtp_sup[1440], bulk_udp[1440], dns_udp[120];
  build_ipv4_udp_port_pkt(rtp_sub, sizeof(rtp_sub), 1U, 254U, 40000U, 5004U);
  build_ipv4_udp_port_pkt(rtp_sup, sizeof(rtp_sup), 1U, 254U, 40000U, 5004U);
  set_ipv4_dscp(rtp_sub, 34U);
  set_ipv4_dscp(rtp_sup, 34U);
  build_ipv4_udp_port_pkt(bulk_udp, sizeof(bulk_udp), 1U, 254U, 40001U, 9999U);
  build_ipv4_udp_port_pkt(dns_udp, sizeof(dns_udp), 1U, 254U, 40002U, 53U);

  /* flood 384 oversized UDP packets (> 384 KiB stream BQL cap) across 16 flows
   * followed by media + dgram packets to verify FQ rotates past blocked stream
   */
  const size_t stream_flood = 384U;
  for (size_t i = 0; i < stream_flood; i++) {
    build_ipv4_udp_port_pkt(bulk_udp, sizeof(bulk_udp), 1U, 254U,
                            (uint16_t)(41000U + (i & 15U)), 9999U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], bulk_udp, sizeof(bulk_udp)) ==
           (ssize_t)sizeof(bulk_udp));
  }
  assert(qlinq_vpn_os_tun_write(cli_sv[0], rtp_sub, sizeof(rtp_sub)) ==
         (ssize_t)sizeof(rtp_sub));
  assert(qlinq_vpn_os_tun_write(cli_sv[0], rtp_sup, sizeof(rtp_sup)) ==
         (ssize_t)sizeof(rtp_sup));
  assert(qlinq_vpn_os_tun_write(cli_sv[0], dns_udp, sizeof(dns_udp)) ==
         (ssize_t)sizeof(dns_udp));

  assert(lane_iso_wait(&iso_rx, stream_flood + 3U, 5000U));
  pthread_mutex_lock(&iso_rx.mu);
  assert(iso_rx.stream_9999_rx == stream_flood);
  assert(iso_rx.media_5004_rx == 2U);
  assert(iso_rx.dgram_53_rx == 1U);
  /* media packets rotated past backpressured stream buckets before stream tail
   */
  assert(iso_rx.stream_at_last_media < stream_flood);
  pthread_mutex_unlock(&iso_rx.mu);

  struct timespec settle = {.tv_sec = 0, .tv_nsec = 320000000L};
  nanosleep(&settle, NULL);

  qlinq_vpn_stats_t cli_st = {0}, srv_st = {0};
  qlinq_vpn_session_get_stats(cli, &cli_st);
  qlinq_vpn_session_get_stats(srv, &srv_st);
  assert(srv_st.rx_packets == stream_flood + 3U &&
         srv_st.dropped_packets == 0U);
  assert(cli_st.proactive_source_symbols_sent >= 4U);

  close(cli_sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  pthread_cond_destroy(&iso_rx.cv);
  pthread_mutex_destroy(&iso_rx.mu);

  /* 3. receiver tun_tx_ring preserves per-packet expiry while TUN is blocked */
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
  int tiny_buf = 4096;
  (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &tiny_buf, sizeof(tiny_buf));
  (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &tiny_buf, sizeof(tiny_buf));
  assert(qlinq_vpn_os_set_nonblocking(sv[0]));

  qlinq_vpn_config_t blk_srv = media_srv;
  blk_srv.port = (uint16_t)(port + 2U);
  blk_srv.tun_output = NULL;
  blk_srv.tun_output_user_data = NULL;
  blk_srv.borrowed_tun_fd = sv[1];
  blk_srv.close_borrowed_tun = true;

  srv = qlinq_vpn_session_start(&blk_srv, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  qlinq_vpn_config_t short_cli = media_cli;
  short_cli.port = blk_srv.port;
  short_cli.borrowed_tun_fd = -1;
  short_cli.close_borrowed_tun = false;
  short_cli.tun_output = NULL;
  short_cli.tun_output_user_data = NULL;
  short_cli.media_video_budget_ms = 110U;

  cli = qlinq_vpn_session_start(&short_cli, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  /* fill sv[1] socket buffer with unlimited stream packets so EAGAIN triggers
   */
  for (size_t i = 0; i < 16U; i++)
    assert(qlinq_vpn_session_inject_packet(cli, bulk_udp, sizeof(bulk_udp)));
  struct timespec fill_nap = {.tv_sec = 0, .tv_nsec = 30000000L};
  nanosleep(&fill_nap, NULL);

  /* rtp_early arrives at t=0 (expires ~110 ms); rtp_late arrives at t=90 ms
   * (expires ~200 ms). draining at t=145 ms must expire rtp_early while
   * delivering rtp_late because rtp_late preserved its own ingress deadline */
  uint8_t rtp_early[1100], rtp_late[1100];
  memcpy(rtp_early, rtp_sub, sizeof(rtp_early));
  memcpy(rtp_late, rtp_sub, sizeof(rtp_late));
  rtp_early[28] = 0xa1U;
  rtp_late[28] = 0xb2U;
  assert(qlinq_vpn_session_inject_packet(cli, rtp_early, sizeof(rtp_early)));
  struct timespec gap_nap = {.tv_sec = 0, .tv_nsec = 90000000L};
  nanosleep(&gap_nap, NULL);
  assert(qlinq_vpn_session_inject_packet(cli, rtp_late, sizeof(rtp_late)));
  struct timespec mid_nap = {.tv_sec = 0, .tv_nsec = 55000000L};
  nanosleep(&mid_nap, NULL);

  bool saw_early = false;
  bool saw_late = false;
  uint8_t dbuf[2048];
  for (int round = 0; round < 20; round++) {
    while (qlinq_vpn_os_tun_read(sv[0], dbuf, sizeof(dbuf)) > 0) {
      if (qlinq_vpn_udp_ports(dbuf, sizeof(rtp_sub), &sp, &dp) && dp == 5004U) {
        if (dbuf[28] == 0xa1U)
          saw_early = true;
        if (dbuf[28] == 0xb2U)
          saw_late = true;
      }
    }
    if (saw_late)
      break;
    struct timespec drain_nap = {.tv_sec = 0, .tv_nsec = 10000000L};
    nanosleep(&drain_nap, NULL);
  }
  wait_stats_rx_expired(srv, &srv_st, 1U, 2000U);
  assert(!saw_early && saw_late);
  assert(srv_st.rx_expired_in_tun_ring >= 1U);
  assert(srv_st.dropped_packets >= srv_st.rx_expired_in_tun_ring);

  close(sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  printf("ok 19 - two-peer auto/media lane, live isolation, IPv6 ext headers, "
         "and exact TUN expiry\n");
}

static uint64_t test_monotonic_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void write_rtp_hdr_at(uint8_t *rtp, uint8_t v_flags, uint8_t pt_m,
                             uint16_t seq, uint32_t ts, uint32_t ssrc) {
  rtp[0] = v_flags;
  rtp[1] = pt_m;
  rtp[2] = (uint8_t)(seq >> 8);
  rtp[3] = (uint8_t)(seq & 0xffU);
  rtp[4] = (uint8_t)(ts >> 24);
  rtp[5] = (uint8_t)((ts >> 16) & 0xffU);
  rtp[6] = (uint8_t)((ts >> 8) & 0xffU);
  rtp[7] = (uint8_t)(ts & 0xffU);
  rtp[8] = (uint8_t)(ssrc >> 24);
  rtp[9] = (uint8_t)((ssrc >> 16) & 0xffU);
  rtp[10] = (uint8_t)((ssrc >> 8) & 0xffU);
  rtp[11] = (uint8_t)(ssrc & 0xffU);
}

static void test_auto_media_detection_bundle_and_adversarial(uint16_t port) {
  /* verify UDP DSCP, payload, and bidirectional canonical hashes */
  uint8_t p4[160];
  build_ipv4_udp_port_pkt(p4, sizeof(p4), 1U, 254U, 49200U, 5004U);
  set_ipv4_dscp(p4, 46U);
  p4[28] = 0x80U;
  qlinq_vpn_udp_info_t u4 = {0}, u4_rtcp = {0}, u4_rev = {0}, u4_rev_rtcp = {0};
  assert(qlinq_vpn_inspect_udp(p4, sizeof(p4), &u4));
  assert(u4.src_port == 49200U && u4.dst_port == 5004U && u4.dscp == 46U);
  assert(u4.payload == p4 + 28U && u4.payload_len == sizeof(p4) - 28U);
  build_ipv4_udp_port_pkt(p4, sizeof(p4), 1U, 254U, 49201U, 5005U);
  assert(qlinq_vpn_inspect_udp(p4, sizeof(p4), &u4_rtcp));
  assert(u4_rtcp.five_tuple_hash != u4.five_tuple_hash);
  assert(u4_rtcp.bi_even_tuple_hash == u4.bi_even_tuple_hash);
  build_ipv4_udp_port_pkt(p4, sizeof(p4), 254U, 1U, 5004U, 49200U);
  assert(qlinq_vpn_inspect_udp(p4, sizeof(p4), &u4_rev));
  assert(u4_rev.five_tuple_hash != u4.five_tuple_hash);
  assert(u4_rev.bi_tuple_hash == u4.bi_tuple_hash);
  assert(u4_rev.bi_ip_hash == u4.bi_ip_hash);
  build_ipv4_udp_port_pkt(p4, sizeof(p4), 254U, 1U, 5005U, 49201U);
  assert(qlinq_vpn_inspect_udp(p4, sizeof(p4), &u4_rev_rtcp));
  assert(u4_rev_rtcp.bi_even_tuple_hash == u4.bi_even_tuple_hash);
  /* truncated UDP length must fail inspection */
  p4[24] = 0x07U;
  p4[25] = 0xd0U;
  assert(!qlinq_vpn_inspect_udp(p4, sizeof(p4), &u4));

  uint8_t p6[96];
  memset(p6, 0, sizeof(p6));
  /* IPv6 DSCP AF41 (34 = 0x22 -> TC = 0x88) + 8B hop-by-hop ext + 24B UDP */
  p6[0] = 0x68U;
  p6[1] = 0x80U;
  p6[5] = 32U;
  p6[6] = 0U;
  p6[7] = 64U;
  p6[39] = 1U;
  p6[40] = 17U;
  p6[41] = 0U;
  p6[48] = 0xc0U;
  p6[49] = 0x30U;
  p6[50] = 0xdeU;
  p6[51] = 0xa8U;
  p6[53] = 24U;
  p6[56] = 0x80U;
  qlinq_vpn_udp_info_t u6 = {0};
  assert(qlinq_vpn_inspect_udp(p6, 72U, &u6));
  assert(u6.dscp == 34U && u6.dst_port == 57000U && u6.payload_len == 16U);

  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));
  char err[256] = {0};

  /* validate auto_media_lane and budget invariants */
  qlinq_vpn_config_t bad_cfg;
  qlinq_vpn_config_init(&bad_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(bad_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(bad_cfg.server_host, sizeof(bad_cfg.server_host), "127.0.0.1");
  bad_cfg.port = port;
  bad_cfg.mode = QLINQ_VPN_MODE_RELIABLE;
  bad_cfg.auto_media_lane = true;
  assert(qlinq_vpn_session_start(&bad_cfg, err, sizeof(err)) == NULL);
  bad_cfg.mode = QLINQ_VPN_MODE_AUTO;
  bad_cfg.media_audio_budget_ms = 60001U;
  assert(qlinq_vpn_session_start(&bad_cfg, err, sizeof(err)) == NULL);

  rx_box_t srv_rx;
  box_init(&srv_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.mtu = 1460U;
  srv_cfg.mode = QLINQ_VPN_MODE_AUTO;
  srv_cfg.auto_media_lane = true;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  int cli_sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, cli_sv) == 0);
  int sbuf = 1024 * 1024;
  (void)setsockopt(cli_sv[0], SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
  (void)setsockopt(cli_sv[1], SOL_SOCKET, SO_RCVBUF, &sbuf, sizeof(sbuf));

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "127.0.0.1");
  cli_cfg.port = port;
  cli_cfg.mtu = 1460U;
  cli_cfg.mode = QLINQ_VPN_MODE_AUTO;
  cli_cfg.auto_media_lane = true;
  cli_cfg.multipath = false;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.borrowed_tun_fd = cli_sv[1];
  cli_cfg.close_borrowed_tun = true;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  /* 1. adversarial negative corpus: 0 false promotions across random encrypted
   * UDP, QUIC, STUN, DTLS, MPEG-TS without media DSCP, excluded ports even
   * with DSCP EF, and constant/+1/downward counter RPCs */
  size_t adv_sent = 0;
  uint64_t rng = 0x715a9c3ef1029384ULL;
  uint8_t adv[220];
  for (unsigned batch = 0; batch < 16U; batch++) {
    for (unsigned i = 0; i < 64U; i++) {
      build_ipv4_udp_port_pkt(adv, 140U, 1U, 254U,
                              (uint16_t)(42000U + (i & 7U)), 51000U);
      if ((i & 1U) != 0U)
        set_ipv4_dscp(adv, 10U);
      for (size_t k = 28U; k < 140U; k++) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        adv[k] = (uint8_t)(rng & 0xffU);
      }
      assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 140U) == 140);
      adv_sent++;
    }
    assert(box_wait_count(&srv_rx, adv_sent, 3000U));
  }

  const uint8_t non_rtp_first_bytes[] = {0x00U, 0x01U, 0x16U, 0x17U, 0x2fU,
                                         0x45U, 0x47U, 0x65U, 0xc3U, 0xe3U};
  for (size_t i = 0; i < sizeof(non_rtp_first_bytes); i++) {
    build_ipv4_udp_port_pkt(adv, 120U, 1U, 254U, 49300U, 52000U);
    adv[28] = non_rtp_first_bytes[i];
    assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 120U) == 120);
    adv_sent++;
  }
  const uint16_t excl_ports[] = {53U, 67U, 68U, 123U, 443U, 500U, 4500U};
  for (size_t p = 0; p < sizeof(excl_ports) / sizeof(excl_ports[0]); p++) {
    for (uint16_t s = 0; s < 8U; s++) {
      build_ipv4_udp_port_pkt(adv, 120U, 1U, 254U, 49310U, excl_ports[p]);
      set_ipv4_dscp(adv, 46U);
      write_rtp_hdr_at(adv + 28U, 0x80U, 96U, s, 1000U + s * 960U, 0x22334455U);
      assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 120U) == 120);
      adv_sent++;
    }
  }
  /* binary RPCs with constant TS, +1 TS, downward-only TS, SSRC=0, bad X */
  for (uint16_t s = 0; s < 10U; s++) {
    build_ipv4_udp_port_pkt(adv, 120U, 1U, 254U, 49320U, 53000U);
    write_rtp_hdr_at(adv + 28U, 0x80U, 96U, s, 0U, 0xdeadbeefU);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 120U) == 120);

    build_ipv4_udp_port_pkt(adv, 120U, 1U, 254U, 49321U, 53001U);
    write_rtp_hdr_at(adv + 28U, 0x80U, 96U, s, 100U + s, 0xcafebabeU);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 120U) == 120);

    build_ipv4_udp_port_pkt(adv, 120U, 1U, 254U, 49322U, 53002U);
    write_rtp_hdr_at(adv + 28U, 0x80U, 96U, s, 1000U + s * 960U, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 120U) == 120);

    build_ipv4_udp_port_pkt(adv, 60U, 1U, 254U, 49323U, 53003U);
    write_rtp_hdr_at(adv + 28U, 0x90U, 96U, s, 1000U + s * 960U, 0x12345678U);
    adv[42] = 0x01U;
    adv[43] = 0x00U;
    assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 60U) == 60);

    build_ipv4_udp_port_pkt(adv, 120U, 1U, 254U, 49324U, 53004U);
    write_rtp_hdr_at(adv + 28U, 0x80U, 96U, s, 50000U - (uint32_t)s * 1000U,
                     0x99887766U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 120U) == 120);
    adv_sent += 5U;
  }
  /* orphan RTCP on unpromoted flow must not promote */
  build_ipv4_udp_port_pkt(adv, 60U, 1U, 254U, 49330U, 53010U);
  adv[28] = 0x80U;
  adv[29] = 201U;
  adv[30] = 0x00U;
  adv[31] = 0x06U;
  assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 60U) == 60);
  adv_sent++;

  assert(box_wait_count(&srv_rx, adv_sent, 5000U));
  qlinq_vpn_stats_t cli_st = {0}, srv_st = {0};
  wait_stats_tx(cli, &cli_st, adv_sent, 2000U);
  assert(cli_st.media_flows_detected == 0U);
  assert(cli_st.media_packets_promoted == 0U);

  /* 2. payload-independent DSCP: EF and AF41 on non-excluded port promote
   * 100% of packets across arbitrary first-byte values (including MPEG-TS 0x47
   * and ciphertext bytes 0x00, 0x17, 0x65, 0xe3) without splitting the flow */
  const uint8_t dscp_payload_bytes[] = {0x00U, 0x17U, 0x47U,
                                        0x65U, 0x80U, 0xe3U};
  size_t dscp_sent = 0;
  for (size_t i = 0; i < sizeof(dscp_payload_bytes); i++) {
    build_ipv4_udp_port_pkt(adv, 140U, 1U, 254U, 49400U, 52100U);
    set_ipv4_dscp(adv, 34U);
    adv[28] = dscp_payload_bytes[i];
    assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 140U) == 140);

    build_ipv4_udp_port_pkt(adv, 140U, 1U, 254U, 49401U, 52101U);
    set_ipv4_dscp(adv, 46U);
    adv[28] = dscp_payload_bytes[i];
    assert(qlinq_vpn_os_tun_write(cli_sv[0], adv, 140U) == 140);
    dscp_sent += 2U;
  }
  assert(box_wait_count(&srv_rx, adv_sent + dscp_sent, 5000U));
  wait_stats_tx(cli, &cli_st, adv_sent + dscp_sent, 2000U);
  assert(cli_st.media_flows_detected == 0U);
  assert(cli_st.media_packets_promoted == dscp_sent);

  /* 3. multiplexed WebRTC BUNDLE on (49200 -> 56000) including B-frame video
   * PTS reordering + reverse-direction viewer RTCP feedback */
  uint8_t aud_pkt[160], vid_pkt[1440], bvid_pkt[900], mux_pkt[120];
  const uint32_t bframe_pts[6] = {90000U, 99000U,  93000U,
                                  96000U, 108000U, 102000U};
  size_t bundle_sent = 0;
  for (uint16_t step = 0; step < 6U; step++) {
    /* audio SSRC 0x11112222 (promotes on step 4 -> 2 promoted pkts: 4, 5) */
    build_ipv4_udp_port_pkt(aud_pkt, sizeof(aud_pkt), 1U, 254U, 49200U, 56000U);
    write_rtp_hdr_at(aud_pkt + 28U, 0x80U, 111U, (uint16_t)(100U + step),
                     48000U + (uint32_t)step * 960U, 0x11112222U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], aud_pkt, sizeof(aud_pkt)) ==
           (ssize_t)sizeof(aud_pkt));
    bundle_sent++;

    /* interleave STUN and DTLS datachannel on the same 5-tuple mid-warmup */
    build_ipv4_udp_port_pkt(mux_pkt, sizeof(mux_pkt), 1U, 254U, 49200U, 56000U);
    mux_pkt[28] = (step & 1U) ? 0x17U : 0x01U;
    assert(qlinq_vpn_os_tun_write(cli_sv[0], mux_pkt, sizeof(mux_pkt)) ==
           (ssize_t)sizeof(mux_pkt));
    bundle_sent++;

    /* 2-packet 1440B super-symbol video frames with 1-word RTP extension (X=1)
     * (promotes at frame 2 pkt 0 = 5th pkt -> 8 promoted video pkts) */
    for (uint16_t fp = 0; fp < 2U; fp++) {
      build_ipv4_udp_port_pkt(vid_pkt, sizeof(vid_pkt), 1U, 254U, 49200U,
                              56000U);
      write_rtp_hdr_at(vid_pkt + 28U, 0x90U,
                       (uint8_t)((fp == 1U ? 0x80U : 0x00U) | 96U),
                       (uint16_t)(500U + step * 2U + fp),
                       90000U + (uint32_t)step * 3000U, 0x33334444U);
      vid_pkt[40] = 0xbeU;
      vid_pkt[41] = 0xdeU;
      vid_pkt[42] = 0x00U;
      vid_pkt[43] = 0x01U;
      assert(qlinq_vpn_os_tun_write(cli_sv[0], vid_pkt, sizeof(vid_pkt)) ==
             (ssize_t)sizeof(vid_pkt));
      bundle_sent++;
    }

    /* decode-order B-frame video SSRC 0x55556666 with negative PTS steps
     * (+9000, -6000, +3000, +12000, -6000 -> promotes on step 4 -> 2 pkts) */
    build_ipv4_udp_port_pkt(bvid_pkt, sizeof(bvid_pkt), 1U, 254U, 49200U,
                            56000U);
    write_rtp_hdr_at(bvid_pkt + 28U, 0x80U, (uint8_t)(0x80U | 98U),
                     (uint16_t)(800U + step), bframe_pts[step], 0x55556666U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], bvid_pkt, sizeof(bvid_pkt)) ==
           (ssize_t)sizeof(bvid_pkt));
    bundle_sent++;
  }

  /* forward rtcp-mux RR on 56000 + classic port+1 RTCP SR on 56001 */
  build_ipv4_udp_port_pkt(mux_pkt, 60U, 1U, 254U, 49200U, 56000U);
  mux_pkt[28] = 0x80U;
  mux_pkt[29] = 201U;
  mux_pkt[30] = 0x00U;
  mux_pkt[31] = 0x06U;
  assert(qlinq_vpn_os_tun_write(cli_sv[0], mux_pkt, 60U) == 60);
  bundle_sent++;

  build_ipv4_udp_port_pkt(mux_pkt, 60U, 1U, 254U, 49200U, 56001U);
  mux_pkt[28] = 0x80U;
  mux_pkt[29] = 200U;
  mux_pkt[30] = 0x00U;
  mux_pkt[31] = 0x06U;
  assert(qlinq_vpn_os_tun_write(cli_sv[0], mux_pkt, 60U) == 60);
  bundle_sent++;

  /* IPv6 DSCP AF41 (34) behind hop-by-hop ext header promotes on packet 0 */
  memset(p6, 0, sizeof(p6));
  p6[0] = 0x68U;
  p6[1] = 0x80U;
  p6[5] = 32U;
  p6[6] = 0U;
  p6[7] = 64U;
  (void)inet_pton(AF_INET6, cli_cfg.local_tun_ip6, p6 + 8U);
  (void)inet_pton(AF_INET6, cli_cfg.remote_tun_ip6, p6 + 24U);
  p6[40] = 17U;
  p6[48] = 0xc0U;
  p6[49] = 0x30U;
  p6[50] = 0xdeU;
  p6[51] = 0xa8U;
  p6[53] = 24U;
  p6[56] = 0x47U;
  assert(qlinq_vpn_os_tun_write(cli_sv[0], p6, 72U) == 72);
  bundle_sent++;

  assert(box_wait_count(&srv_rx, adv_sent + dscp_sent + bundle_sent, 5000U));
  wait_stats_tx(cli, &cli_st, adv_sent + dscp_sent + bundle_sent, 2000U);
  wait_stats_rx(srv, &srv_st, adv_sent + dscp_sent + bundle_sent, 2000U);
  assert(srv_st.dropped_packets == 0U);
  assert(cli_st.media_flows_detected == 3U);
  /* 12 DSCP + 2 audio + 8 video + 2 B-frame video + 2 RTCP + 1 IPv6 DSCP */
  assert(cli_st.media_packets_promoted == dscp_sent + 15U);

  char json_buf[8192];
  size_t jlen =
      qlinq_vpn_format_stats_json(&cli_st, json_buf, sizeof(json_buf));
  assert(jlen > 0 && jlen < sizeof(json_buf));
  assert(strstr(json_buf, "\"media_flows_detected\":3") != NULL);
  assert(strstr(json_buf, "\"media_packets_promoted\":27") != NULL);

  /* 4. viewer reverse-direction RTCP feedback (srv sends 0 RTP packets):
   * rtcp-mux (56000->49200), paired port+1 (56001->49201), and asymmetric
   * ephemeral->remote-port+1 (61234->49201) promote; orphan RTCP does not */
  uint8_t rev_rtcp[60];
  const uint16_t rev_ports[4][2] = {
      {56000U, 49200U},
      {56001U, 49201U},
      {61234U, 49201U},
      {61234U, 53011U},
  };
  for (size_t r = 0; r < 4U; r++) {
    build_ipv4_udp_port_pkt(rev_rtcp, sizeof(rev_rtcp), 254U, 1U,
                            rev_ports[r][0], rev_ports[r][1]);
    rev_rtcp[28] = 0x80U;
    rev_rtcp[29] = 205U;
    rev_rtcp[30] = 0x00U;
    rev_rtcp[31] = 0x06U;
    assert(qlinq_vpn_session_inject_packet(srv, rev_rtcp, sizeof(rev_rtcp)));
  }
  struct pollfd cli_pfd = {.fd = cli_sv[0], .events = POLLIN};
  uint8_t rx_tmp[256];
  for (size_t r = 0; r < 4U; r++) {
    assert(poll(&cli_pfd, 1, 3000) == 1 && (cli_pfd.revents & POLLIN));
    assert(qlinq_vpn_os_tun_read(cli_sv[0], rx_tmp, sizeof(rx_tmp)) == 60);
  }
  wait_stats_tx(srv, &srv_st, 4U, 2000U);
  assert(srv_st.media_flows_detected == 0U);
  assert(srv_st.media_packets_promoted == 3U);

  /* 5. 8 wildly out-of-window sequence jumps demote a reused SSRC slot */
  uint64_t prom_before = cli_st.media_packets_promoted;
  for (uint16_t bad = 0; bad < 10U; bad++) {
    build_ipv4_udp_port_pkt(aud_pkt, sizeof(aud_pkt), 1U, 254U, 49200U, 56000U);
    write_rtp_hdr_at(aud_pkt + 28U, 0x80U, 111U, (uint16_t)(2000U + bad * 500U),
                     9000000U, 0x11112222U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], aud_pkt, sizeof(aud_pkt)) ==
           (ssize_t)sizeof(aud_pkt));
  }
  assert(
      box_wait_count(&srv_rx, adv_sent + dscp_sent + bundle_sent + 10U, 5000U));
  wait_stats_tx(cli, &cli_st, adv_sent + dscp_sent + bundle_sent + 10U, 2000U);
  assert(cli_st.media_packets_promoted == prom_before + 7U);

  close(cli_sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&srv_rx);

  /* 6. small single-packet video frames (<= 200 B, 30 fps M=1 and 60 fps M=0)
   * must receive the video deadline (220 ms), while both 20 ms (dts=960) and
   * paced 60 ms (dts>=2880 at 48 kHz) audio receive the shorter audio
   * deadline (55 ms) */
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
  int tiny_buf = 4096;
  (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &tiny_buf, sizeof(tiny_buf));
  (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &tiny_buf, sizeof(tiny_buf));
  assert(qlinq_vpn_os_set_nonblocking(sv[0]));

  qlinq_vpn_config_t dl_srv = srv_cfg;
  dl_srv.port = (uint16_t)(port + 1U);
  dl_srv.tun_output = NULL;
  dl_srv.tun_output_user_data = NULL;
  dl_srv.borrowed_tun_fd = sv[1];
  dl_srv.close_borrowed_tun = true;
  srv = qlinq_vpn_session_start(&dl_srv, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  qlinq_vpn_config_t dl_cli = cli_cfg;
  dl_cli.port = dl_srv.port;
  dl_cli.borrowed_tun_fd = -1;
  dl_cli.close_borrowed_tun = false;
  dl_cli.media_audio_budget_ms = 55U;
  dl_cli.media_video_budget_ms = 220U;
  cli = qlinq_vpn_session_start(&dl_cli, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  uint8_t s_aud[140], s_aud60[160], s_vid30[200], s_vid60[180], bulk[1440];
  build_ipv4_udp_port_pkt(bulk, sizeof(bulk), 1U, 254U, 40001U, 9999U);
  uint64_t pace_t0_ns = test_monotonic_ns();
  struct timespec pace_nap = {.tv_sec = 0, .tv_nsec = 60000000L};
  for (uint16_t w = 0; w < 4U; w++) {
    if (w > 0U)
      nanosleep(&pace_nap, NULL);
    uint64_t el_ns = test_monotonic_ns() - pace_t0_ns;
    uint32_t ts_48k = 20000U + (uint32_t)((el_ns * 48000ULL) / 1000000000ULL);
    uint32_t ts_90k = 90000U + (uint32_t)((el_ns * 90000ULL) / 1000000000ULL);

    build_ipv4_udp_port_pkt(s_aud, sizeof(s_aud), 1U, 254U, 49500U, 56500U);
    write_rtp_hdr_at(s_aud + 28U, 0x80U, 111U, (uint16_t)(10U + w),
                     10000U + (uint32_t)w * 960U, 0xa0d10001U);
    assert(qlinq_vpn_session_inject_packet(cli, s_aud, sizeof(s_aud)));

    build_ipv4_udp_port_pkt(s_aud60, sizeof(s_aud60), 1U, 254U, 49500U, 56500U);
    write_rtp_hdr_at(s_aud60 + 28U, 0x80U, 111U, (uint16_t)(30U + w), ts_48k,
                     0xa0d10060U);
    assert(qlinq_vpn_session_inject_packet(cli, s_aud60, sizeof(s_aud60)));

    build_ipv4_udp_port_pkt(s_vid30, sizeof(s_vid30), 1U, 254U, 49500U, 56500U);
    write_rtp_hdr_at(s_vid30 + 28U, 0x80U, (uint8_t)(0x80U | 96U),
                     (uint16_t)(50U + w), 90000U + (uint32_t)w * 3000U,
                     0x71de0001U);
    assert(qlinq_vpn_session_inject_packet(cli, s_vid30, sizeof(s_vid30)));

    build_ipv4_udp_port_pkt(s_vid60, sizeof(s_vid60), 1U, 254U, 49500U, 56500U);
    write_rtp_hdr_at(s_vid60 + 28U, 0x80U, 97U, (uint16_t)(90U + w * 4U),
                     ts_90k, 0x71de0002U);
    assert(qlinq_vpn_session_inject_packet(cli, s_vid60, sizeof(s_vid60)));
  }
  struct timespec warm_nap = {.tv_sec = 0, .tv_nsec = 30000000L};
  nanosleep(&warm_nap, NULL);
  uint8_t dbuf[2048];
  while (qlinq_vpn_os_tun_read(sv[0], dbuf, sizeof(dbuf)) > 0) {
  }

  /* block receiver TUN, then send packet #5 (promotion) of all 4 small flows */
  for (size_t i = 0; i < 16U; i++)
    assert(qlinq_vpn_session_inject_packet(cli, bulk, sizeof(bulk)));
  nanosleep(&warm_nap, NULL);
  uint64_t prom_el_ns = test_monotonic_ns() - pace_t0_ns;
  uint32_t prom_ts_48k =
      20000U + (uint32_t)((prom_el_ns * 48000ULL) / 1000000000ULL);
  uint32_t prom_ts_90k =
      90000U + (uint32_t)((prom_el_ns * 90000ULL) / 1000000000ULL);

  build_ipv4_udp_port_pkt(s_aud, sizeof(s_aud), 1U, 254U, 49500U, 56500U);
  write_rtp_hdr_at(s_aud + 28U, 0x80U, 111U, 14U, 10000U + 4U * 960U,
                   0xa0d10001U);
  s_aud[40] = 0xa5U;
  assert(qlinq_vpn_session_inject_packet(cli, s_aud, sizeof(s_aud)));

  build_ipv4_udp_port_pkt(s_aud60, sizeof(s_aud60), 1U, 254U, 49500U, 56500U);
  write_rtp_hdr_at(s_aud60 + 28U, 0x80U, 111U, 34U, prom_ts_48k, 0xa0d10060U);
  s_aud60[40] = 0xa6U;
  assert(qlinq_vpn_session_inject_packet(cli, s_aud60, sizeof(s_aud60)));

  build_ipv4_udp_port_pkt(s_vid30, sizeof(s_vid30), 1U, 254U, 49500U, 56500U);
  write_rtp_hdr_at(s_vid30 + 28U, 0x80U, (uint8_t)(0x80U | 96U), 54U,
                   90000U + 4U * 3000U, 0x71de0001U);
  s_vid30[40] = 0xb3U;
  assert(qlinq_vpn_session_inject_packet(cli, s_vid30, sizeof(s_vid30)));

  build_ipv4_udp_port_pkt(s_vid60, sizeof(s_vid60), 1U, 254U, 49500U, 56500U);
  write_rtp_hdr_at(s_vid60 + 28U, 0x80U, 97U, 106U, prom_ts_90k, 0x71de0002U);
  s_vid60[40] = 0xc6U;
  assert(qlinq_vpn_session_inject_packet(cli, s_vid60, sizeof(s_vid60)));

  /* hold TUN blocked for 110 ms (> 55 ms audio budget, < 220 ms video budget)
   */
  struct timespec hold_nap = {.tv_sec = 0, .tv_nsec = 110000000L};
  nanosleep(&hold_nap, NULL);

  bool saw_small_audio = false;
  bool saw_aud60 = false;
  bool saw_small_vid30 = false;
  bool saw_small_vid60 = false;
  uint16_t sp = 0, dp = 0;
  for (int round = 0; round < 20; round++) {
    ssize_t n;
    while ((n = qlinq_vpn_os_tun_read(sv[0], dbuf, sizeof(dbuf))) > 0) {
      if (qlinq_vpn_udp_ports(dbuf, (size_t)n, &sp, &dp) && dp == 56500U &&
          n > 40) {
        if (dbuf[40] == 0xa5U)
          saw_small_audio = true;
        if (dbuf[40] == 0xa6U)
          saw_aud60 = true;
        if (dbuf[40] == 0xb3U)
          saw_small_vid30 = true;
        if (dbuf[40] == 0xc6U)
          saw_small_vid60 = true;
      }
    }
    if (saw_small_vid30 && saw_small_vid60)
      break;
    struct timespec drain_nap = {.tv_sec = 0, .tv_nsec = 10000000L};
    nanosleep(&drain_nap, NULL);
  }
  wait_stats_rx_expired(srv, &srv_st, 2U, 2000U);
  wait_stats_tx(cli, &cli_st, 16U, 2000U);
  assert(cli_st.media_flows_detected == 4U);
  assert(cli_st.media_packets_promoted == 4U);
  assert(!saw_small_audio && !saw_aud60 && saw_small_vid30 && saw_small_vid60);
  assert(srv_st.rx_expired_in_tun_ring >= 2U);

  close(sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  printf("ok 20 - WebRTC BUNDLE, B-frame PTS, viewer RTCP, small-video "
         "deadline, and payload-independent DSCP\n");
}

static void write_mmtp_hdr_at(uint8_t *m, uint8_t b0, uint8_t b1,
                              uint16_t packet_id, uint32_t ts, uint32_t seq,
                              bool has_counter, uint32_t counter) {
  m[0] = b0;
  m[1] = b1;
  m[2] = (uint8_t)(packet_id >> 8);
  m[3] = (uint8_t)(packet_id & 0xffU);
  m[4] = (uint8_t)(ts >> 24);
  m[5] = (uint8_t)((ts >> 16) & 0xffU);
  m[6] = (uint8_t)((ts >> 8) & 0xffU);
  m[7] = (uint8_t)(ts & 0xffU);
  m[8] = (uint8_t)(seq >> 24);
  m[9] = (uint8_t)((seq >> 16) & 0xffU);
  m[10] = (uint8_t)((seq >> 8) & 0xffU);
  m[11] = (uint8_t)(seq & 0xffU);
  if (has_counter) {
    m[12] = (uint8_t)(counter >> 24);
    m[13] = (uint8_t)((counter >> 16) & 0xffU);
    m[14] = (uint8_t)((counter >> 8) & 0xffU);
    m[15] = (uint8_t)(counter & 0xffU);
  }
}

static void test_mmtp_media_detection(uint16_t port) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));
  char err[256] = {0};

  rx_box_t srv_rx;
  box_init(&srv_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = port;
  srv_cfg.mtu = 1460U;
  srv_cfg.mode = QLINQ_VPN_MODE_AUTO;
  srv_cfg.auto_media_lane = true;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.tun_output = on_rx_packet;
  srv_cfg.tun_output_user_data = &srv_rx;

  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  int cli_sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, cli_sv) == 0);
  int sbuf = 1024 * 1024;
  (void)setsockopt(cli_sv[0], SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
  (void)setsockopt(cli_sv[1], SOL_SOCKET, SO_RCVBUF, &sbuf, sizeof(sbuf));

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "127.0.0.1");
  cli_cfg.port = port;
  cli_cfg.mtu = 1460U;
  cli_cfg.mode = QLINQ_VPN_MODE_AUTO;
  cli_cfg.auto_media_lane = true;
  cli_cfg.multipath = false;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.borrowed_tun_fd = cli_sv[1];
  cli_cfg.close_borrowed_tun = true;

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  /* 1. negative MMTP cases: generic object (0x01), packet_id=0 MPU, reserved
   * bits, invalid FEC/type pairing, bad extension length, constant/+1/downward
   * timestamps, stalled packet_counter, orphan signaling, and QUIC short hdr */
  size_t neg_sent = 0;
  uint8_t pkt[160];
  for (uint32_t s = 0; s < 8U; s++) {
    /* generic object (type 0x01) is file delivery, not real-time media */
    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49600U, 57000U);
    write_mmtp_hdr_at(pkt + 28U, 0x00U, 0x01U, 0x0010U, 10000U + s * 2185U, s,
                      false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    /* packet_id == 0 is reserved for PA signaling, not MPU */
    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49601U, 57001U);
    write_mmtp_hdr_at(pkt + 28U, 0x00U, 0x00U, 0x0000U, 10000U + s * 2185U, s,
                      false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    /* v0 reserved bit r=1 (0x04) */
    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49602U, 57002U);
    write_mmtp_hdr_at(pkt + 28U, 0x04U, 0x00U, 0x0011U, 10000U + s * 2185U, s,
                      false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    /* AL-FEC protected source (FEC_type == 1) and repair (FEC_type == 2) stay
     * on the uncoded datagram lane to avoid double parity */
    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49603U, 57003U);
    write_mmtp_hdr_at(pkt + 28U, 0x08U, 0x00U, 0x0012U, 10000U + s * 2185U, s,
                      false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49611U, 57011U);
    write_mmtp_hdr_at(pkt + 28U, 0x10U, 0x03U, 0x0018U, 10000U + s * 2185U, s,
                      false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    /* overflowing v0 header extension length */
    build_ipv4_udp_port_pkt(pkt, 60U, 1U, 254U, 49604U, 57004U);
    write_mmtp_hdr_at(pkt + 28U, 0x02U, 0x00U, 0x0013U, 10000U + s * 2185U, s,
                      false, 0U);
    pkt[42] = 0x01U;
    pkt[43] = 0x00U;
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 60U) == 60);

    /* constant timestamp, +1 timestamp, downward timestamp */
    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49605U, 57005U);
    write_mmtp_hdr_at(pkt + 28U, 0x00U, 0x00U, 0x0014U, 50000U, s, false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49606U, 57006U);
    write_mmtp_hdr_at(pkt + 28U, 0x00U, 0x00U, 0x0015U, 50000U + s, s, false,
                      0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49607U, 57007U);
    write_mmtp_hdr_at(pkt + 28U, 0x00U, 0x00U, 0x0016U, 50000U - s * 1000U, s,
                      false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    /* C=1 with stalled packet_counter */
    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49608U, 57008U);
    write_mmtp_hdr_at(pkt + 28U, 0x20U, 0x00U, 0x0017U, 10000U + s * 2185U, s,
                      true, 42U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);

    /* QUIC 1-RTT short header (0x40 + constant 8B DCID + changing bytes 8..11)
     */
    build_ipv4_udp_port_pkt(pkt, 120U, 1U, 254U, 49609U, 57009U);
    write_mmtp_hdr_at(pkt + 28U, 0x40U, 0x00U, 0xabcdU, 0x11223344U,
                      0x9e3779b1U * (s + 1U), false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 120U) == 120);
    neg_sent += 11U;
  }
  /* orphan PA signaling on unpromoted 5-tuple must not promote */
  build_ipv4_udp_port_pkt(pkt, 80U, 1U, 254U, 49610U, 57010U);
  write_mmtp_hdr_at(pkt + 28U, 0x00U, 0x02U, 0x0000U, 10000U, 1U, false, 0U);
  assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, 80U) == 80);
  neg_sent++;

  assert(box_wait_count(&srv_rx, neg_sent, 5000U));
  qlinq_vpn_stats_t cli_st = {0}, srv_st = {0};
  wait_stats_tx(cli, &cli_st, neg_sent, 2000U);
  assert(cli_st.media_flows_detected == 0U);
  assert(cli_st.media_packets_promoted == 0U);

  /* 2. multiplexed unprotected MMTP session on (49700 -> 58000): v0 audio
   * (C=1), v0 video (C=1, X=1, RAP, 2-pkt burst), and v1 video (Q=1, RAP) */
  uint8_t aud[160], vid[1300], v1vid[900], sig[80];
  size_t mmtp_sent = 0;
  uint32_t pkt_counter = 100U;
  for (uint32_t step = 0; step < 6U; step++) {
    /* v0 audio MPU packet_id=0x0010, C=1 -> promotes on step 4 (2 promoted) */
    build_ipv4_udp_port_pkt(aud, sizeof(aud), 1U, 254U, 49700U, 58000U);
    write_mmtp_hdr_at(aud + 28U, 0x20U, 0x00U, 0x0010U, 100000U + step * 1311U,
                      1000U + step, true, pkt_counter++);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], aud, sizeof(aud)) ==
           (ssize_t)sizeof(aud));
    mmtp_sent++;

    /* v0 video MPU packet_id=0x0020, C=1, X=1 (4B ext), R=1 on pkt 0, 2 pkts
     * per frame -> promotes on frame 2 pkt 0 (5th pkt -> 8 promoted) */
    for (uint32_t fp = 0; fp < 2U; fp++) {
      build_ipv4_udp_port_pkt(vid, sizeof(vid), 1U, 254U, 49700U, 58000U);
      uint8_t b0 = (uint8_t)(0x22U | (fp == 0U ? 0x01U : 0x00U));
      write_mmtp_hdr_at(vid + 28U, b0, 0x00U, 0x0020U, 200000U + step * 2185U,
                        2000U + step * 2U + fp, true, pkt_counter++);
      /* header_extension: type=0x0001, length=4 */
      vid[44] = 0x00U;
      vid[45] = 0x01U;
      vid[46] = 0x00U;
      vid[47] = 0x04U;
      assert(qlinq_vpn_os_tun_write(cli_sv[0], vid, sizeof(vid)) ==
             (ssize_t)sizeof(vid));
      mmtp_sent++;
    }

    /* v1 video MPU packet_id=0x0030, Q=1, R=1 -> promotes on step 4 (2) */
    build_ipv4_udp_port_pkt(v1vid, sizeof(v1vid), 1U, 254U, 49700U, 58000U);
    write_mmtp_hdr_at(v1vid + 28U, 0x43U, 0x00U, 0x0030U,
                      300000U + step * 2185U, 3000U + step, false, 0U);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], v1vid, sizeof(v1vid)) ==
           (ssize_t)sizeof(v1vid));
    mmtp_sent++;
  }

  /* forward PA signaling (packet_id=0x0000, type=0x02) on promoted 5-tuple */
  build_ipv4_udp_port_pkt(sig, sizeof(sig), 1U, 254U, 49700U, 58000U);
  write_mmtp_hdr_at(sig + 28U, 0x00U, 0x02U, 0x0000U, 215000U, 1U, false, 0U);
  assert(qlinq_vpn_os_tun_write(cli_sv[0], sig, sizeof(sig)) ==
         (ssize_t)sizeof(sig));
  mmtp_sent++;

  assert(box_wait_count(&srv_rx, neg_sent + mmtp_sent, 5000U));
  wait_stats_tx(cli, &cli_st, neg_sent + mmtp_sent, 2000U);
  wait_stats_rx(srv, &srv_st, neg_sent + mmtp_sent, 2000U);
  assert(cli_st.media_flows_detected == 3U);
  /* 2 audio + 8 v0 video + 2 v1 video + 1 PA signaling = 13 */
  assert(cli_st.media_packets_promoted == 13U);

  /* 3. reverse-direction MMTP signaling (server sends 0 MMTP media) promotes
   * only on the promoted 5-tuple, not on an unrelated tuple */
  build_ipv4_udp_port_pkt(sig, sizeof(sig), 254U, 1U, 58000U, 49700U);
  write_mmtp_hdr_at(sig + 28U, 0x00U, 0x02U, 0x0000U, 220000U, 1U, false, 0U);
  assert(qlinq_vpn_session_inject_packet(srv, sig, sizeof(sig)));

  build_ipv4_udp_port_pkt(sig, sizeof(sig), 254U, 1U, 58099U, 49799U);
  write_mmtp_hdr_at(sig + 28U, 0x00U, 0x02U, 0x0000U, 220000U, 1U, false, 0U);
  assert(qlinq_vpn_session_inject_packet(srv, sig, sizeof(sig)));

  struct pollfd cli_pfd = {.fd = cli_sv[0], .events = POLLIN};
  uint8_t rx_tmp[256];
  for (size_t r = 0; r < 2U; r++) {
    assert(poll(&cli_pfd, 1, 3000) == 1 && (cli_pfd.revents & POLLIN));
    assert(qlinq_vpn_os_tun_read(cli_sv[0], rx_tmp, sizeof(rx_tmp)) ==
           (ssize_t)sizeof(sig));
  }
  wait_stats_tx(srv, &srv_st, 2U, 2000U);
  assert(srv_st.media_flows_detected == 0U);
  assert(srv_st.media_packets_promoted == 1U);

  /* 4. 8 wildly out-of-window sequence jumps demote a promoted MMTP slot */
  uint64_t prom_before = cli_st.media_packets_promoted;
  for (uint32_t bad = 0; bad < 10U; bad++) {
    build_ipv4_udp_port_pkt(aud, sizeof(aud), 1U, 254U, 49700U, 58000U);
    write_mmtp_hdr_at(aud + 28U, 0x20U, 0x00U, 0x0010U, 9000000U,
                      50000U + bad * 500U, true, pkt_counter++);
    assert(qlinq_vpn_os_tun_write(cli_sv[0], aud, sizeof(aud)) ==
           (ssize_t)sizeof(aud));
  }
  assert(box_wait_count(&srv_rx, neg_sent + mmtp_sent + 10U, 5000U));
  wait_stats_tx(cli, &cli_st, neg_sent + mmtp_sent + 10U, 2000U);
  assert(cli_st.media_packets_promoted == prom_before + 7U);

  close(cli_sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&srv_rx);

  /* 5. MMTP audio (160 B single-pkt/frame) receives 55 ms audio deadline while
   * both burst small-packet video (200 B) and large-packet video (1100 B)
   * receive 220 ms video deadline */
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
  int tiny_buf = 4096;
  (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &tiny_buf, sizeof(tiny_buf));
  (void)setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &tiny_buf, sizeof(tiny_buf));
  assert(qlinq_vpn_os_set_nonblocking(sv[0]));

  qlinq_vpn_config_t dl_srv = srv_cfg;
  dl_srv.port = (uint16_t)(port + 1U);
  dl_srv.tun_output = NULL;
  dl_srv.tun_output_user_data = NULL;
  dl_srv.borrowed_tun_fd = sv[1];
  dl_srv.close_borrowed_tun = true;
  srv = qlinq_vpn_session_start(&dl_srv, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  qlinq_vpn_config_t dl_cli = cli_cfg;
  dl_cli.port = dl_srv.port;
  dl_cli.borrowed_tun_fd = -1;
  dl_cli.close_borrowed_tun = false;
  dl_cli.media_audio_budget_ms = 55U;
  dl_cli.media_video_budget_ms = 220U;
  cli = qlinq_vpn_session_start(&dl_cli, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  uint8_t m_aud[160], m_svid[200], m_bvid[1100], bulk[1440];
  build_ipv4_udp_port_pkt(bulk, sizeof(bulk), 1U, 254U, 40001U, 9999U);
  for (uint32_t w = 0; w < 4U; w++) {
    build_ipv4_udp_port_pkt(m_aud, sizeof(m_aud), 1U, 254U, 49800U, 58100U);
    write_mmtp_hdr_at(m_aud + 28U, 0x00U, 0x00U, 0x0101U, 10000U + w * 1311U,
                      10U + w, false, 0U);
    assert(qlinq_vpn_session_inject_packet(cli, m_aud, sizeof(m_aud)));

    /* 2-packet same-TS burst on small 200B video frames */
    build_ipv4_udp_port_pkt(m_svid, sizeof(m_svid), 1U, 254U, 49800U, 58100U);
    write_mmtp_hdr_at(m_svid + 28U, 0x00U, 0x00U, 0x0102U,
                      20000U + (w / 2U) * 2185U, 50U + w, false, 0U);
    assert(qlinq_vpn_session_inject_packet(cli, m_svid, sizeof(m_svid)));

    build_ipv4_udp_port_pkt(m_bvid, sizeof(m_bvid), 1U, 254U, 49800U, 58100U);
    write_mmtp_hdr_at(m_bvid + 28U, 0x01U, 0x00U, 0x0103U, 30000U + w * 2185U,
                      90U + w, false, 0U);
    assert(qlinq_vpn_session_inject_packet(cli, m_bvid, sizeof(m_bvid)));
  }
  struct timespec warm_nap = {.tv_sec = 0, .tv_nsec = 30000000L};
  nanosleep(&warm_nap, NULL);
  uint8_t dbuf[2048];
  while (qlinq_vpn_os_tun_read(sv[0], dbuf, sizeof(dbuf)) > 0) {
  }

  for (size_t i = 0; i < 16U; i++)
    assert(qlinq_vpn_session_inject_packet(cli, bulk, sizeof(bulk)));
  nanosleep(&warm_nap, NULL);

  build_ipv4_udp_port_pkt(m_aud, sizeof(m_aud), 1U, 254U, 49800U, 58100U);
  write_mmtp_hdr_at(m_aud + 28U, 0x00U, 0x00U, 0x0101U, 10000U + 4U * 1311U,
                    14U, false, 0U);
  m_aud[40] = 0xd1U;
  assert(qlinq_vpn_session_inject_packet(cli, m_aud, sizeof(m_aud)));

  build_ipv4_udp_port_pkt(m_svid, sizeof(m_svid), 1U, 254U, 49800U, 58100U);
  write_mmtp_hdr_at(m_svid + 28U, 0x00U, 0x00U, 0x0102U, 20000U + 2U * 2185U,
                    54U, false, 0U);
  m_svid[40] = 0xd2U;
  assert(qlinq_vpn_session_inject_packet(cli, m_svid, sizeof(m_svid)));

  build_ipv4_udp_port_pkt(m_bvid, sizeof(m_bvid), 1U, 254U, 49800U, 58100U);
  write_mmtp_hdr_at(m_bvid + 28U, 0x01U, 0x00U, 0x0103U, 30000U + 4U * 2185U,
                    94U, false, 0U);
  m_bvid[40] = 0xd3U;
  assert(qlinq_vpn_session_inject_packet(cli, m_bvid, sizeof(m_bvid)));

  struct timespec hold_nap = {.tv_sec = 0, .tv_nsec = 110000000L};
  nanosleep(&hold_nap, NULL);

  bool saw_aud = false, saw_svid = false, saw_bvid = false;
  uint16_t sp = 0, dp = 0;
  for (int round = 0; round < 20; round++) {
    ssize_t n;
    while ((n = qlinq_vpn_os_tun_read(sv[0], dbuf, sizeof(dbuf))) > 0) {
      if (qlinq_vpn_udp_ports(dbuf, (size_t)n, &sp, &dp) && dp == 58100U &&
          n > 40) {
        if (dbuf[40] == 0xd1U)
          saw_aud = true;
        if (dbuf[40] == 0xd2U)
          saw_svid = true;
        if (dbuf[40] == 0xd3U)
          saw_bvid = true;
      }
    }
    if (saw_svid && saw_bvid)
      break;
    struct timespec drain_nap = {.tv_sec = 0, .tv_nsec = 10000000L};
    nanosleep(&drain_nap, NULL);
  }
  wait_stats_rx_expired(srv, &srv_st, 1U, 2000U);
  wait_stats_tx(cli, &cli_st, 15U, 2000U);
  assert(cli_st.media_flows_detected == 3U);
  assert(cli_st.media_packets_promoted == 3U);
  assert(!saw_aud && saw_svid && saw_bvid);
  assert(srv_st.rx_expired_in_tun_ring >= 1U);

  close(sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  printf("ok 21 - MMTP v0/v1 detection, AL-FEC skip, signaling, demotion, "
         "and audio/video deadlines\n");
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
  test_fixedrate_fragmented_mtu_delivery(29455);
  test_ecn_ce_and_fq_multiflow_burst(29456);
  test_auto_media_lane_policy_and_expiry(29457);
  test_auto_media_detection_bundle_and_adversarial(29460);
  test_mmtp_media_detection(29462);
  return 0;
}
