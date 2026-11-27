#include "qlinq_vpn.h"
#include "crypto.h"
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

static void on_ios_rx_packet(const uint8_t *pkt, size_t len, int af, void *ud) {
  (void)af;
  on_rx_packet(pkt, len, ud);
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

  /* verify deterministic mTLS cert derivation & SPKI pinning */
  qlinq_vpn_credentials_t srv_c, cli_c, bad_c;
  char err[128] = {0};
  assert(qlinq_vpn_credentials_create(k1, QLINQ_VPN_ROLE_SERVER, "127.0.0.1",
                                      &srv_c, err, sizeof(err)));
  assert(qlinq_vpn_credentials_create(k1, QLINQ_VPN_ROLE_CLIENT, "127.0.0.1",
                                      &cli_c, err, sizeof(err)));
  assert(memcmp(srv_c.auth_token, cli_c.auth_token,
                QLINQ_VPN_AUTH_TOKEN_BYTES) == 0);
  assert(srv_c.ca_spki_len == cli_c.ca_spki_len);
  assert(memcmp(srv_c.ca_spki, cli_c.ca_spki, srv_c.ca_spki_len) == 0);

  uint8_t k_bad[QLINQ_VPN_KEY_BYTES];
  memcpy(k_bad, k1, QLINQ_VPN_KEY_BYTES);
  k_bad[0] ^= 0x01U;
  assert(qlinq_vpn_credentials_create(k_bad, QLINQ_VPN_ROLE_CLIENT, "127.0.0.1",
                                      &bad_c, err, sizeof(err)));
  assert(memcmp(srv_c.auth_token, bad_c.auth_token,
                QLINQ_VPN_AUTH_TOKEN_BYTES) != 0);

  FILE *cert_file = fopen(cli_c.cert_path, "r");
  assert(cert_file);
  X509 *cert = PEM_read_X509(cert_file, NULL, NULL, NULL);
  fclose(cert_file);
  assert(cert);
  unsigned char *der = NULL;
  int der_len = i2d_X509(cert, &der);
  assert(der_len > 0);
  assert(qlinq_vpn_credentials_verify_peer_der(&srv_c, der, (size_t)der_len));
  assert(!qlinq_vpn_credentials_verify_peer_der(&cli_c, der, (size_t)der_len));
  assert(!qlinq_vpn_credentials_verify_peer_der(&bad_c, der, (size_t)der_len));
  assert(
      !qlinq_vpn_credentials_verify_peer_der(&srv_c, der, (size_t)der_len - 1));
  OPENSSL_free(der);
  X509_free(cert);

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
  if (mode == QLINQ_VPN_MODE_FIXEDRATE) {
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

  /* allow subscription control frame to reach server */
  struct timespec nap = {.tv_sec = 0, .tv_nsec = 60000000L};
  nanosleep(&nap, NULL);

  uint8_t syn_pkt[64];
  size_t syn_len = build_ipv4_tcp_syn(syn_pkt, 1460);
  assert(qlinq_vpn_session_inject_packet(cli, syn_pkt, syn_len));
  assert(box_wait_count(&srv_rx, 1, 3000));
  assert(srv_rx.last_len == 44);
  assert(((srv_rx.last_pkt[42] << 8) | srv_rx.last_pkt[43]) == 1340);

  uint8_t reply_pkt[64];
  size_t reply_len = build_ipv4_tcp_syn(reply_pkt, 1420);
  assert(qlinq_vpn_session_inject_packet(srv, reply_pkt, reply_len));
  assert(box_wait_count(&cli_rx, 1, 3000));
  assert(cli_rx.last_len == 44);
  assert(((cli_rx.last_pkt[42] << 8) | cli_rx.last_pkt[43]) == 1340);

  qlinq_vpn_stats_t st;
  /* allow periodic stats sync to capture wire byte counters */
  nanosleep(&nap, NULL);
  nanosleep(&nap, NULL);
  nanosleep(&nap, NULL);
  nanosleep(&nap, NULL);
  nanosleep(&nap, NULL);
  qlinq_vpn_session_get_stats(cli, &st);
  assert(st.connected);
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

  rx_box_t srv_rx, ios_rx;
  box_init(&srv_rx);
  box_init(&ios_rx);

  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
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
  qlinq_vpn_ios_handle_t *ios =
      qlinq_vpn_ios_start("127.0.0.1", port, key, "fixedrate", false, 1380,
                          "/tmp", on_ios_rx_packet, &ios_rx, err, sizeof(err));
  assert(ios != NULL);
  assert(qlinq_vpn_ios_wait_ready(ios, 5000, resolved, sizeof(resolved), err,
                                  sizeof(err)));
  assert(strcmp(resolved, "127.0.0.1") == 0);
  assert(qlinq_vpn_ios_is_connected(ios));

  struct timespec nap = {.tv_sec = 0, .tv_nsec = 60000000L};
  nanosleep(&nap, NULL);

  uint8_t pkt[64];
  size_t plen = build_ipv4_tcp_syn(pkt, 1460);
  assert(qlinq_vpn_ios_send_packet(ios, pkt, plen));
  assert(box_wait_count(&srv_rx, 1, 3000));

  assert(qlinq_vpn_session_inject_packet(srv, pkt, plen));
  assert(box_wait_count(&ios_rx, 1, 3000));

  char ios_json[2048];
  size_t ij_len = qlinq_vpn_ios_stats_json(ios, ios_json, sizeof(ios_json));
  assert(ij_len > 0 && strstr(ios_json, "\"connected\":true") != NULL);
  assert(strstr(ios_json, "\"paths\":[{") != NULL);

  qlinq_vpn_ios_stop(ios);
  qlinq_vpn_session_destroy(srv);
  box_destroy(&ios_rx);
  box_destroy(&srv_rx);
  printf("ok 4 - iOS C bridge end-to-end packet flow\n");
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

static void test_session_validation_and_cleanup(void) {
  qlinq_vpn_config_t cfg;
  char err[256] = {0};
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_CLIENT);
  cfg.configure_os_network = false;
  cfg.uplink_count = QLINQ_VPN_MAX_UPLINKS + 1;
  assert(!qlinq_vpn_session_start(&cfg, err, sizeof(err)));
  cfg.uplink_count = 0;
  memset(cfg.server_host, 'x', sizeof(cfg.server_host));
  assert(!qlinq_vpn_session_start(&cfg, err, sizeof(err)));
  memset(cfg.server_host, 0, sizeof(cfg.server_host));
  cfg.mode = (qlinq_vpn_mode_t)99;
  assert(!qlinq_vpn_session_start(&cfg, err, sizeof(err)));
  cfg.mode = QLINQ_VPN_MODE_FIXEDRATE;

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
  assert(failures >= 1);
  assert(fcntl(tun_pipe[0], F_GETFD) == -1 && errno == EBADF);
  close(tun_pipe[1]);
  printf("ok 6 - session validation, failure notification, and descriptor "
         "cleanup\n");
}

int main(void) {
  test_keys_and_deterministic_mtls();
  test_packet_and_mss_clamping();
  test_tunnel_mode(QLINQ_VPN_MODE_FIXEDRATE, 29441);
  test_tunnel_mode(QLINQ_VPN_MODE_DATAGRAM, 29442);
  test_tunnel_mode(QLINQ_VPN_MODE_RATELESS, 29443);
  test_tunnel_mode(QLINQ_VPN_MODE_RELIABLE, 29444);
  printf("ok 3 - end-to-end encrypted tunnel (fixedrate, datagram, rateless, "
         "reliable)\n");
  test_ios_bridge(29445);
  test_iface_loop_filter();
  test_session_validation_and_cleanup();
  test_packet_boundaries();
  return 0;
}
