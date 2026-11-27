#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "QlinqVpnBridge.h"
#include "qlinq_vpn.h"

#include <openssl/crypto.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

struct qlinq_vpn_ios_handle {
  qlinq_vpn_session_t *session;
  qlinq_vpn_ios_packet_cb pkt_cb;
  qlinq_vpn_ios_state_cb state_cb;
  void *cb_ctx;
  atomic_bool stopping;
  atomic_int last_state;
};

static void bridge_tun_output(const uint8_t *packet, size_t len,
                              void *user_data) {
  qlinq_vpn_ios_handle_t *h = user_data;
  if (!h || atomic_load_explicit(&h->stopping, memory_order_relaxed) ||
      !h->pkt_cb || !packet || len < 20)
    return;
  int ver = qlinq_vpn_ip_packet_version(packet, len);
  int af = (ver == 6) ? AF_INET6 : AF_INET;
  h->pkt_cb(packet, len, af, h->cb_ctx);
}

static void bridge_on_state(qlinq_vpn_state_t state, const char *detail,
                            void *user_data) {
  qlinq_vpn_ios_handle_t *h = user_data;
  if (!h)
    return;
  atomic_store_explicit(&h->last_state, (int)state, memory_order_relaxed);
  if (!atomic_load_explicit(&h->stopping, memory_order_relaxed) && h->state_cb)
    h->state_cb((int)state, detail ? detail : "", h->cb_ctx);
}

qlinq_vpn_ios_handle_t *
qlinq_vpn_ios_start(const char *server_host, uint16_t port,
                    const uint8_t *key32, const char *mode_name, bool multipath,
                    uint16_t mtu, const char *temp_dir,
                    qlinq_vpn_ios_packet_cb cb, qlinq_vpn_ios_state_cb state_cb,
                    void *cb_ctx, char *err_buf, size_t err_cap) {
  if (!server_host || !*server_host || strlen(server_host) >= 256 || !key32 ||
      port == 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "invalid server or key parameters");
    return NULL;
  }
  if (temp_dir && *temp_dir)
    setenv("TMPDIR", temp_dir, 1);

  qlinq_vpn_ios_handle_t *h = calloc(1, sizeof(*h));
  if (!h)
    return NULL;
  h->pkt_cb = cb;
  h->state_cb = state_cb;
  h->cb_ctx = cb_ctx;
  atomic_init(&h->stopping, false);
  atomic_init(&h->last_state, (int)QLINQ_VPN_STATE_STARTING);

  qlinq_vpn_config_t cfg;
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cfg.key, key32, QLINQ_VPN_KEY_BYTES);
  snprintf(cfg.server_host, sizeof(cfg.server_host), "%s", server_host);
  cfg.port = port;
  if (mode_name && *mode_name)
    (void)qlinq_vpn_mode_parse(mode_name, &cfg.mode);
  cfg.multipath = multipath;
  cfg.mtu = (mtu >= QLINQ_VPN_MIN_MTU && mtu <= QLINQ_VPN_MAX_MTU)
                ? mtu
                : QLINQ_VPN_DEFAULT_MTU;
  cfg.configure_os_network = false;
  cfg.fwmark = 0;
  cfg.tun_output = bridge_tun_output;
  cfg.tun_output_user_data = h;
  cfg.state_cb = bridge_on_state;
  cfg.state_user_data = h;

  h->session = qlinq_vpn_session_start(&cfg, err_buf, err_cap);
  OPENSSL_cleanse(&cfg, sizeof(cfg));
  if (!h->session) {
    free(h);
    return NULL;
  }
  return h;
}

bool qlinq_vpn_ios_wait_ready(qlinq_vpn_ios_handle_t *h, uint32_t timeout_ms,
                              char *resolved_ip_out, size_t ip_cap,
                              char *err_buf, size_t err_cap) {
  if (!h || !h->session)
    return false;
  bool ok = qlinq_vpn_session_wait_connected(h->session, timeout_ms, err_buf,
                                             err_cap);
  if (ok && resolved_ip_out && ip_cap > 0) {
    snprintf(resolved_ip_out, ip_cap, "%s",
             qlinq_vpn_session_resolved_ip(h->session));
  }
  return ok;
}

bool qlinq_vpn_ios_send_packet(qlinq_vpn_ios_handle_t *h, const uint8_t *bytes,
                               size_t len) {
  if (!h || !h->session)
    return false;
  return qlinq_vpn_session_inject_packet(h->session, bytes, len);
}

bool qlinq_vpn_ios_is_connected(qlinq_vpn_ios_handle_t *h) {
  if (!h || !h->session)
    return false;
  qlinq_vpn_stats_t st;
  qlinq_vpn_session_get_stats(h->session, &st);
  return st.connected;
}

size_t qlinq_vpn_ios_stats_json(qlinq_vpn_ios_handle_t *h, char *buf,
                                size_t cap) {
  qlinq_vpn_stats_t st;
  memset(&st, 0, sizeof(st));
  if (h && h->session)
    qlinq_vpn_session_get_stats(h->session, &st);
  return qlinq_vpn_format_stats_json(&st, buf, cap);
}

int qlinq_vpn_ios_get_state(qlinq_vpn_ios_handle_t *h) {
  if (!h)
    return (int)QLINQ_VPN_STATE_STOPPED;
  return atomic_load_explicit(&h->last_state, memory_order_relaxed);
}

void qlinq_vpn_ios_cancel(qlinq_vpn_ios_handle_t *h) {
  if (!h)
    return;
  atomic_store_explicit(&h->stopping, true, memory_order_relaxed);
  if (h->session)
    qlinq_vpn_session_stop(h->session);
}

void qlinq_vpn_ios_stop(qlinq_vpn_ios_handle_t *h) {
  if (!h)
    return;
  atomic_store_explicit(&h->stopping, true, memory_order_relaxed);
  if (h->session) {
    qlinq_vpn_session_destroy(h->session);
    h->session = NULL;
  }
  free(h);
}
