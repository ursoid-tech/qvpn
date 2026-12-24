#include "qlinq_vpn.h"
#include "os.h"
#include "nm_settings.h"

#include <arpa/inet.h>
#include <errno.h>
#include <gio/gio.h>
#include <glib-unix.h>
#include <glib.h>
#include <openssl/crypto.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NM_DBUS_SERVICE_QLINQ_VPN "org.freedesktop.NetworkManager.qlinq-vpn"
#define NM_DBUS_PATH_VPN_PLUGIN "/org/freedesktop/NetworkManager/VPN/Plugin"
#define NM_DBUS_INTERFACE_VPN_PLUGIN "org.freedesktop.NetworkManager.VPN.Plugin"
#define QLINQ_VPN_DBUS_INTERFACE_STATS "io.sleepybishop.QlinqVpn.Stats"

enum {
  NM_VPN_STATE_UNKNOWN = 0,
  NM_VPN_STATE_INIT = 1,
  NM_VPN_STATE_SHUTDOWN = 2,
  NM_VPN_STATE_STARTING = 3,
  NM_VPN_STATE_STARTED = 4,
  NM_VPN_STATE_STOPPING = 5,
  NM_VPN_STATE_STOPPED = 6
};

enum {
  NM_VPN_FAILURE_LOGIN_FAILED = 0,
  NM_VPN_FAILURE_CONNECT_FAILED = 1,
  NM_VPN_FAILURE_BAD_IP_CONFIG = 2
};

static const gchar introspection_xml[] =
    "<node>"
    "  <interface name='org.freedesktop.NetworkManager.VPN.Plugin'>"
    "    <method name='Connect'>"
    "      <arg name='connection' type='a{sa{sv}}' direction='in'/>"
    "    </method>"
    "    <method name='ConnectInteractive'>"
    "      <arg name='connection' type='a{sa{sv}}' direction='in'/>"
    "      <arg name='details' type='a{sv}' direction='in'/>"
    "    </method>"
    "    <method name='NeedSecrets'>"
    "      <arg name='settings' type='a{sa{sv}}' direction='in'/>"
    "      <arg name='setting_name' type='s' direction='out'/>"
    "    </method>"
    "    <method name='Disconnect'/>"
    "    <method name='SetConfig'>"
    "      <arg name='config' type='a{sv}' direction='in'/>"
    "    </method>"
    "    <method name='SetIp4Config'>"
    "      <arg name='config' type='a{sv}' direction='in'/>"
    "    </method>"
    "    <method name='SetIp6Config'>"
    "      <arg name='config' type='a{sv}' direction='in'/>"
    "    </method>"
    "    <method name='SetFailure'>"
    "      <arg name='reason' type='s' direction='in'/>"
    "    </method>"
    "    <method name='NewSecrets'>"
    "      <arg name='connection' type='a{sa{sv}}' direction='in'/>"
    "    </method>"
    "    <signal name='StateChanged'>"
    "      <arg name='state' type='u'/>"
    "    </signal>"
    "    <signal name='SecretsRequired'>"
    "      <arg name='message' type='s'/>"
    "      <arg name='secrets' type='as'/>"
    "    </signal>"
    "    <signal name='Config'>"
    "      <arg name='config' type='a{sv}'/>"
    "    </signal>"
    "    <signal name='Ip4Config'>"
    "      <arg name='ip4config' type='a{sv}'/>"
    "    </signal>"
    "    <signal name='Ip6Config'>"
    "      <arg name='ip6config' type='a{sv}'/>"
    "    </signal>"
    "    <signal name='LoginBanner'>"
    "      <arg name='banner' type='s'/>"
    "    </signal>"
    "    <signal name='Failure'>"
    "      <arg name='reason' type='u'/>"
    "    </signal>"
    "    <property name='State' type='u' access='read'/>"
    "  </interface>"
    "  <interface name='io.sleepybishop.QlinqVpn.Stats'>"
    "    <method name='GetStats'>"
    "      <arg name='json' type='s' direction='out'/>"
    "    </method>"
    "    <method name='GetIdentity'>"
    "      <arg name='id' type='s' direction='out'/>"
    "      <arg name='uuid' type='s' direction='out'/>"
    "    </method>"
    "  </interface>"
    "</node>";

typedef struct {
  GMainLoop *loop;
  GDBusConnection *conn;
  guint reg_id;
  guint stats_reg_id;
  guint poll_timer_id;
  guint32 state;
  bool persist;
  bool mock_tun;
  bool reconnecting;
  gint session_state;

  qlinq_vpn_config_t cfg;
  qlinq_vpn_session_t *session;
  int tun_fd;
  char tun_ifname[IFNAMSIZ];
  char dns_list[128];
  char conn_id[65];
  char conn_uuid[65];
  bool never_default4;
  bool never_default6;
  uint64_t connect_started_us;
} nm_plugin_ctx_t;

static void emit_state(nm_plugin_ctx_t *ctx, guint32 new_state) {
  if (ctx->state == new_state)
    return;
  ctx->state = new_state;
  if (!ctx->conn)
    return;

  (void)g_dbus_connection_emit_signal(
      ctx->conn, NULL, NM_DBUS_PATH_VPN_PLUGIN, NM_DBUS_INTERFACE_VPN_PLUGIN,
      "StateChanged", g_variant_new("(u)", new_state), NULL);

  GVariantBuilder changed;
  g_variant_builder_init(&changed, G_VARIANT_TYPE("a{sv}"));
  g_variant_builder_add(&changed, "{sv}", "State",
                        g_variant_new_uint32(new_state));
  GVariantBuilder invalidated;
  g_variant_builder_init(&invalidated, G_VARIANT_TYPE("as"));
  (void)g_dbus_connection_emit_signal(
      ctx->conn, NULL, NM_DBUS_PATH_VPN_PLUGIN,
      "org.freedesktop.DBus.Properties", "PropertiesChanged",
      g_variant_new("(sa{sv}as)", NM_DBUS_INTERFACE_VPN_PLUGIN, &changed,
                    &invalidated),
      NULL);
}

static void emit_failure(nm_plugin_ctx_t *ctx, guint32 reason) {
  if (!ctx->conn)
    return;
  (void)g_dbus_connection_emit_signal(ctx->conn, NULL, NM_DBUS_PATH_VPN_PLUGIN,
                                      NM_DBUS_INTERFACE_VPN_PLUGIN, "Failure",
                                      g_variant_new("(u)", reason), NULL);
}

static void teardown_tunnel(nm_plugin_ctx_t *ctx, bool to_stopped) {
  if (ctx->poll_timer_id != 0) {
    g_source_remove(ctx->poll_timer_id);
    ctx->poll_timer_id = 0;
  }
  if (ctx->session) {
    if (to_stopped && ctx->state != NM_VPN_STATE_STOPPED)
      emit_state(ctx, NM_VPN_STATE_STOPPING);
    qlinq_vpn_session_destroy(ctx->session);
    ctx->session = NULL;
  }
  if (ctx->tun_fd >= 0) {
    close(ctx->tun_fd);
    ctx->tun_fd = -1;
  }
  ctx->tun_ifname[0] = '\0';
  ctx->conn_id[0] = '\0';
  ctx->conn_uuid[0] = '\0';
  ctx->reconnecting = false;
  OPENSSL_cleanse(&ctx->cfg, sizeof(ctx->cfg));
  if (to_stopped)
    emit_state(ctx, NM_VPN_STATE_STOPPED);
}

static const char *dict_lookup_str(GVariant *dict, const char *key) {
  if (!dict)
    return NULL;
  const char *val = NULL;
  if (g_variant_is_of_type(dict, G_VARIANT_TYPE("a{ss}")) ||
      g_variant_is_of_type(dict, G_VARIANT_TYPE("a{sv}"))) {
    if (g_variant_lookup(dict, key, "&s", &val))
      return val;
  }
  return NULL;
}

static bool extract_vpn_dicts(GVariant *connection, GVariant **data_out,
                              GVariant **secrets_out, bool *never_default4_out,
                              bool *never_default6_out, char conn_id_out[65],
                              char conn_uuid_out[65]) {
  *data_out = NULL;
  *secrets_out = NULL;
  if (never_default4_out)
    *never_default4_out = false;
  if (never_default6_out)
    *never_default6_out = false;
  if (conn_id_out)
    conn_id_out[0] = '\0';
  if (conn_uuid_out)
    conn_uuid_out[0] = '\0';

  GVariant *conn_meta =
      g_variant_lookup_value(connection, "connection", G_VARIANT_TYPE("a{sv}"));
  if (conn_meta) {
    const char *cid = NULL;
    const char *cuuid = NULL;
    if (conn_id_out && g_variant_lookup(conn_meta, "id", "&s", &cid) && cid)
      snprintf(conn_id_out, 65, "%s", cid);
    if (conn_uuid_out && g_variant_lookup(conn_meta, "uuid", "&s", &cuuid) &&
        cuuid)
      snprintf(conn_uuid_out, 65, "%s", cuuid);
    g_variant_unref(conn_meta);
  }

  GVariant *vpn =
      g_variant_lookup_value(connection, "vpn", G_VARIANT_TYPE("a{sv}"));
  if (!vpn)
    return false;

  *data_out = g_variant_lookup_value(vpn, "data", NULL);
  *secrets_out = g_variant_lookup_value(vpn, "secrets", NULL);
  g_variant_unref(vpn);

  bool legacy_nd = false;
  const char *nd_s = dict_lookup_str(*data_out, "never-default");
  if (nd_s && (strcmp(nd_s, "yes") == 0 || strcmp(nd_s, "true") == 0 ||
               strcmp(nd_s, "1") == 0))
    legacy_nd = true;

  if (never_default4_out) {
    *never_default4_out = legacy_nd;
    GVariant *ip4 =
        g_variant_lookup_value(connection, "ipv4", G_VARIANT_TYPE("a{sv}"));
    if (ip4) {
      gboolean nd = FALSE;
      if (g_variant_lookup(ip4, "never-default", "b", &nd))
        *never_default4_out = nd ? true : false;
      g_variant_unref(ip4);
    }
  }
  if (never_default6_out) {
    *never_default6_out = legacy_nd;
    GVariant *ip6 =
        g_variant_lookup_value(connection, "ipv6", G_VARIANT_TYPE("a{sv}"));
    if (ip6) {
      gboolean nd = FALSE;
      if (g_variant_lookup(ip6, "never-default", "b", &nd))
        *never_default6_out = nd ? true : false;
      g_variant_unref(ip6);
    }
  }
  return *data_out != NULL;
}

static bool resolve_secret_key(GVariant *data_dict, GVariant *secrets_dict,
                               uint8_t key_out[QLINQ_VPN_KEY_BYTES]) {
  (void)data_dict;
  /* require inline key text so root service never opens user-supplied paths */
  const char *secret_str = dict_lookup_str(secrets_dict, "key");
  return secret_str && *secret_str &&
         qlinq_vpn_parse_key_text(secret_str, key_out);
}

static bool parse_nm_connection(nm_plugin_ctx_t *ctx, GVariant *connection,
                                char *err_buf, size_t err_cap) {
  GVariant *data_dict = NULL;
  GVariant *secrets_dict = NULL;
  bool never_default4 = false;
  bool never_default6 = false;
  char conn_id[65] = {0};
  char conn_uuid[65] = {0};
  if (!extract_vpn_dicts(connection, &data_dict, &secrets_dict, &never_default4,
                         &never_default6, conn_id, conn_uuid)) {
    snprintf(err_buf, err_cap, "missing vpn.data dictionary in NM connection");
    if (data_dict)
      g_variant_unref(data_dict);
    if (secrets_dict)
      g_variant_unref(secrets_dict);
    return false;
  }

  qlinq_vpn_config_t cfg;
  qlinq_vpn_config_init(&cfg, QLINQ_VPN_ROLE_CLIENT);
  cfg.configure_os_network = false;
  cfg.fwmark = 0;

  bool ok = false;
  const char *remote = dict_lookup_str(data_dict, "remote");
  if (!nm_valid_host(remote)) {
    snprintf(err_buf, err_cap,
             "missing or invalid vpn.data 'remote' server address");
    goto done;
  }
  snprintf(cfg.server_host, sizeof(cfg.server_host), "%s", remote);

  if (!resolve_secret_key(data_dict, secrets_dict, cfg.key)) {
    snprintf(err_buf, err_cap, "missing or invalid 32-byte VPN key");
    goto done;
  }

  const char *port_s = dict_lookup_str(data_dict, "port");
  if (port_s && *port_s) {
    if (!nm_parse_u16(port_s, 1, UINT16_MAX, &cfg.port)) {
      snprintf(err_buf, err_cap, "invalid port '%s'", port_s);
      goto done;
    }
  }

  const char *mtu_s = dict_lookup_str(data_dict, "mtu");
  if (mtu_s && *mtu_s) {
    if (!nm_parse_u16(mtu_s, QLINQ_VPN_MIN_MTU, QLINQ_VPN_MAX_MTU, &cfg.mtu)) {
      snprintf(err_buf, err_cap, "invalid MTU '%s'", mtu_s);
      goto done;
    }
  }

  const char *local_ip = dict_lookup_str(data_dict, "local-ip");
  if (local_ip && *local_ip) {
    struct in_addr tmp;
    if (inet_pton(AF_INET, local_ip, &tmp) != 1) {
      snprintf(err_buf, err_cap, "invalid local-ip '%s'", local_ip);
      goto done;
    }
    snprintf(cfg.local_tun_ip, sizeof(cfg.local_tun_ip), "%s", local_ip);
    (void)qlinq_vpn_derive_ipv6_from_ipv4(local_ip, cfg.local_tun_ip6);
  }

  const char *remote_ip = dict_lookup_str(data_dict, "remote-ip");
  if (remote_ip && *remote_ip) {
    struct in_addr tmp;
    if (inet_pton(AF_INET, remote_ip, &tmp) != 1) {
      snprintf(err_buf, err_cap, "invalid remote-ip '%s'", remote_ip);
      goto done;
    }
    snprintf(cfg.remote_tun_ip, sizeof(cfg.remote_tun_ip), "%s", remote_ip);
    (void)qlinq_vpn_derive_ipv6_from_ipv4(remote_ip, cfg.remote_tun_ip6);
  }

  const char *mode_s = dict_lookup_str(data_dict, "mode");
  if (mode_s && *mode_s && !qlinq_vpn_mode_parse(mode_s, &cfg.mode)) {
    snprintf(err_buf, err_cap, "invalid delivery mode '%s'", mode_s);
    goto done;
  }

  const char *cc_s = dict_lookup_str(data_dict, "cc");
  if (cc_s && *cc_s && !qlinq_vpn_cc_parse(cc_s, &cfg.cc)) {
    snprintf(err_buf, err_cap, "invalid congestion control '%s'", cc_s);
    goto done;
  }

  const char *pq_s = dict_lookup_str(data_dict, "pq");
  if (pq_s && *pq_s && !qlinq_vpn_pq_parse(pq_s, &cfg.pq)) {
    snprintf(err_buf, err_cap, "invalid TLS group policy '%s'", pq_s);
    goto done;
  }

  const char *mp_s = dict_lookup_str(data_dict, "multipath");
  if (mp_s && *mp_s) {
    if (strcmp(mp_s, "no") == 0 || strcmp(mp_s, "false") == 0 ||
        strcmp(mp_s, "0") == 0 || strcmp(mp_s, "off") == 0)
      cfg.multipath = false;
    else if (strcmp(mp_s, "yes") == 0 || strcmp(mp_s, "true") == 0 ||
             strcmp(mp_s, "1") == 0 || strcmp(mp_s, "on") == 0)
      cfg.multipath = true;
    else {
      snprintf(err_buf, err_cap, "invalid multipath toggle");
      goto done;
    }
  }

  const char *uplinks_s = dict_lookup_str(data_dict, "uplinks");
  if (!nm_parse_uplinks(uplinks_s, &cfg)) {
    snprintf(err_buf, err_cap, "invalid or too many uplink interfaces");
    goto done;
  }

  const char *media_s = dict_lookup_str(data_dict, "media-lane");
  if (media_s && *media_s) {
    if (strcmp(media_s, "yes") == 0 || strcmp(media_s, "true") == 0 ||
        strcmp(media_s, "1") == 0 || strcmp(media_s, "on") == 0)
      cfg.auto_media_lane = true;
    else if (strcmp(media_s, "no") == 0 || strcmp(media_s, "false") == 0 ||
             strcmp(media_s, "0") == 0 || strcmp(media_s, "off") == 0)
      cfg.auto_media_lane = false;
    else {
      snprintf(err_buf, err_cap, "invalid media-lane toggle");
      goto done;
    }
  }

  const char *audio_dl = dict_lookup_str(data_dict, "media-audio-deadline-ms");
  if (audio_dl && *audio_dl) {
    if (!nm_parse_u32(audio_dl, 1, 60000, &cfg.media_audio_budget_ms)) {
      snprintf(err_buf, err_cap, "invalid media-audio-deadline-ms '%s'",
               audio_dl);
      goto done;
    }
    cfg.auto_media_lane = true;
  }

  const char *video_dl = dict_lookup_str(data_dict, "media-video-deadline-ms");
  if (video_dl && *video_dl) {
    if (!nm_parse_u32(video_dl, 1, 60000, &cfg.media_video_budget_ms)) {
      snprintf(err_buf, err_cap, "invalid media-video-deadline-ms '%s'",
               video_dl);
      goto done;
    }
    cfg.auto_media_lane = true;
  }

  if (cfg.auto_media_lane && cfg.mode != QLINQ_VPN_MODE_AUTO) {
    snprintf(err_buf, err_cap, "media lane options require auto mode");
    goto done;
  }

  const char *dev_s = dict_lookup_str(data_dict, "dev");
  if (dev_s && strlen(dev_s) >= IFNAMSIZ) {
    snprintf(err_buf, err_cap, "TUN interface name is too long");
    goto done;
  }
  snprintf(cfg.tun_name, sizeof(cfg.tun_name), "%s",
           (dev_s && *dev_s) ? dev_s : "qlinqvpn%d");

  const char *dns_s = dict_lookup_str(data_dict, "dns");
  if (dns_s && *dns_s && !nm_valid_dns(dns_s)) {
    snprintf(err_buf, err_cap, "invalid DNS server list");
    goto done;
  }
  snprintf(ctx->dns_list, sizeof(ctx->dns_list), "%s",
           (dns_s && *dns_s) ? dns_s : "1.1.1.1,8.8.8.8");

  ctx->cfg = cfg;
  ctx->never_default4 = never_default4;
  ctx->never_default6 = never_default6;
  memcpy(ctx->conn_id, conn_id, sizeof(ctx->conn_id));
  memcpy(ctx->conn_uuid, conn_uuid, sizeof(ctx->conn_uuid));
  ok = true;

done:
  OPENSSL_cleanse(&cfg, sizeof(cfg));
  if (data_dict)
    g_variant_unref(data_dict);
  if (secrets_dict)
    g_variant_unref(secrets_dict);
  return ok;
}

static void publish_nm_ip_configs(nm_plugin_ctx_t *ctx) {
  const char *srv_ip = qlinq_vpn_session_resolved_ip(ctx->session);

  GVariantBuilder gen;
  g_variant_builder_init(&gen, G_VARIANT_TYPE("a{sv}"));
  g_variant_builder_add(&gen, "{sv}", "tundev",
                        g_variant_new_string(ctx->tun_ifname));
  g_variant_builder_add(&gen, "{sv}", "mtu",
                        g_variant_new_uint32((guint32)ctx->cfg.mtu));
  g_variant_builder_add(&gen, "{sv}", "has-ip4", g_variant_new_boolean(TRUE));
  g_variant_builder_add(&gen, "{sv}", "has-ip6", g_variant_new_boolean(TRUE));
  g_variant_builder_add(&gen, "{sv}", "can-persist",
                        g_variant_new_boolean(TRUE));

  struct in_addr gw4;
  struct in6_addr gw6;
  if (srv_ip && inet_pton(AF_INET, srv_ip, &gw4) == 1) {
    g_variant_builder_add(&gen, "{sv}", "gateway",
                          g_variant_new_uint32(gw4.s_addr));
  } else if (srv_ip && inet_pton(AF_INET6, srv_ip, &gw6) == 1) {
    g_variant_builder_add(
        &gen, "{sv}", "gateway",
        g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, &gw6, 16, 1));
  }
  (void)g_dbus_connection_emit_signal(ctx->conn, NULL, NM_DBUS_PATH_VPN_PLUGIN,
                                      NM_DBUS_INTERFACE_VPN_PLUGIN, "Config",
                                      g_variant_new("(a{sv})", &gen), NULL);

  struct in_addr loc4, ptp4;
  (void)inet_pton(AF_INET, ctx->cfg.local_tun_ip, &loc4);
  (void)inet_pton(AF_INET, ctx->cfg.remote_tun_ip, &ptp4);

  GVariantBuilder ip4;
  g_variant_builder_init(&ip4, G_VARIANT_TYPE("a{sv}"));
  g_variant_builder_add(&ip4, "{sv}", "address",
                        g_variant_new_uint32(loc4.s_addr));
  g_variant_builder_add(&ip4, "{sv}", "ptp", g_variant_new_uint32(ptp4.s_addr));
  g_variant_builder_add(&ip4, "{sv}", "internal-gateway",
                        g_variant_new_uint32(ptp4.s_addr));
  g_variant_builder_add(&ip4, "{sv}", "prefix", g_variant_new_uint32(32U));
  g_variant_builder_add(&ip4, "{sv}", "never-default",
                        g_variant_new_boolean(ctx->never_default4));

  GVariantBuilder dns_arr;
  g_variant_builder_init(&dns_arr, G_VARIANT_TYPE("au"));
  size_t dns_n = 0;
  char dns_copy[128];
  snprintf(dns_copy, sizeof(dns_copy), "%s", ctx->dns_list);
  char *save = NULL;
  for (char *tok = strtok_r(dns_copy, ", ", &save); tok;
       tok = strtok_r(NULL, ", ", &save)) {
    struct in_addr d4;
    if (inet_pton(AF_INET, tok, &d4) == 1) {
      g_variant_builder_add(&dns_arr, "u", d4.s_addr);
      dns_n++;
    }
  }
  if (dns_n > 0)
    g_variant_builder_add(&ip4, "{sv}", "dns", g_variant_builder_end(&dns_arr));
  else
    g_variant_builder_clear(&dns_arr);

  (void)g_dbus_connection_emit_signal(ctx->conn, NULL, NM_DBUS_PATH_VPN_PLUGIN,
                                      NM_DBUS_INTERFACE_VPN_PLUGIN, "Ip4Config",
                                      g_variant_new("(a{sv})", &ip4), NULL);

  struct in6_addr loc6, ptp6;
  if (inet_pton(AF_INET6, ctx->cfg.local_tun_ip6, &loc6) == 1 &&
      inet_pton(AF_INET6, ctx->cfg.remote_tun_ip6, &ptp6) == 1) {
    GVariantBuilder ip6;
    g_variant_builder_init(&ip6, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(
        &ip6, "{sv}", "address",
        g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, &loc6, 16, 1));
    g_variant_builder_add(
        &ip6, "{sv}", "ptp",
        g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, &ptp6, 16, 1));
    g_variant_builder_add(
        &ip6, "{sv}", "internal-gateway",
        g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, &ptp6, 16, 1));
    g_variant_builder_add(&ip6, "{sv}", "prefix", g_variant_new_uint32(128U));
    g_variant_builder_add(&ip6, "{sv}", "never-default",
                          g_variant_new_boolean(ctx->never_default6));
    GVariantBuilder dns6;
    g_variant_builder_init(&dns6, G_VARIANT_TYPE("aay"));
    size_t dns6_n = 0;
    snprintf(dns_copy, sizeof(dns_copy), "%s", ctx->dns_list);
    save = NULL;
    for (char *tok = strtok_r(dns_copy, ", ", &save); tok;
         tok = strtok_r(NULL, ", ", &save)) {
      struct in6_addr addr;
      if (inet_pton(AF_INET6, tok, &addr) == 1) {
        g_variant_builder_add_value(
            &dns6,
            g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, &addr, 16, 1));
        dns6_n++;
      }
    }
    if (dns6_n)
      g_variant_builder_add(&ip6, "{sv}", "dns", g_variant_builder_end(&dns6));
    else
      g_variant_builder_clear(&dns6);
    (void)g_dbus_connection_emit_signal(
        ctx->conn, NULL, NM_DBUS_PATH_VPN_PLUGIN, NM_DBUS_INTERFACE_VPN_PLUGIN,
        "Ip6Config", g_variant_new("(a{sv})", &ip6), NULL);
  }
}

static gboolean poll_session_status(gpointer user_data) {
  nm_plugin_ctx_t *ctx = user_data;
  if (!ctx->session) {
    ctx->poll_timer_id = 0;
    return G_SOURCE_REMOVE;
  }

  qlinq_vpn_stats_t st;
  qlinq_vpn_session_get_stats(ctx->session, &st);
  gint session_state = g_atomic_int_get(&ctx->session_state);
  if (session_state == QLINQ_VPN_STATE_FAILED ||
      session_state == QLINQ_VPN_STATE_STOPPED) {
    emit_failure(ctx, NM_VPN_FAILURE_CONNECT_FAILED);
    ctx->poll_timer_id = 0;
    teardown_tunnel(ctx, true);
    return G_SOURCE_REMOVE;
  }

  if (ctx->state == NM_VPN_STATE_STARTED &&
      (session_state == QLINQ_VPN_STATE_RECONNECTING || !st.connected)) {
    ctx->connect_started_us = (uint64_t)g_get_monotonic_time();
    ctx->reconnecting = true;
    emit_state(ctx, NM_VPN_STATE_STARTING);
    return G_SOURCE_CONTINUE;
  }

  if (ctx->state == NM_VPN_STATE_STARTING) {
    if (st.connected && session_state == QLINQ_VPN_STATE_CONNECTED) {
      ctx->reconnecting = false;
      publish_nm_ip_configs(ctx);
      emit_state(ctx, NM_VPN_STATE_STARTED);
      return G_SOURCE_CONTINUE;
    }
    uint64_t timeout_ms = ctx->reconnecting ? 30000ULL : 15000ULL;
    uint64_t elapsed_ms =
        (uint64_t)(g_get_monotonic_time() - (gint64)ctx->connect_started_us) /
        1000ULL;
    if (elapsed_ms > timeout_ms) {
      emit_failure(ctx, NM_VPN_FAILURE_CONNECT_FAILED);
      ctx->poll_timer_id = 0;
      teardown_tunnel(ctx, true);
      return G_SOURCE_REMOVE;
    }
  }
  return G_SOURCE_CONTINUE;
}

static void on_session_state(qlinq_vpn_state_t state, const char *detail,
                             void *user_data) {
  nm_plugin_ctx_t *ctx = user_data;
  if (state == QLINQ_VPN_STATE_FAILED && detail && *detail)
    fprintf(stderr, "nm-qlinq-vpn-service: session failed: %s\n", detail);
  g_atomic_int_set(&ctx->session_state, (gint)state);
}

static void start_connection_attempt(nm_plugin_ctx_t *ctx, GVariant *connection,
                                     GDBusMethodInvocation *invocation) {
  char err[256] = {0};
  nm_plugin_ctx_t parsed = {0};
  if (!parse_nm_connection(&parsed, connection, err, sizeof(err))) {
    g_dbus_method_invocation_return_dbus_error(
        invocation, "org.freedesktop.NetworkManager.VPN.Error.BadArguments",
        err);
    return;
  }

  if (ctx->session)
    teardown_tunnel(ctx, true);
  ctx->cfg = parsed.cfg;
  ctx->never_default4 = parsed.never_default4;
  ctx->never_default6 = parsed.never_default6;
  ctx->reconnecting = false;
  memcpy(ctx->conn_id, parsed.conn_id, sizeof(ctx->conn_id));
  memcpy(ctx->conn_uuid, parsed.conn_uuid, sizeof(ctx->conn_uuid));
  memcpy(ctx->dns_list, parsed.dns_list, sizeof(ctx->dns_list));
  OPENSSL_cleanse(&parsed.cfg, sizeof(parsed.cfg));
  ctx->cfg.state_cb = on_session_state;
  ctx->cfg.state_user_data = ctx;
  g_atomic_int_set(&ctx->session_state, QLINQ_VPN_STATE_STARTING);

  if (ctx->mock_tun) {
    ctx->tun_fd = -1;
    snprintf(ctx->tun_ifname, sizeof(ctx->tun_ifname), "qlinqvpn0");
  } else {
    ctx->tun_fd = qlinq_vpn_os_tun_create(ctx->tun_ifname, ctx->cfg.tun_name);
    if (ctx->tun_fd < 0) {
      snprintf(err, sizeof(err), "failed to open TUN device: %s",
               strerror(errno));
      teardown_tunnel(ctx, false);
      g_dbus_method_invocation_return_dbus_error(
          invocation, "org.freedesktop.NetworkManager.VPN.Error.LaunchFailed",
          err);
      return;
    }
    ctx->cfg.borrowed_tun_fd = ctx->tun_fd;
    ctx->cfg.close_borrowed_tun = false;
    snprintf(ctx->cfg.tun_name, sizeof(ctx->cfg.tun_name), "%s",
             ctx->tun_ifname);
  }

  emit_state(ctx, NM_VPN_STATE_STARTING);
  ctx->connect_started_us = (uint64_t)g_get_monotonic_time();
  ctx->session = qlinq_vpn_session_start(&ctx->cfg, err, sizeof(err));
  if (!ctx->session) {
    emit_failure(ctx, NM_VPN_FAILURE_CONNECT_FAILED);
    teardown_tunnel(ctx, true);
    g_dbus_method_invocation_return_dbus_error(
        invocation, "org.freedesktop.NetworkManager.VPN.Error.LaunchFailed",
        err[0] ? err : "failed to start qlinq-vpn session");
    return;
  }

  ctx->poll_timer_id = g_timeout_add(50, poll_session_status, ctx);
  g_dbus_method_invocation_return_value(invocation, NULL);
}

static void handle_method_call(GDBusConnection *connection, const gchar *sender,
                               const gchar *object_path,
                               const gchar *interface_name,
                               const gchar *method_name, GVariant *parameters,
                               GDBusMethodInvocation *invocation,
                               gpointer user_data) {
  (void)connection;
  (void)sender;
  (void)object_path;
  nm_plugin_ctx_t *ctx = user_data;

  if (strcmp(interface_name, QLINQ_VPN_DBUS_INTERFACE_STATS) == 0) {
    if (strcmp(method_name, "GetStats") == 0) {
      qlinq_vpn_stats_t st;
      memset(&st, 0, sizeof(st));
      if (ctx->session)
        qlinq_vpn_session_get_stats(ctx->session, &st);
      char json[8192];
      qlinq_vpn_format_stats_json(&st, json, sizeof(json));
      g_dbus_method_invocation_return_value(invocation,
                                            g_variant_new("(s)", json));
      return;
    }
    if (strcmp(method_name, "GetIdentity") == 0) {
      g_dbus_method_invocation_return_value(
          invocation, g_variant_new("(ss)", ctx->conn_id, ctx->conn_uuid));
      return;
    }
  }

  if (strcmp(method_name, "NeedSecrets") == 0) {
    GVariant *settings = g_variant_get_child_value(parameters, 0);
    GVariant *data_dict = NULL;
    GVariant *secrets_dict = NULL;
    uint8_t key[QLINQ_VPN_KEY_BYTES];
    bool have_key = extract_vpn_dicts(settings, &data_dict, &secrets_dict, NULL,
                                      NULL, NULL, NULL) &&
                    resolve_secret_key(data_dict, secrets_dict, key);
    OPENSSL_cleanse(key, sizeof(key));
    if (data_dict)
      g_variant_unref(data_dict);
    if (secrets_dict)
      g_variant_unref(secrets_dict);
    g_variant_unref(settings);

    g_dbus_method_invocation_return_value(
        invocation, g_variant_new("(s)", have_key ? "" : "vpn"));
    return;
  }

  if (strcmp(method_name, "Connect") == 0 ||
      strcmp(method_name, "ConnectInteractive") == 0) {
    GVariant *conn_dict = g_variant_get_child_value(parameters, 0);
    start_connection_attempt(ctx, conn_dict, invocation);
    g_variant_unref(conn_dict);
    return;
  }

  if (strcmp(method_name, "Disconnect") == 0) {
    teardown_tunnel(ctx, true);
    g_dbus_method_invocation_return_value(invocation, NULL);
    if (!ctx->persist)
      g_main_loop_quit(ctx->loop);
    return;
  }

  if (strcmp(method_name, "NewSecrets") == 0 ||
      strcmp(method_name, "SetConfig") == 0 ||
      strcmp(method_name, "SetIp4Config") == 0 ||
      strcmp(method_name, "SetIp6Config") == 0 ||
      strcmp(method_name, "SetFailure") == 0) {
    g_dbus_method_invocation_return_value(invocation, NULL);
    return;
  }

  g_dbus_method_invocation_return_error(invocation, G_DBUS_ERROR,
                                        G_DBUS_ERROR_UNKNOWN_METHOD,
                                        "unknown method %s", method_name);
}

static GVariant *handle_get_property(GDBusConnection *connection,
                                     const gchar *sender,
                                     const gchar *object_path,
                                     const gchar *interface_name,
                                     const gchar *property_name, GError **error,
                                     gpointer user_data) {
  (void)connection;
  (void)sender;
  (void)object_path;
  (void)interface_name;
  (void)error;
  nm_plugin_ctx_t *ctx = user_data;
  if (strcmp(property_name, "State") == 0)
    return g_variant_new_uint32(ctx->state);
  return NULL;
}

static const GDBusInterfaceVTable plugin_vtable = {
    .method_call = handle_method_call,
    .get_property = handle_get_property,
    .set_property = NULL,
};

static void on_bus_acquired(GDBusConnection *connection, const gchar *name,
                            gpointer user_data) {
  (void)name;
  nm_plugin_ctx_t *ctx = user_data;
  ctx->conn = connection;
  GDBusNodeInfo *node = g_dbus_node_info_new_for_xml(introspection_xml, NULL);
  GError *err = NULL;
  ctx->reg_id = g_dbus_connection_register_object(
      connection, NM_DBUS_PATH_VPN_PLUGIN, node->interfaces[0], &plugin_vtable,
      ctx, NULL, &err);
  if (!err && node->interfaces[1]) {
    ctx->stats_reg_id = g_dbus_connection_register_object(
        connection, NM_DBUS_PATH_VPN_PLUGIN, node->interfaces[1],
        &plugin_vtable, ctx, NULL, &err);
  }
  g_dbus_node_info_unref(node);
  if (err) {
    fprintf(stderr, "nm-qlinq-vpn-service: object registration failed: %s\n",
            err->message);
    g_error_free(err);
    g_main_loop_quit(ctx->loop);
    return;
  }
  emit_state(ctx, NM_VPN_STATE_INIT);
}

static void on_name_lost(GDBusConnection *connection, const gchar *name,
                         gpointer user_data) {
  (void)connection;
  nm_plugin_ctx_t *ctx = user_data;
  fprintf(stderr,
          "nm-qlinq-vpn-service: lost or could not acquire bus name '%s'\n",
          name);
  g_main_loop_quit(ctx->loop);
}

static gboolean on_unix_signal(gpointer user_data) {
  nm_plugin_ctx_t *ctx = user_data;
  teardown_tunnel(ctx, true);
  g_main_loop_quit(ctx->loop);
  return G_SOURCE_REMOVE;
}

int main(int argc, char **argv) {
  const char *bus_name = NM_DBUS_SERVICE_QLINQ_VPN;
  bool use_session_bus = false;
  bool persist = false;
  bool mock_tun = false;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--bus-name") == 0 && i + 1 < argc) {
      bus_name = argv[++i];
    } else if (strcmp(argv[i], "--persist") == 0) {
      persist = true;
    } else if (strcmp(argv[i], "--session-bus") == 0) {
      use_session_bus = true;
    } else if (strcmp(argv[i], "--mock-tun") == 0) {
      mock_tun = true;
    } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
      printf("Usage: %s [--bus-name NAME] [--persist] [--session-bus] "
             "[--mock-tun]\n",
             argv[0]);
      return 0;
    }
  }

  nm_plugin_ctx_t ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.tun_fd = -1;
  ctx.state = NM_VPN_STATE_INIT;
  ctx.persist = persist;
  ctx.mock_tun = mock_tun;
  ctx.loop = g_main_loop_new(NULL, FALSE);

  g_unix_signal_add(SIGINT, on_unix_signal, &ctx);
  g_unix_signal_add(SIGTERM, on_unix_signal, &ctx);

  guint owner_id =
      g_bus_own_name(use_session_bus ? G_BUS_TYPE_SESSION : G_BUS_TYPE_SYSTEM,
                     bus_name, G_BUS_NAME_OWNER_FLAGS_NONE, on_bus_acquired,
                     NULL, on_name_lost, &ctx, NULL);

  g_main_loop_run(ctx.loop);

  teardown_tunnel(&ctx, false);
  if (ctx.conn && ctx.stats_reg_id)
    g_dbus_connection_unregister_object(ctx.conn, ctx.stats_reg_id);
  if (ctx.conn && ctx.reg_id)
    g_dbus_connection_unregister_object(ctx.conn, ctx.reg_id);
  g_bus_unown_name(owner_id);
  g_main_loop_unref(ctx.loop);
  return 0;
}
