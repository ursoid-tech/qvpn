#include "qlinq_vpn.h"
#include "nm_settings.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <glib.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define NM_SERVICE_TYPE "org.freedesktop.NetworkManager.qlinq-vpn"

static void usage(FILE *out, const char *prog) {
  fprintf(out,
          "Usage:\n"
          "  %s genkey [keyfile]\n"
          "  %s add <name> --server <host> --key <file|base64|hex> [options]\n"
          "  %s up <name>\n"
          "  %s down <name>\n"
          "  %s status [--json] [--session-bus] [--bus-name NAME] [name]\n"
          "  %s list\n"
          "  %s delete <name>\n\n"
          "Profile options for 'add':\n"
          "  --port <1..65535>                             UDP port (default: "
          "4433)\n"
          "  --mode <reliable|auto|fixedrate|datagram|rateless> delivery mode "
          "(default: reliable)\n"
          "  --multipath <on|off>                          multipath toggle "
          "(default: on)\n"
          "  --uplinks <if1[:prio=N][:cap=R],...>          allowed uplink "
          "interfaces\n"
          "  --media-lane                                  enable coded media "
          "lane (--mode auto)\n"
          "  --media-audio-deadline-ms <1..60000>          audio repair "
          "deadline (default: 40)\n"
          "  --media-video-deadline-ms <1..60000>          video repair "
          "deadline (default: 65)\n"
          "  --mtu <1280..1500>                            tunnel MTU "
          "(default: 1380)\n"
          "  --local-ip <ipv4>                             local tunnel IP "
          "(default: 192.168.192.1)\n"
          "  --remote-ip <ipv4>                            remote tunnel IP "
          "(default: 192.168.192.254)\n"
          "  --dns <ip1,ip2>                               DNS servers "
          "(default: 1.1.1.1,8.8.8.8)\n"
          "  --cc <bbr|cubic|reno|pico>                    congestion control "
          "(default: bbr)\n"
          "  --pq <classical|prefer-hybrid|require-hybrid> TLS group policy "
          "(default: classical)\n"
          "  --split-only                                  do not set VPN as "
          "default route\n"
          "  --write-keyfile <path>                        export "
          ".nmconnection file instead of calling nmcli\n",
          prog, prog, prog, prog, prog, prog, prog);
}

static bool valid_profile_name(const char *s) {
  if (!s || !*s || strlen(s) > 64)
    return false;
  for (const char *p = s; *p; p++) {
    if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_' && *p != '.')
      return false;
  }
  return true;
}

static int exec_nmcli(char *const argv[]) {
  pid_t pid = fork();
  if (pid < 0) {
    perror("fork");
    return 1;
  }
  if (pid == 0) {
    execvp("nmcli", argv);
    perror("nmcli");
    _exit(127);
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno == EINTR)
      continue;
    return 1;
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

static int export_profile(GKeyFile *profile, const char *path) {
  gsize len = 0;
  char *text = g_key_file_to_data(profile, &len, NULL);
  if (!text)
    return 1;
  /* never overwrite existing profile or follow symlinks */
  int fd =
      open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  int rc = 1;
  if (fd < 0) {
    perror(path);
  } else {
    size_t written = 0;
    while (written < len) {
      ssize_t n = write(fd, text + written, len - written);
      if (n < 0 && errno == EINTR)
        continue;
      if (n <= 0)
        break;
      written += (size_t)n;
    }
    bool complete = written == len && fsync(fd) == 0;
    int close_rc = close(fd);
    if (complete && close_rc == 0)
      rc = 0;
    else {
      fprintf(stderr, "qlinq-vpn-nm: failed to write '%s'\n", path);
      unlink(path);
    }
  }
  OPENSSL_cleanse(text, len);
  g_free(text);
  return rc;
}

static int add_profile(GKeyFile *profile) {
  GError *error = NULL;
  GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &error);
  if (!bus) {
    fprintf(stderr, "qlinq-vpn-nm: %s\n", error->message);
    g_error_free(error);
    return 1;
  }

  GVariantBuilder settings;
  g_variant_builder_init(&settings, G_VARIANT_TYPE("a{sa{sv}}"));
  const char *groups[] = {"connection", "vpn", "ipv4", "ipv6"};
  for (size_t i = 0; i < G_N_ELEMENTS(groups); i++) {
    const char *group = groups[i];
    GVariantBuilder properties, data;
    g_variant_builder_init(&properties, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_init(&data, G_VARIANT_TYPE("a{ss}"));
    gchar **keys = g_key_file_get_keys(profile, group, NULL, NULL);
    for (size_t j = 0; keys[j]; j++) {
      char *value = g_key_file_get_string(profile, group, keys[j], NULL);
      if (strcmp(group, "vpn") == 0 && strcmp(keys[j], "service-type") != 0)
        g_variant_builder_add(&data, "{ss}", keys[j], value);
      else if (strcmp(keys[j], "autoconnect") == 0 ||
               strcmp(keys[j], "never-default") == 0)
        g_variant_builder_add(
            &properties, "{sv}", keys[j],
            g_variant_new_boolean(strcmp(value, "true") == 0));
      else
        g_variant_builder_add(&properties, "{sv}", keys[j],
                              g_variant_new_string(value));
      g_free(value);
    }
    g_strfreev(keys);
    if (strcmp(group, "vpn") == 0) {
      GVariantBuilder secrets;
      g_variant_builder_init(&secrets, G_VARIANT_TYPE("a{ss}"));
      char *key = g_key_file_get_string(profile, "vpn-secrets", "key", NULL);
      g_variant_builder_add(&secrets, "{ss}", "key", key);
      OPENSSL_cleanse(key, strlen(key));
      g_free(key);
      g_variant_builder_add(&properties, "{sv}", "data",
                            g_variant_builder_end(&data));
      g_variant_builder_add(&properties, "{sv}", "secrets",
                            g_variant_builder_end(&secrets));
    } else {
      g_variant_builder_clear(&data);
    }
    g_variant_builder_add(&settings, "{s@a{sv}}", group,
                          g_variant_builder_end(&properties));
  }

  /* add via D-Bus to keep key out of argv and preserve existing profiles */
  GVariant *reply = g_dbus_connection_call_sync(
      bus, "org.freedesktop.NetworkManager",
      "/org/freedesktop/NetworkManager/Settings",
      "org.freedesktop.NetworkManager.Settings", "AddConnection",
      g_variant_new("(a{sa{sv}})", &settings), G_VARIANT_TYPE("(o)"),
      G_DBUS_CALL_FLAGS_NONE, 30000, NULL, &error);
  int rc = reply ? 0 : 1;
  if (reply)
    g_variant_unref(reply);
  else {
    fprintf(stderr, "qlinq-vpn-nm: failed to add profile: %s\n",
            error->message);
    g_error_free(error);
  }
  g_object_unref(bus);
  return rc;
}

static int cmd_add(int argc, char **argv) {
  if (argc < 3 || !valid_profile_name(argv[2])) {
    fprintf(stderr, "qlinq-vpn-nm: invalid or missing profile name\n");
    return 1;
  }
  const char *name = argv[2];
  const char *server = NULL;
  const char *key_arg = NULL;
  const char *uplinks = NULL;
  const char *dns = "1.1.1.1,8.8.8.8";
  const char *local_ip = QLINQ_VPN_DEFAULT_CLIENT_IP;
  const char *remote_ip = QLINQ_VPN_DEFAULT_SERVER_IP;
  const char *keyfile_out = NULL;
  uint16_t port = QLINQ_VPN_DEFAULT_PORT;
  uint16_t mtu = QLINQ_VPN_DEFAULT_MTU;
  qlinq_vpn_mode_t mode = QLINQ_VPN_MODE_RELIABLE;
  qlinq_vpn_cc_t cc = QLINQ_VPN_CC_BBR;
  qlinq_vpn_pq_t pq = QLINQ_VPN_PQ_CLASSICAL;
  bool multipath = true;
  bool split_only = false;
  bool media_lane = false;
  uint32_t media_audio_deadline_ms = 0;
  uint32_t media_video_deadline_ms = 0;

  for (int i = 3; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "--split-only") == 0) {
      split_only = true;
      continue;
    }
    if (strcmp(a, "--media-lane") == 0) {
      media_lane = true;
      continue;
    }
    if (++i >= argc) {
      fprintf(stderr, "qlinq-vpn-nm: option '%s' requires a value\n", a);
      return 1;
    }
    const char *v = argv[i];
    if (strcmp(a, "--server") == 0) {
      server = v;
    } else if (strcmp(a, "--key") == 0) {
      key_arg = v;
    } else if (strcmp(a, "--port") == 0) {
      if (!nm_parse_u16(v, 1, UINT16_MAX, &port)) {
        fprintf(stderr, "qlinq-vpn-nm: invalid port '%s'\n", v);
        return 1;
      }
    } else if (strcmp(a, "--mtu") == 0) {
      if (!nm_parse_u16(v, QLINQ_VPN_MIN_MTU, QLINQ_VPN_MAX_MTU, &mtu)) {
        fprintf(stderr, "qlinq-vpn-nm: invalid MTU '%s'\n", v);
        return 1;
      }
    } else if (strcmp(a, "--mode") == 0) {
      if (!qlinq_vpn_mode_parse(v, &mode)) {
        fprintf(stderr, "qlinq-vpn-nm: invalid mode '%s'\n", v);
        return 1;
      }
    } else if (strcmp(a, "--multipath") == 0) {
      if (strcmp(v, "on") == 0 || strcmp(v, "yes") == 0 ||
          strcmp(v, "true") == 0 || strcmp(v, "1") == 0)
        multipath = true;
      else if (strcmp(v, "off") == 0 || strcmp(v, "no") == 0 ||
               strcmp(v, "false") == 0 || strcmp(v, "0") == 0)
        multipath = false;
      else {
        fprintf(stderr, "qlinq-vpn-nm: --multipath expects on|off\n");
        return 1;
      }
    } else if (strcmp(a, "--uplinks") == 0) {
      uplinks = v;
    } else if (strcmp(a, "--local-ip") == 0) {
      struct in_addr tmp;
      if (inet_pton(AF_INET, v, &tmp) != 1) {
        fprintf(stderr, "qlinq-vpn-nm: invalid --local-ip '%s'\n", v);
        return 1;
      }
      local_ip = v;
    } else if (strcmp(a, "--remote-ip") == 0) {
      struct in_addr tmp;
      if (inet_pton(AF_INET, v, &tmp) != 1) {
        fprintf(stderr, "qlinq-vpn-nm: invalid --remote-ip '%s'\n", v);
        return 1;
      }
      remote_ip = v;
    } else if (strcmp(a, "--dns") == 0) {
      dns = v;
    } else if (strcmp(a, "--cc") == 0) {
      if (!qlinq_vpn_cc_parse(v, &cc)) {
        fprintf(stderr, "qlinq-vpn-nm: invalid --cc '%s'\n", v);
        return 1;
      }
    } else if (strcmp(a, "--pq") == 0) {
      if (!qlinq_vpn_pq_parse(v, &pq)) {
        fprintf(stderr, "qlinq-vpn-nm: invalid --pq '%s'\n", v);
        return 1;
      }
    } else if (strcmp(a, "--media-audio-deadline-ms") == 0) {
      if (!nm_parse_u32(v, 1, 60000, &media_audio_deadline_ms)) {
        fprintf(stderr,
                "qlinq-vpn-nm: --media-audio-deadline-ms must be 1..60000\n");
        return 1;
      }
      media_lane = true;
    } else if (strcmp(a, "--media-video-deadline-ms") == 0) {
      if (!nm_parse_u32(v, 1, 60000, &media_video_deadline_ms)) {
        fprintf(stderr,
                "qlinq-vpn-nm: --media-video-deadline-ms must be 1..60000\n");
        return 1;
      }
      media_lane = true;
    } else if (strcmp(a, "--write-keyfile") == 0) {
      keyfile_out = v;
    } else {
      fprintf(stderr, "qlinq-vpn-nm: unknown option '%s'\n", a);
      return 1;
    }
  }

  if (!server || !*server || !key_arg || !*key_arg) {
    fprintf(stderr, "qlinq-vpn-nm: --server and --key are required\n");
    return 1;
  }

  if (media_lane && mode != QLINQ_VPN_MODE_AUTO) {
    fprintf(stderr, "qlinq-vpn-nm: media lane options require --mode auto\n");
    return 1;
  }

  qlinq_vpn_config_t uplink_cfg = {0};
  if (!nm_valid_host(server) || !nm_valid_dns(dns) ||
      !nm_parse_uplinks(uplinks, &uplink_cfg)) {
    fprintf(stderr, "qlinq-vpn-nm: invalid server, DNS list, or uplink list\n");
    return 1;
  }

  uint8_t key[QLINQ_VPN_KEY_BYTES];
  if (!qlinq_vpn_load_key(key_arg, key)) {
    fprintf(stderr, "qlinq-vpn-nm: failed to load 32-byte key\n");
    return 1;
  }
  char key_b64[45];
  char fp[QLINQ_VPN_FINGERPRINT_HEX_LEN] = {0};
  qlinq_vpn_encode_base64(key, key_b64);
  (void)qlinq_vpn_key_fingerprint(key, fp);
  OPENSSL_cleanse(key, sizeof(key));

  GKeyFile *profile = g_key_file_new();
  char *uuid = g_uuid_string_random();
  g_key_file_set_string(profile, "connection", "id", name);
  g_key_file_set_string(profile, "connection", "uuid", uuid);
  g_key_file_set_string(profile, "connection", "type", "vpn");
  g_key_file_set_boolean(profile, "connection", "autoconnect", false);
  g_free(uuid);
  g_key_file_set_string(profile, "vpn", "service-type", NM_SERVICE_TYPE);
  g_key_file_set_string(profile, "vpn", "remote", server);
  g_key_file_set_integer(profile, "vpn", "port", port);
  g_key_file_set_string(profile, "vpn", "mode", qlinq_vpn_mode_name(mode));
  g_key_file_set_string(profile, "vpn", "multipath", multipath ? "yes" : "no");
  g_key_file_set_integer(profile, "vpn", "mtu", mtu);
  g_key_file_set_string(profile, "vpn", "local-ip", local_ip);
  g_key_file_set_string(profile, "vpn", "remote-ip", remote_ip);
  g_key_file_set_string(profile, "vpn", "dns", dns);
  g_key_file_set_string(profile, "vpn", "cc", qlinq_vpn_cc_name(cc));
  g_key_file_set_string(profile, "vpn", "pq", qlinq_vpn_pq_name(pq));
  g_key_file_set_string(profile, "vpn", "key-flags", "0");
  if (uplinks && *uplinks)
    g_key_file_set_string(profile, "vpn", "uplinks", uplinks);
  if (media_lane)
    g_key_file_set_string(profile, "vpn", "media-lane", "yes");
  if (media_audio_deadline_ms > 0)
    g_key_file_set_integer(profile, "vpn", "media-audio-deadline-ms",
                           (gint)media_audio_deadline_ms);
  if (media_video_deadline_ms > 0)
    g_key_file_set_integer(profile, "vpn", "media-video-deadline-ms",
                           (gint)media_video_deadline_ms);
  g_key_file_set_string(profile, "vpn-secrets", "key", key_b64);
  OPENSSL_cleanse(key_b64, sizeof(key_b64));
  g_key_file_set_string(profile, "ipv4", "method", "auto");
  g_key_file_set_boolean(profile, "ipv4", "never-default", split_only);
  g_key_file_set_string(profile, "ipv6", "method", "auto");
  g_key_file_set_boolean(profile, "ipv6", "never-default", split_only);

  int rc =
      keyfile_out ? export_profile(profile, keyfile_out) : add_profile(profile);
  g_key_file_unref(profile);
  if (rc == 0) {
    if (keyfile_out)
      printf("wrote %s (key fingerprint: %.16s)\n", keyfile_out, fp);
    else
      printf("configured NetworkManager VPN '%s' (fingerprint: %.16s)\n", name,
             fp);
  }
  return rc;
}

static bool json_find_u64(const char *s, const char *key, uint64_t *out) {
  char pat[64];
  snprintf(pat, sizeof(pat), "\"%s\":", key);
  const char *p = strstr(s, pat);
  if (!p)
    return false;
  p += strlen(pat);
  *out = strtoull(p, NULL, 10);
  return true;
}

static bool json_find_str(const char *s, const char *key, char *out,
                          size_t cap) {
  char pat[64];
  snprintf(pat, sizeof(pat), "\"%s\":\"", key);
  const char *p = strstr(s, pat);
  if (!p)
    return false;
  p += strlen(pat);
  size_t n = 0;
  while (*p && *p != '"' && n + 1 < cap) {
    if (*p == '\\' && p[1])
      p++;
    out[n++] = *p++;
  }
  out[n] = '\0';
  return true;
}

static void fmt_human_bytes(uint64_t b, char out[32]) {
  if (b >= 1024ULL * 1024ULL * 1024ULL)
    snprintf(out, 32, "%.2f GiB", (double)b / (1024.0 * 1024.0 * 1024.0));
  else if (b >= 1024ULL * 1024ULL)
    snprintf(out, 32, "%.2f MiB", (double)b / (1024.0 * 1024.0));
  else if (b >= 1024ULL)
    snprintf(out, 32, "%.1f KiB", (double)b / 1024.0);
  else
    snprintf(out, 32, "%llu B", (unsigned long long)b);
}

static void print_stats_human(const char *bus_owner, const char *json) {
  bool connected = strstr(json, "\"connected\":true") != NULL;
  uint64_t tx_pkts = 0, tx_bytes = 0, rx_pkts = 0, rx_bytes = 0;
  uint64_t fec_rec = 0, fec_dec = 0, fec_lost = 0, rtt = 0, active = 0;
  uint64_t reconnects = 0, fec_pending = 0, adm_waits = 0;
  uint64_t media_flows = 0, media_pkts = 0;
  char tls_group[32] = {0};
  bool tls_hybrid = strstr(json, "\"tls_hybrid\":true") != NULL;
  (void)json_find_u64(json, "tx_packets", &tx_pkts);
  (void)json_find_u64(json, "tx_bytes", &tx_bytes);
  (void)json_find_u64(json, "rx_packets", &rx_pkts);
  (void)json_find_u64(json, "rx_bytes", &rx_bytes);
  (void)json_find_u64(json, "fec_recovered", &fec_rec);
  (void)json_find_u64(json, "fec_decoded", &fec_dec);
  (void)json_find_u64(json, "fec_lost", &fec_lost);
  (void)json_find_u64(json, "fec_pending_objects", &fec_pending);
  (void)json_find_u64(json, "datagram_admission_waits", &adm_waits);
  (void)json_find_u64(json, "media_flows_detected", &media_flows);
  (void)json_find_u64(json, "media_packets_promoted", &media_pkts);
  (void)json_find_u64(json, "reconnects", &reconnects);
  (void)json_find_u64(json, "rtt_ms", &rtt);
  (void)json_find_u64(json, "active_paths", &active);
  (void)json_find_str(json, "tls_group", tls_group, sizeof(tls_group));

  char txb[32], rxb[32];
  fmt_human_bytes(tx_bytes, txb);
  fmt_human_bytes(rx_bytes, rxb);

  printf("Service:      %s (%s)\n", bus_owner,
         connected ? "CONNECTED"
                   : (reconnects > 0 ? "RECONNECTING" : "STARTING/IDLE"));
  printf("Active Paths: %llu  |  Min RTT: %llu ms\n",
         (unsigned long long)active, (unsigned long long)rtt);
  if (tls_group[0])
    printf("TLS Group:    %s%s\n", tls_group, tls_hybrid ? " (hybrid)" : "");
  printf("Traffic:      TX %s (%llu pkts)  |  RX %s (%llu pkts)\n", txb,
         (unsigned long long)tx_pkts, rxb, (unsigned long long)rx_pkts);
  printf("FEC Objects:  %llu recovered (%llu decoded, %llu lost",
         (unsigned long long)fec_rec, (unsigned long long)fec_dec,
         (unsigned long long)fec_lost);
  if (fec_pending > 0 || adm_waits > 0)
    printf(", %llu pending, %llu waits", (unsigned long long)fec_pending,
           (unsigned long long)adm_waits);
  printf(")\n");
  if (media_flows > 0 || media_pkts > 0)
    printf("Media Lane:   %llu flows, %llu packets promoted\n",
           (unsigned long long)media_flows, (unsigned long long)media_pkts);

  const char *arr = strstr(json, "\"paths\":[");
  if (!arr)
    return;
  arr += 9;

  /* first pass: sum total wire bytes across all paths for share bar */
  uint64_t total_wire = 0;
  for (const char *cur = arr; (cur = strchr(cur, '{')) != NULL;) {
    const char *end = strchr(cur, '}');
    if (!end)
      break;
    char item[512];
    size_t len = (size_t)(end - cur + 1);
    if (len >= sizeof(item))
      len = sizeof(item) - 1;
    memcpy(item, cur, len);
    item[len] = '\0';
    uint64_t ptx = 0, prx = 0;
    (void)json_find_u64(item, "tx_bytes", &ptx);
    (void)json_find_u64(item, "rx_bytes", &prx);
    total_wire += ptx + prx;
    cur = end + 1;
  }

  printf("\nPer-Path Breakdown:\n");
  size_t idx = 0;
  for (const char *cur = arr; (cur = strchr(cur, '{')) != NULL; idx++) {
    const char *end = strchr(cur, '}');
    if (!end)
      break;
    char item[512];
    size_t len = (size_t)(end - cur + 1);
    if (len >= sizeof(item))
      len = sizeof(item) - 1;
    memcpy(item, cur, len);
    item[len] = '\0';

    char ifname[64] = "-", addr[64] = "-", st[32] = "-";
    uint64_t ptx = 0, prx = 0, plost = 0, prtt = 0, pcwnd = 0;
    (void)json_find_str(item, "interface", ifname, sizeof(ifname));
    (void)json_find_str(item, "address", addr, sizeof(addr));
    (void)json_find_str(item, "state", st, sizeof(st));
    (void)json_find_u64(item, "tx_bytes", &ptx);
    (void)json_find_u64(item, "rx_bytes", &prx);
    (void)json_find_u64(item, "packets_lost", &plost);
    (void)json_find_u64(item, "rtt_ms", &prtt);
    (void)json_find_u64(item, "cwnd_bytes", &pcwnd);

    double share =
        total_wire > 0 ? 100.0 * (double)(ptx + prx) / (double)total_wire : 0.0;
    int filled = (int)((share + 5.0) / 10.0);
    if (filled < 0)
      filled = 0;
    if (filled > 10)
      filled = 10;
    char bar[12];
    for (int b = 0; b < 10; b++)
      bar[b] = b < filled ? '#' : '-';
    bar[10] = '\0';

    char ptx_s[32], prx_s[32];
    fmt_human_bytes(ptx, ptx_s);
    fmt_human_bytes(prx, prx_s);
    printf("  [%zu] %-10s %-16s %-10s [%s] %5.1f%%  tx=%-9s rx=%-9s "
           "rtt=%llu ms lost=%llu cwnd=%llu KiB\n",
           idx, ifname, addr, st, bar, share, ptx_s, prx_s,
           (unsigned long long)prtt, (unsigned long long)plost,
           (unsigned long long)(pcwnd / 1024ULL));
    cur = end + 1;
  }
}

static bool resolve_nm_active_connection(GDBusConnection *bus,
                                         const char *profile,
                                         bool *nm_present_out,
                                         char resolved_bus[128]) {
  *nm_present_out = false;
  resolved_bus[0] = '\0';

  GVariant *owner = g_dbus_connection_call_sync(
      bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
      "org.freedesktop.DBus", "GetNameOwner",
      g_variant_new("(s)", "org.freedesktop.NetworkManager"),
      G_VARIANT_TYPE("(s)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
  if (!owner)
    return false;
  g_variant_unref(owner);
  *nm_present_out = true;

  GVariant *ac_prop = g_dbus_connection_call_sync(
      bus, "org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
      "org.freedesktop.DBus.Properties", "Get",
      g_variant_new("(ss)", "org.freedesktop.NetworkManager",
                    "ActiveConnections"),
      G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
  if (!ac_prop)
    return false;

  GVariant *ac_arr = NULL;
  g_variant_get(ac_prop, "(v)", &ac_arr);
  g_variant_unref(ac_prop);
  if (!ac_arr || !g_variant_is_of_type(ac_arr, G_VARIANT_TYPE("ao"))) {
    if (ac_arr)
      g_variant_unref(ac_arr);
    return false;
  }

  bool found = false;
  GVariantIter iter;
  g_variant_iter_init(&iter, ac_arr);
  const gchar *ac_path = NULL;
  while (!found && g_variant_iter_loop(&iter, "&o", &ac_path)) {
    GVariant *props_res = g_dbus_connection_call_sync(
        bus, "org.freedesktop.NetworkManager", ac_path,
        "org.freedesktop.DBus.Properties", "GetAll",
        g_variant_new("(s)",
                      "org.freedesktop.NetworkManager.Connection.Active"),
        G_VARIANT_TYPE("(a{sv})"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    if (!props_res)
      continue;
    GVariant *props = g_variant_get_child_value(props_res, 0);
    const gchar *id = NULL;
    const gchar *uuid = NULL;
    const gchar *type = NULL;
    (void)g_variant_lookup(props, "Id", "&s", &id);
    (void)g_variant_lookup(props, "Uuid", "&s", &uuid);
    (void)g_variant_lookup(props, "Type", "&s", &type);
    if (type && strcmp(type, "vpn") == 0 &&
        ((id && strcmp(id, profile) == 0) ||
         (uuid && strcmp(uuid, profile) == 0))) {
      found = true;
      const char *pfx = "/org/freedesktop/NetworkManager/ActiveConnection/";
      if (strncmp(ac_path, pfx, strlen(pfx)) == 0 && ac_path[strlen(pfx)]) {
        snprintf(resolved_bus, 128, "%s.Connection_%s", NM_SERVICE_TYPE,
                 ac_path + strlen(pfx));
      }
    }
    g_variant_unref(props);
    g_variant_unref(props_res);
  }
  g_variant_unref(ac_arr);
  return found;
}

static bool service_matches_profile(GDBusConnection *bus, const char *bus_dest,
                                    const char *profile,
                                    const char *resolved_bus) {
  if (!profile || !*profile)
    return true;
  GVariant *id_res = g_dbus_connection_call_sync(
      bus, bus_dest, "/org/freedesktop/NetworkManager/VPN/Plugin",
      "io.sleepybishop.QlinqVpn.Stats", "GetIdentity", NULL,
      G_VARIANT_TYPE("(ss)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
  if (id_res) {
    const char *id = NULL;
    const char *uuid = NULL;
    g_variant_get(id_res, "(&s&s)", &id, &uuid);
    bool have_meta = (id && *id) || (uuid && *uuid);
    bool match = (id && *id && strcmp(id, profile) == 0) ||
                 (uuid && *uuid && strcmp(uuid, profile) == 0);
    g_variant_unref(id_res);
    if (have_meta)
      return match;
  }
  return resolved_bus && *resolved_bus && strcmp(bus_dest, resolved_bus) == 0;
}

static bool fetch_and_print_service_stats(GDBusConnection *bus,
                                          const char *bus_dest, bool raw_json) {
  GVariant *res = g_dbus_connection_call_sync(
      bus, bus_dest, "/org/freedesktop/NetworkManager/VPN/Plugin",
      "io.sleepybishop.QlinqVpn.Stats", "GetStats", NULL, G_VARIANT_TYPE("(s)"),
      G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
  if (!res)
    return false;
  const char *json = NULL;
  g_variant_get(res, "(&s)", &json);
  if (raw_json)
    printf("%s\n", json);
  else
    print_stats_human(bus_dest, json);
  g_variant_unref(res);
  return true;
}

static bool query_dbus_stats(bool session_bus, const char *explicit_bus,
                             const char *profile, bool raw_json) {
  GDBusConnection *bus = g_bus_get_sync(
      session_bus ? G_BUS_TYPE_SESSION : G_BUS_TYPE_SYSTEM, NULL, NULL);
  if (!bus)
    return false;

  bool nm_present = false;
  char resolved_bus[128] = {0};
  if (profile && *profile) {
    bool active_ok =
        resolve_nm_active_connection(bus, profile, &nm_present, resolved_bus);
    if (nm_present && !active_ok) {
      g_object_unref(bus);
      return false;
    }
  }

  bool printed = false;
  if (explicit_bus && *explicit_bus) {
    if (service_matches_profile(bus, explicit_bus, profile, resolved_bus))
      printed = fetch_and_print_service_stats(bus, explicit_bus, raw_json);
    g_object_unref(bus);
    return printed;
  }

  if (resolved_bus[0] &&
      service_matches_profile(bus, resolved_bus, profile, resolved_bus) &&
      fetch_and_print_service_stats(bus, resolved_bus, raw_json)) {
    g_object_unref(bus);
    return true;
  }

  GVariant *names_v = g_dbus_connection_call_sync(
      bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
      "org.freedesktop.DBus", "ListNames", NULL, G_VARIANT_TYPE("(as)"),
      G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
  if (names_v) {
    GVariantIter *iter = NULL;
    g_variant_get(names_v, "(as)", &iter);
    const gchar *name = NULL;
    while (g_variant_iter_loop(iter, "&s", &name)) {
      if (strncmp(name, NM_SERVICE_TYPE, strlen(NM_SERVICE_TYPE)) != 0)
        continue;
      if (!service_matches_profile(bus, name, profile, resolved_bus))
        continue;
      if (fetch_and_print_service_stats(bus, name, raw_json)) {
        printed = true;
        if (profile && *profile)
          break;
      }
    }
    g_variant_iter_free(iter);
    g_variant_unref(names_v);
  }
  g_object_unref(bus);
  return printed;
}

static bool resolve_unique_qlinq_profile_uuid(const char *profile,
                                              char uuid_out[64]) {
  uuid_out[0] = '\0';
  if (!profile || !*profile)
    return false;

  GError *err = NULL;
  GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &err);
  if (!bus) {
    fprintf(stderr, "qlinq-vpn-nm: cannot connect to D-Bus: %s\n",
            err ? err->message : "unknown error");
    if (err)
      g_error_free(err);
    return false;
  }

  GVariant *list_res = g_dbus_connection_call_sync(
      bus, "org.freedesktop.NetworkManager",
      "/org/freedesktop/NetworkManager/Settings",
      "org.freedesktop.NetworkManager.Settings", "ListConnections", NULL,
      G_VARIANT_TYPE("(ao)"), G_DBUS_CALL_FLAGS_NONE, 3000, NULL, &err);
  if (!list_res) {
    fprintf(stderr, "qlinq-vpn-nm: cannot list NetworkManager profiles: %s\n",
            err ? err->message : "unknown error");
    if (err)
      g_error_free(err);
    g_object_unref(bus);
    return false;
  }

  GVariantIter *iter = NULL;
  g_variant_get(list_res, "(ao)", &iter);
  const gchar *conn_path = NULL;
  size_t matches = 0;
  while (g_variant_iter_loop(iter, "&o", &conn_path)) {
    GVariant *settings_res = g_dbus_connection_call_sync(
        bus, "org.freedesktop.NetworkManager", conn_path,
        "org.freedesktop.NetworkManager.Settings.Connection", "GetSettings",
        NULL, G_VARIANT_TYPE("(a{sa{sv}})"), G_DBUS_CALL_FLAGS_NONE, 3000, NULL,
        NULL);
    if (!settings_res)
      continue;
    GVariant *settings = g_variant_get_child_value(settings_res, 0);
    GVariant *conn_sec =
        g_variant_lookup_value(settings, "connection", G_VARIANT_TYPE("a{sv}"));
    GVariant *vpn_sec =
        g_variant_lookup_value(settings, "vpn", G_VARIANT_TYPE("a{sv}"));
    if (conn_sec && vpn_sec) {
      const gchar *ctype = NULL;
      const gchar *cid = NULL;
      const gchar *cuuid = NULL;
      const gchar *stype = NULL;
      (void)g_variant_lookup(conn_sec, "type", "&s", &ctype);
      (void)g_variant_lookup(conn_sec, "id", "&s", &cid);
      (void)g_variant_lookup(conn_sec, "uuid", "&s", &cuuid);
      (void)g_variant_lookup(vpn_sec, "service-type", "&s", &stype);
      if (ctype && strcmp(ctype, "vpn") == 0 && stype &&
          strcmp(stype, NM_SERVICE_TYPE) == 0 && cuuid && *cuuid &&
          (strcmp(cuuid, profile) == 0 || (cid && strcmp(cid, profile) == 0))) {
        if (matches == 0)
          snprintf(uuid_out, 64, "%s", cuuid);
        matches++;
      }
    }
    if (conn_sec)
      g_variant_unref(conn_sec);
    if (vpn_sec)
      g_variant_unref(vpn_sec);
    g_variant_unref(settings);
    g_variant_unref(settings_res);
  }
  g_variant_iter_free(iter);
  g_variant_unref(list_res);
  g_object_unref(bus);

  if (matches == 0) {
    fprintf(stderr, "qlinq-vpn-nm: no Qlinq VPN profile found for '%s'\n",
            profile);
    return false;
  }
  if (matches > 1) {
    uuid_out[0] = '\0';
    fprintf(stderr,
            "qlinq-vpn-nm: profile '%s' matches %zu Qlinq VPN profiles; "
            "specify UUID instead\n",
            profile, matches);
    return false;
  }
  return true;
}

static int run_profile_nmcli_op(const char *op, const char *profile) {
  if (!valid_profile_name(profile)) {
    fprintf(stderr, "qlinq-vpn-nm: invalid profile identifier '%s'\n", profile);
    return 1;
  }
  char uuid[64];
  if (!resolve_unique_qlinq_profile_uuid(profile, uuid))
    return 1;
  char *args[] = {"nmcli", "connection", (char *)op, "uuid", uuid, NULL};
  return exec_nmcli(args);
}

static int cmd_status(int argc, char **argv) {
  bool raw_json = false;
  bool session_bus = false;
  const char *bus_name = NULL;
  const char *profile = NULL;

  for (int i = 2; i < argc; i++) {
    if (strcmp(argv[i], "--json") == 0)
      raw_json = true;
    else if (strcmp(argv[i], "--session-bus") == 0)
      session_bus = true;
    else if (strcmp(argv[i], "--bus-name") == 0 && i + 1 < argc)
      bus_name = argv[++i];
    else if (argv[i][0] != '-' && !profile) {
      if (!valid_profile_name(argv[i])) {
        fprintf(stderr, "qlinq-vpn-nm: invalid profile name '%s'\n", argv[i]);
        return 1;
      }
      profile = argv[i];
    } else {
      fprintf(stderr,
              "qlinq-vpn-nm: unknown or incomplete status option '%s'\n",
              argv[i]);
      return 1;
    }
  }

  bool got_dbus = query_dbus_stats(session_bus, bus_name, profile, raw_json);
  if (raw_json || session_bus || bus_name) {
    if (!got_dbus && profile)
      fprintf(stderr, "qlinq-vpn-nm: no active VPN session for '%s'\n",
              profile);
    return got_dbus ? 0 : 1;
  }

  if (got_dbus)
    printf("\n");
  if (profile)
    return run_profile_nmcli_op("show", profile);
  char *args[] = {"nmcli", "connection", "show", "--active", NULL};
  return exec_nmcli(args);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    usage(stderr, argv[0]);
    return 1;
  }
  const char *cmd = argv[1];
  if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0) {
    usage(stdout, argv[0]);
    return 0;
  }
  if (strcmp(cmd, "genkey") == 0) {
    const char *path = argc >= 3 ? argv[2] : "vpn.key";
    uint8_t key[QLINQ_VPN_KEY_BYTES];
    if (!qlinq_vpn_genkey_file(path, key)) {
      fprintf(stderr, "qlinq-vpn-nm: failed to write '%s'\n", path);
      return 1;
    }
    char b64[45];
    char fp[QLINQ_VPN_FINGERPRINT_HEX_LEN] = {0};
    qlinq_vpn_encode_base64(key, b64);
    (void)qlinq_vpn_key_fingerprint(key, fp);
    OPENSSL_cleanse(key, sizeof(key));
    printf("wrote %s\nbase64: %s\nfingerprint: %.16s\n", path, b64, fp);
    OPENSSL_cleanse(b64, sizeof(b64));
    return 0;
  }
  if (strcmp(cmd, "add") == 0 || strcmp(cmd, "import") == 0) {
    return cmd_add(argc, argv);
  }
  if (strcmp(cmd, "up") == 0) {
    if (argc < 3) {
      usage(stderr, argv[0]);
      return 1;
    }
    return run_profile_nmcli_op("up", argv[2]);
  }
  if (strcmp(cmd, "down") == 0) {
    if (argc < 3) {
      usage(stderr, argv[0]);
      return 1;
    }
    return run_profile_nmcli_op("down", argv[2]);
  }
  if (strcmp(cmd, "delete") == 0) {
    if (argc < 3) {
      usage(stderr, argv[0]);
      return 1;
    }
    return run_profile_nmcli_op("delete", argv[2]);
  }
  if (strcmp(cmd, "status") == 0) {
    return cmd_status(argc, argv);
  }
  if (strcmp(cmd, "list") == 0) {
    char *args[] = {"nmcli",      "-f",   "NAME,UUID,TYPE,DEVICE",
                    "connection", "show", NULL};
    return exec_nmcli(args);
  }
  usage(stderr, argv[0]);
  return 1;
}
