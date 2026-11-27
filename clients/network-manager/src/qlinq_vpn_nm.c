#include "qlinq_vpn.h"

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
          "  --mode <fixedrate|datagram|rateless|reliable> delivery mode "
          "(default: fixedrate)\n"
          "  --multipath <on|off>                          multipath toggle "
          "(default: on)\n"
          "  --uplinks <if1,if2>                           allowed uplink "
          "interfaces\n"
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

static void make_uuid_v4(char out[37]) {
  uint8_t b[16];
  if (RAND_bytes(b, sizeof(b)) != 1)
    memset(b, 0x42, sizeof(b));
  b[6] = (uint8_t)((b[6] & 0x0fU) | 0x40U);
  b[8] = (uint8_t)((b[8] & 0x3fU) | 0x80U);
  snprintf(
      out, 37,
      "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
      b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11],
      b[12], b[13], b[14], b[15]);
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
  if (waitpid(pid, &status, 0) < 0)
    return 1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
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
  qlinq_vpn_mode_t mode = QLINQ_VPN_MODE_FIXEDRATE;
  qlinq_vpn_cc_t cc = QLINQ_VPN_CC_BBR;
  qlinq_vpn_pq_t pq = QLINQ_VPN_PQ_CLASSICAL;
  bool multipath = true;
  bool split_only = false;

  for (int i = 3; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "--split-only") == 0) {
      split_only = true;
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
      unsigned long p = strtoul(v, NULL, 10);
      if (p == 0 || p > 65535UL) {
        fprintf(stderr, "qlinq-vpn-nm: invalid port '%s'\n", v);
        return 1;
      }
      port = (uint16_t)p;
    } else if (strcmp(a, "--mtu") == 0) {
      unsigned long m = strtoul(v, NULL, 10);
      if (m < QLINQ_VPN_MIN_MTU || m > QLINQ_VPN_MAX_MTU) {
        fprintf(stderr, "qlinq-vpn-nm: invalid MTU '%s'\n", v);
        return 1;
      }
      mtu = (uint16_t)m;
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

  uint8_t key[QLINQ_VPN_KEY_BYTES];
  if (!qlinq_vpn_load_key(key_arg, key)) {
    fprintf(stderr, "qlinq-vpn-nm: failed to load 32-byte key\n");
    return 1;
  }
  char key_b64[45];
  char fp[QLINQ_VPN_FINGERPRINT_HEX_LEN];
  qlinq_vpn_encode_base64(key, key_b64);
  (void)qlinq_vpn_key_fingerprint(key, fp);
  OPENSSL_cleanse(key, sizeof(key));

  if (keyfile_out) {
    int fd = open(keyfile_out, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
      perror(keyfile_out);
      OPENSSL_cleanse(key_b64, sizeof(key_b64));
      return 1;
    }
    FILE *f = fdopen(fd, "w");
    if (!f) {
      close(fd);
      OPENSSL_cleanse(key_b64, sizeof(key_b64));
      return 1;
    }
    char uuid[37];
    make_uuid_v4(uuid);
    fprintf(f,
            "[connection]\n"
            "id=%s\n"
            "uuid=%s\n"
            "type=vpn\n"
            "autoconnect=false\n\n"
            "[vpn]\n"
            "service-type=%s\n"
            "remote=%s\n"
            "port=%u\n"
            "mode=%s\n"
            "multipath=%s\n"
            "mtu=%u\n"
            "local-ip=%s\n"
            "remote-ip=%s\n"
            "dns=%s\n"
            "cc=%s\n"
            "pq=%s\n"
            "key-flags=0\n",
            name, uuid, NM_SERVICE_TYPE, server, (unsigned)port,
            qlinq_vpn_mode_name(mode), multipath ? "yes" : "no", (unsigned)mtu,
            local_ip, remote_ip, dns, qlinq_vpn_cc_name(cc),
            qlinq_vpn_pq_name(pq));
    if (uplinks && *uplinks)
      fprintf(f, "uplinks=%s\n", uplinks);
    fprintf(f,
            "\n[vpn-secrets]\n"
            "key=%s\n\n"
            "[ipv4]\n"
            "method=auto\n"
            "never-default=%s\n\n"
            "[ipv6]\n"
            "method=auto\n"
            "never-default=%s\n",
            key_b64, split_only ? "true" : "false",
            split_only ? "true" : "false");
    OPENSSL_cleanse(key_b64, sizeof(key_b64));
    if (fclose(f) != 0)
      return 1;
    printf("wrote %s (key fingerprint: %.16s)\n", keyfile_out, fp);
    return 0;
  }

  char vpn_data[1024];
  int n = snprintf(vpn_data, sizeof(vpn_data),
                   "remote=%s,port=%u,mode=%s,multipath=%s,mtu=%u,local-ip=%s,"
                   "remote-ip=%s,dns=%s,cc=%s,pq=%s,key-flags=0",
                   server, (unsigned)port, qlinq_vpn_mode_name(mode),
                   multipath ? "yes" : "no", (unsigned)mtu, local_ip, remote_ip,
                   dns, qlinq_vpn_cc_name(cc), qlinq_vpn_pq_name(pq));
  if (uplinks && *uplinks && n > 0 && (size_t)n < sizeof(vpn_data)) {
    snprintf(vpn_data + n, sizeof(vpn_data) - (size_t)n, ",uplinks=%s",
             uplinks);
  }
  char vpn_secrets[128];
  snprintf(vpn_secrets, sizeof(vpn_secrets), "key=%s", key_b64);
  OPENSSL_cleanse(key_b64, sizeof(key_b64));

  /* remove existing profile with same name if present before adding */
  char *del_args[] = {"nmcli", "connection", "delete",
                      "id",    (char *)name, NULL};
  (void)exec_nmcli(del_args);

  char *add_args[] = {"nmcli",
                      "connection",
                      "add",
                      "type",
                      "vpn",
                      "con-name",
                      (char *)name,
                      "vpn-type",
                      NM_SERVICE_TYPE,
                      "vpn.data",
                      vpn_data,
                      "vpn.secrets",
                      vpn_secrets,
                      "ipv4.never-default",
                      split_only ? "yes" : "no",
                      "ipv6.never-default",
                      split_only ? "yes" : "no",
                      NULL};
  int rc = exec_nmcli(add_args);
  OPENSSL_cleanse(vpn_secrets, sizeof(vpn_secrets));
  if (rc == 0)
    printf("configured NetworkManager VPN '%s' (fingerprint: %.16s)\n", name,
           fp);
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
  (void)json_find_u64(json, "tx_packets", &tx_pkts);
  (void)json_find_u64(json, "tx_bytes", &tx_bytes);
  (void)json_find_u64(json, "rx_packets", &rx_pkts);
  (void)json_find_u64(json, "rx_bytes", &rx_bytes);
  (void)json_find_u64(json, "fec_recovered", &fec_rec);
  (void)json_find_u64(json, "fec_decoded", &fec_dec);
  (void)json_find_u64(json, "fec_lost", &fec_lost);
  (void)json_find_u64(json, "rtt_ms", &rtt);
  (void)json_find_u64(json, "active_paths", &active);

  char txb[32], rxb[32];
  fmt_human_bytes(tx_bytes, txb);
  fmt_human_bytes(rx_bytes, rxb);

  printf("Service:      %s (%s)\n", bus_owner,
         connected ? "CONNECTED" : "STARTING/IDLE");
  printf("Active Paths: %llu  |  Min RTT: %llu ms\n",
         (unsigned long long)active, (unsigned long long)rtt);
  printf("Traffic:      TX %s (%llu pkts)  |  RX %s (%llu pkts)\n", txb,
         (unsigned long long)tx_pkts, rxb, (unsigned long long)rx_pkts);
  printf("FEC Objects:  %llu recovered (%llu decoded, %llu lost)\n",
         (unsigned long long)fec_rec, (unsigned long long)fec_dec,
         (unsigned long long)fec_lost);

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

static bool query_dbus_stats(bool session_bus, const char *explicit_bus,
                             bool raw_json) {
  GDBusConnection *bus = g_bus_get_sync(
      session_bus ? G_BUS_TYPE_SESSION : G_BUS_TYPE_SYSTEM, NULL, NULL);
  if (!bus)
    return false;

  bool printed = false;
  if (explicit_bus && *explicit_bus) {
    GVariant *res = g_dbus_connection_call_sync(
        bus, explicit_bus, "/org/freedesktop/NetworkManager/VPN/Plugin",
        "io.sleepybishop.QlinqVpn.Stats", "GetStats", NULL,
        G_VARIANT_TYPE("(s)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    if (res) {
      const char *json = NULL;
      g_variant_get(res, "(&s)", &json);
      if (raw_json)
        printf("%s\n", json);
      else
        print_stats_human(explicit_bus, json);
      g_variant_unref(res);
      printed = true;
    }
    g_object_unref(bus);
    return printed;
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
      GVariant *res = g_dbus_connection_call_sync(
          bus, name, "/org/freedesktop/NetworkManager/VPN/Plugin",
          "io.sleepybishop.QlinqVpn.Stats", "GetStats", NULL,
          G_VARIANT_TYPE("(s)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
      if (res) {
        const char *json = NULL;
        g_variant_get(res, "(&s)", &json);
        if (raw_json)
          printf("%s\n", json);
        else
          print_stats_human(name, json);
        g_variant_unref(res);
        printed = true;
      }
    }
    g_variant_iter_free(iter);
    g_variant_unref(names_v);
  }
  g_object_unref(bus);
  return printed;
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
    else if (argv[i][0] != '-')
      profile = argv[i];
  }

  bool got_dbus = query_dbus_stats(session_bus, bus_name, raw_json);
  if (raw_json || session_bus || bus_name)
    return got_dbus ? 0 : 1;

  if (got_dbus)
    printf("\n");
  if (profile) {
    char *args[] = {"nmcli", "connection", "show", "id", (char *)profile, NULL};
    return exec_nmcli(args);
  }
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
    char fp[QLINQ_VPN_FINGERPRINT_HEX_LEN];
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
    char *args[] = {"nmcli", "connection", "up", "id", argv[2], NULL};
    return exec_nmcli(args);
  }
  if (strcmp(cmd, "down") == 0) {
    if (argc < 3) {
      usage(stderr, argv[0]);
      return 1;
    }
    char *args[] = {"nmcli", "connection", "down", "id", argv[2], NULL};
    return exec_nmcli(args);
  }
  if (strcmp(cmd, "delete") == 0) {
    if (argc < 3) {
      usage(stderr, argv[0]);
      return 1;
    }
    char *args[] = {"nmcli", "connection", "delete", "id", argv[2], NULL};
    return exec_nmcli(args);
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
