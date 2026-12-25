#include "qlinq_vpn.h"
#include "os.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t g_stop_flag;

static void on_signal(int sig) {
  (void)sig;
  g_stop_flag = 1;
}

static void usage(FILE *out, const char *prog) {
  fprintf(
      out,
      "Usage:\n"
      "  %s genkey [keyfile]\n"
      "  %s printkey <keyfile|base64|hex>\n"
      "  %s [options] server <keyfile|base64> [bind_ip|auto] [port|auto] "
      "[tun|auto] [local_tun_ip|auto] [remote_tun_ip|auto] [ext_if|auto]\n"
      "  %s [options] client <keyfile|base64> <server_host> [port|auto] "
      "[tun|auto] [local_tun_ip|auto] [remote_tun_ip|auto] [gw_ip|auto]\n"
      "  %s [options] test <keyfile|base64> <server_host> [port|auto]\n\n"
      "Options:\n"
      "  -M, --mode <reliable|auto|fixedrate|datagram|rateless>  delivery mode "
      "(default: reliable)\n"
      "  -m, --mtu <1280..1500>                             tunnel MTU "
      "(default: 1380)\n"
      "  -p, --multipath                                    enable multipath "
      "(default)\n"
      "      --no-multipath                                 disable multipath\n"
      "  -u, --uplink <ifname>[:prio=<N>][:cap=<rate>]      allow uplink "
      "(repeatable; cap in bit/s, e.g. 500K, 10M, 1G)\n"
      "  -c, --cc <bbr|cubic|reno|pico>                     congestion control "
      "(default: bbr)\n"
      "  -q, --pq <classical|prefer-hybrid|require-hybrid>  TLS key exchange "
      "(default: classical)\n"
      "  -s, --stats-ms <ms>                                emit per-path "
      "telemetry every <ms> milliseconds\n"
      "      --stats-json                                   format periodic "
      "telemetry as JSON\n"
      "      --media-lane                                   enable coded "
      "RTP/SRTP/MMTP/DSCP media lane (--mode auto)\n"
      "      --media-audio-deadline-ms <1..60000>           audio repair "
      "deadline (default: 40)\n"
      "      --media-video-deadline-ms <1..60000>           video repair "
      "deadline (default: 65)\n"
      "      --no-routes                                    create TUN without "
      "altering OS routes\n",
      prog, prog, prog, prog, prog);
}

static bool parse_unsigned(const char *s, unsigned long min, unsigned long max,
                           unsigned long *out) {
  if (!s || !*s || *s < '0' || *s > '9')
    return false;
  char *end = NULL;
  errno = 0;
  unsigned long value = strtoul(s, &end, 10);
  if (errno || *end || value < min || value > max)
    return false;
  *out = value;
  return true;
}

static bool copy_argument(char *out, size_t cap, const char *value) {
  if (strlen(value) >= cap) {
    fprintf(stderr, "qlinq-vpn: argument exceeds maximum length (%zu)\n",
            cap - 1U);
    return false;
  }
  memcpy(out, value, strlen(value) + 1U);
  return true;
}

static bool parse_rate_bps_to_bytes_per_sec(const char *s, uint64_t *out) {
  if (!s || !*s || *s < '0' || *s > '9')
    return false;
  char *end = NULL;
  errno = 0;
  unsigned long long val = strtoull(s, &end, 10);
  if (errno || end == s)
    return false;
  uint64_t mult = 1ULL;
  if (*end == '\0') {
    mult = 1ULL;
  } else if (strcmp(end, "K") == 0 || strcmp(end, "k") == 0) {
    mult = 1000ULL;
  } else if (strcmp(end, "M") == 0 || strcmp(end, "m") == 0) {
    mult = 1000000ULL;
  } else if (strcmp(end, "G") == 0 || strcmp(end, "g") == 0) {
    mult = 1000000000ULL;
  } else {
    return false;
  }
  if (val > UINT64_MAX / mult)
    return false;
  uint64_t bits = (uint64_t)val * mult;
  *out = bits == 0ULL ? 0ULL : (bits < 8ULL ? 1ULL : bits / 8ULL);
  return true;
}

static bool parse_uplink_spec(const char *spec, char ifname_out[32],
                              uint32_t *priority_out,
                              uint64_t *max_bytes_per_sec_out) {
  if (!spec || !*spec || !ifname_out)
    return false;
  uint32_t prio = 0;
  uint64_t cap = 0;
  bool has_prio = false;
  bool has_cap = false;

  const char *colon = strchr(spec, ':');
  size_t if_len = colon ? (size_t)(colon - spec) : strlen(spec);
  if (if_len == 0 || if_len >= 32U)
    return false;
  memcpy(ifname_out, spec, if_len);
  ifname_out[if_len] = '\0';

  const char *p = colon ? colon + 1 : NULL;
  while (p && *p) {
    const char *next = strchr(p, ':');
    size_t tok_len = next ? (size_t)(next - p) : strlen(p);
    if (tok_len == 0 || tok_len >= 64U)
      return false;
    char tok[64];
    memcpy(tok, p, tok_len);
    tok[tok_len] = '\0';
    char *eq = strchr(tok, '=');
    if (!eq || eq == tok || !eq[1])
      return false;
    *eq = '\0';
    const char *k = tok;
    const char *v = eq + 1;
    if (strcmp(k, "prio") == 0) {
      unsigned long pv = 0;
      if (has_prio || !parse_unsigned(v, 0, 1000, &pv))
        return false;
      prio = (uint32_t)pv;
      has_prio = true;
    } else if (strcmp(k, "cap") == 0) {
      if (has_cap || !parse_rate_bps_to_bytes_per_sec(v, &cap))
        return false;
      has_cap = true;
    } else {
      return false;
    }
    p = next ? next + 1 : NULL;
  }
  *priority_out = prio;
  *max_bytes_per_sec_out = cap;
  return true;
}

static bool parse_port_or_auto(const char *s, uint16_t *out) {
  if (!s || strcmp(s, "auto") == 0)
    return true;
  unsigned long v;
  if (!parse_unsigned(s, 1, 65535, &v))
    return false;
  *out = (uint16_t)v;
  return true;
}

static void format_bytes(uint64_t bytes, char out[32]) {
  if (bytes >= 1024ULL * 1024ULL * 1024ULL)
    snprintf(out, 32, "%.2f GiB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
  else if (bytes >= 1024ULL * 1024ULL)
    snprintf(out, 32, "%.2f MiB", (double)bytes / (1024.0 * 1024.0));
  else if (bytes >= 1024ULL)
    snprintf(out, 32, "%.1f KiB", (double)bytes / 1024.0);
  else
    snprintf(out, 32, "%llu B", (unsigned long long)bytes);
}

static void cli_stats_printer(const qlinq_vpn_stats_t *st, void *ud) {
  bool as_json = ud && *(const bool *)ud;
  if (as_json) {
    char buf[8192];
    qlinq_vpn_format_stats_json(st, buf, sizeof(buf));
    fprintf(stderr, "%s\n", buf);
    return;
  }

  uint64_t total_wire = 0;
  for (size_t i = 0; i < st->path_count; i++)
    total_wire += st->paths[i].tx_bytes + st->paths[i].rx_bytes;

  char tx_b[32], rx_b[32];
  format_bytes(st->tx_bytes, tx_b);
  format_bytes(st->rx_bytes, rx_b);
  fprintf(
      stderr,
      "qlinq-vpn: connected=%s active_paths=%u/%zu rtt=%u ms "
      "tx=%s (%llu pkts) rx=%s (%llu pkts) fec=%llu/%llu/%llu",
      st->connected ? "yes" : "no", st->active_paths, st->path_count,
      st->rtt_ms, tx_b, (unsigned long long)st->tx_packets, rx_b,
      (unsigned long long)st->rx_packets, (unsigned long long)st->fec_recovered,
      (unsigned long long)st->fec_decoded, (unsigned long long)st->fec_lost);
  if (st->tls_group[0])
    fprintf(stderr, " tls=%s%s", st->tls_group,
            st->tls_hybrid ? "(hybrid)" : "");
  if (st->fec_pending_objects > 0 || st->datagram_admission_waits > 0)
    fprintf(stderr, " pending=%llu waits=%llu",
            (unsigned long long)st->fec_pending_objects,
            (unsigned long long)st->datagram_admission_waits);
  if (st->media_flows_detected > 0 || st->media_packets_promoted > 0)
    fprintf(stderr, " media=%llu/%llu",
            (unsigned long long)st->media_flows_detected,
            (unsigned long long)st->media_packets_promoted);
  fputc('\n', stderr);

  for (size_t i = 0; i < st->path_count; i++) {
    const qlinq_vpn_path_stats_t *p = &st->paths[i];
    char ptx[32], prx[32];
    format_bytes(p->tx_bytes, ptx);
    format_bytes(p->rx_bytes, prx);
    double share =
        total_wire > 0
            ? 100.0 * (double)(p->tx_bytes + p->rx_bytes) / (double)total_wire
            : 0.0;
    fprintf(stderr,
            "  path[%zu] %-10s (%-15s) state=%-10s share=%5.1f%% "
            "tx=%-10s rx=%-10s rtt=%u ms lost=%llu cwnd=%u KiB\n",
            i, p->interface_name, p->local_address,
            qlinq_vpn_path_state_name(p->state), share, ptx, prx, p->rtt_ms,
            (unsigned long long)p->packets_lost, p->cwnd_bytes / 1024U);
  }
}

static void state_logger(qlinq_vpn_state_t st, const char *detail, void *ud) {
  (void)ud;
  const char *name = "unknown";
  switch (st) {
  case QLINQ_VPN_STATE_STARTING:
    name = "starting";
    break;
  case QLINQ_VPN_STATE_CONNECTED:
    name = "connected";
    break;
  case QLINQ_VPN_STATE_RECONNECTING:
    name = "reconnecting";
    break;
  case QLINQ_VPN_STATE_STOPPED:
    name = "stopped";
    break;
  case QLINQ_VPN_STATE_FAILED:
    name = "failed";
    break;
  }
  fprintf(stderr, "qlinq-vpn: state=%s (%s)\n", name, detail ? detail : "");
}

int main(int argc, char **argv) {
  if (argc < 2) {
    usage(stderr, argv[0]);
    return 1;
  }

  if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
    usage(stdout, argv[0]);
    return 0;
  }

  if (strcmp(argv[1], "genkey") == 0) {
    if (argc > 3) {
      usage(stderr, argv[0]);
      return 1;
    }
    const char *path = argc >= 3 ? argv[2] : "vpn.key";
    uint8_t key[QLINQ_VPN_KEY_BYTES];
    if (!qlinq_vpn_genkey_file(path, key)) {
      fprintf(stderr,
              "qlinq-vpn: cannot create key file '%s' (choose a new path; "
              "existing files are preserved)\n",
              path);
      return 1;
    }
    char b64[45];
    char fp[QLINQ_VPN_FINGERPRINT_HEX_LEN];
    qlinq_vpn_encode_base64(key, b64);
    if (!qlinq_vpn_key_fingerprint(key, fp)) {
      OPENSSL_cleanse(key, sizeof(key));
      OPENSSL_cleanse(b64, sizeof(b64));
      fprintf(stderr, "qlinq-vpn: fingerprint derivation failed\n");
      return 1;
    }
    OPENSSL_cleanse(key, sizeof(key));
    printf("wrote %s\nbase64: %s\nfingerprint: %.16s\n", path, b64, fp);
    OPENSSL_cleanse(b64, sizeof(b64));
    return 0;
  }

  if (strcmp(argv[1], "printkey") == 0) {
    if (argc != 3) {
      usage(stderr, argv[0]);
      return 1;
    }
    uint8_t key[QLINQ_VPN_KEY_BYTES];
    if (!qlinq_vpn_load_key(argv[2], key)) {
      fprintf(stderr, "qlinq-vpn: invalid key input\n");
      return 1;
    }
    char b64[45];
    char hex[65];
    char fp[QLINQ_VPN_FINGERPRINT_HEX_LEN];
    qlinq_vpn_encode_base64(key, b64);
    qlinq_vpn_encode_hex(key, sizeof(key), hex);
    if (!qlinq_vpn_key_fingerprint(key, fp)) {
      OPENSSL_cleanse(key, sizeof(key));
      OPENSSL_cleanse(b64, sizeof(b64));
      OPENSSL_cleanse(hex, sizeof(hex));
      fprintf(stderr, "qlinq-vpn: fingerprint derivation failed\n");
      return 1;
    }
    OPENSSL_cleanse(key, sizeof(key));
    printf("base64: %s\nhex: %s\nfingerprint: %s\n", b64, hex, fp);
    OPENSSL_cleanse(b64, sizeof(b64));
    OPENSSL_cleanse(hex, sizeof(hex));
    return 0;
  }

  qlinq_vpn_mode_t opt_mode = QLINQ_VPN_MODE_RELIABLE;
  qlinq_vpn_cc_t opt_cc = QLINQ_VPN_CC_BBR;
  qlinq_vpn_pq_t opt_pq = QLINQ_VPN_PQ_CLASSICAL;
  uint16_t opt_mtu = QLINQ_VPN_DEFAULT_MTU;
  uint32_t opt_stats_ms = 0;
  bool opt_stats_json = false;
  bool opt_multipath = true;
  bool opt_routes = true;
  bool opt_media_lane = false;
  uint32_t opt_media_audio_deadline_ms = 0;
  uint32_t opt_media_video_deadline_ms = 0;
  const char *opt_uplinks[QLINQ_VPN_MAX_UPLINKS];
  size_t opt_uplink_count = 0;

  int idx = 1;
  while (idx < argc && argv[idx][0] == '-') {
    const char *a = argv[idx++];
    if (strcmp(a, "-p") == 0 || strcmp(a, "--multipath") == 0) {
      opt_multipath = true;
    } else if (strcmp(a, "--no-multipath") == 0) {
      opt_multipath = false;
    } else if (strcmp(a, "--no-routes") == 0) {
      opt_routes = false;
    } else if (strcmp(a, "--media-lane") == 0) {
      opt_media_lane = true;
    } else if (strcmp(a, "--media-audio-deadline-ms") == 0) {
      if (idx >= argc) {
        fprintf(stderr, "qlinq-vpn: missing --media-audio-deadline-ms value\n");
        return 1;
      }
      unsigned long ms;
      if (!parse_unsigned(argv[idx++], 1, 60000, &ms)) {
        fprintf(stderr,
                "qlinq-vpn: --media-audio-deadline-ms must be 1..60000\n");
        return 1;
      }
      opt_media_audio_deadline_ms = (uint32_t)ms;
    } else if (strcmp(a, "--media-video-deadline-ms") == 0) {
      if (idx >= argc) {
        fprintf(stderr, "qlinq-vpn: missing --media-video-deadline-ms value\n");
        return 1;
      }
      unsigned long ms;
      if (!parse_unsigned(argv[idx++], 1, 60000, &ms)) {
        fprintf(stderr,
                "qlinq-vpn: --media-video-deadline-ms must be 1..60000\n");
        return 1;
      }
      opt_media_video_deadline_ms = (uint32_t)ms;
    } else if (strcmp(a, "--stats-json") == 0) {
      opt_stats_json = true;
      if (opt_stats_ms == 0)
        opt_stats_ms = 2000U;
    } else if (strcmp(a, "-s") == 0 || strcmp(a, "--stats-ms") == 0) {
      if (idx >= argc) {
        fprintf(stderr, "qlinq-vpn: missing --stats-ms value\n");
        return 1;
      }
      unsigned long ms;
      if (!parse_unsigned(argv[idx++], 100, 3600000, &ms)) {
        fprintf(stderr, "qlinq-vpn: --stats-ms must be 100..3600000\n");
        return 1;
      }
      opt_stats_ms = (uint32_t)ms;
    } else if (strcmp(a, "-M") == 0 || strcmp(a, "--mode") == 0) {
      if (idx >= argc || !qlinq_vpn_mode_parse(argv[idx++], &opt_mode)) {
        fprintf(stderr, "qlinq-vpn: invalid --mode\n");
        return 1;
      }
    } else if (strcmp(a, "-m") == 0 || strcmp(a, "--mtu") == 0) {
      if (idx >= argc) {
        fprintf(stderr, "qlinq-vpn: missing --mtu value\n");
        return 1;
      }
      unsigned long m;
      if (!parse_unsigned(argv[idx++], QLINQ_VPN_MIN_MTU, QLINQ_VPN_MAX_MTU,
                          &m)) {
        fprintf(stderr, "qlinq-vpn: MTU must be %u..%u\n", QLINQ_VPN_MIN_MTU,
                QLINQ_VPN_MAX_MTU);
        return 1;
      }
      opt_mtu = (uint16_t)m;
    } else if (strcmp(a, "-u") == 0 || strcmp(a, "--uplink") == 0) {
      if (idx >= argc || opt_uplink_count >= QLINQ_VPN_MAX_UPLINKS) {
        fprintf(stderr, "qlinq-vpn: invalid or too many --uplink options\n");
        return 1;
      }
      opt_uplinks[opt_uplink_count++] = argv[idx++];
    } else if (strcmp(a, "-c") == 0 || strcmp(a, "--cc") == 0) {
      if (idx >= argc || !qlinq_vpn_cc_parse(argv[idx++], &opt_cc)) {
        fprintf(stderr, "qlinq-vpn: invalid --cc\n");
        return 1;
      }
    } else if (strcmp(a, "-q") == 0 || strcmp(a, "--pq") == 0) {
      if (idx >= argc || !qlinq_vpn_pq_parse(argv[idx++], &opt_pq)) {
        fprintf(stderr, "qlinq-vpn: invalid --pq\n");
        return 1;
      }
    } else {
      fprintf(stderr, "qlinq-vpn: unknown option '%s'\n", a);
      usage(stderr, argv[0]);
      return 1;
    }
  }

  if (idx >= argc) {
    usage(stderr, argv[0]);
    return 1;
  }

  const char *cmd = argv[idx++];
  bool is_server = strcmp(cmd, "server") == 0;
  bool is_client = strcmp(cmd, "client") == 0;
  bool is_test = strcmp(cmd, "test") == 0;
  if (!is_server && !is_client && !is_test) {
    usage(stderr, argv[0]);
    return 1;
  }

  if (idx >= argc) {
    fprintf(stderr, "qlinq-vpn: missing key argument\n");
    return 1;
  }

  if (opt_media_lane && opt_mode != QLINQ_VPN_MODE_AUTO) {
    fprintf(stderr, "qlinq-vpn: --media-lane requires --mode auto\n");
    return 1;
  }

  qlinq_vpn_config_t cfg;
  qlinq_vpn_config_init(&cfg, is_server ? QLINQ_VPN_ROLE_SERVER
                                        : QLINQ_VPN_ROLE_CLIENT);
  cfg.mode = opt_mode;
  cfg.cc = opt_cc;
  cfg.pq = opt_pq;
  cfg.mtu = opt_mtu;
  cfg.multipath = opt_multipath;
  cfg.auto_media_lane = opt_media_lane;
  cfg.media_audio_budget_ms = opt_media_audio_deadline_ms;
  cfg.media_video_budget_ms = opt_media_video_deadline_ms;
  cfg.configure_os_network = opt_routes;
  cfg.state_cb = state_logger;
  if (opt_stats_ms > 0) {
    cfg.stats_interval_ms = opt_stats_ms;
    cfg.stats_cb = cli_stats_printer;
    cfg.stats_user_data = &opt_stats_json;
  }
  for (size_t i = 0; i < opt_uplink_count; i++) {
    if (!parse_uplink_spec(opt_uplinks[i], cfg.uplinks[i],
                           &cfg.uplink_priorities[i],
                           &cfg.uplink_max_bytes_per_sec[i])) {
      fprintf(stderr, "qlinq-vpn: invalid --uplink spec '%s'\n",
              opt_uplinks[i]);
      return 1;
    }
  }
  cfg.uplink_count = opt_uplink_count;

  if (!qlinq_vpn_load_key(argv[idx++], cfg.key)) {
    fprintf(stderr, "qlinq-vpn: failed to load 32-byte key\n");
    return 1;
  }

  if (is_server) {
    if (idx < argc)
      if (!copy_argument(cfg.bind_ip, sizeof(cfg.bind_ip), argv[idx++]))
        goto invalid_config;
  } else {
    if (idx >= argc || strcmp(argv[idx], "auto") == 0) {
      fprintf(stderr, "qlinq-vpn: client/test requires <server_host>\n");
      goto invalid_config;
    }
    if (!copy_argument(cfg.server_host, sizeof(cfg.server_host), argv[idx++]))
      goto invalid_config;
  }

  if (idx < argc && !parse_port_or_auto(argv[idx++], &cfg.port)) {
    fprintf(stderr, "qlinq-vpn: invalid port\n");
    goto invalid_config;
  }

  if (!is_test) {
    if (idx < argc)
      if (!copy_argument(cfg.tun_name, sizeof(cfg.tun_name), argv[idx++]))
        goto invalid_config;
    if (idx < argc && strcmp(argv[idx], "auto") != 0) {
      if (!copy_argument(cfg.local_tun_ip, sizeof(cfg.local_tun_ip),
                         argv[idx]) ||
          !qlinq_vpn_derive_ipv6_from_ipv4(cfg.local_tun_ip,
                                           cfg.local_tun_ip6)) {
        fprintf(stderr, "qlinq-vpn: invalid local tunnel IPv4 address\n");
        goto invalid_config;
      }
    }
    if (idx < argc)
      idx++;
    if (idx < argc && strcmp(argv[idx], "auto") != 0) {
      if (!copy_argument(cfg.remote_tun_ip, sizeof(cfg.remote_tun_ip),
                         argv[idx]) ||
          !qlinq_vpn_derive_ipv6_from_ipv4(cfg.remote_tun_ip,
                                           cfg.remote_tun_ip6)) {
        fprintf(stderr, "qlinq-vpn: invalid remote tunnel IPv4 address\n");
        goto invalid_config;
      }
    }
    if (idx < argc)
      idx++;
    if (idx < argc)
      if (!copy_argument(cfg.ext_if_or_gw, sizeof(cfg.ext_if_or_gw),
                         argv[idx++]))
        goto invalid_config;
  }

  if (idx != argc) {
    fprintf(stderr, "qlinq-vpn: unexpected extra arguments\n");
    goto invalid_config;
  }

  char err[256] = {0};
  if (is_test) {
    char host_copy[256];
    snprintf(host_copy, sizeof(host_copy), "%s", cfg.server_host);
    uint16_t port_copy = cfg.port;
    int rc = qlinq_vpn_client_test(&cfg, 5000U, err, sizeof(err));
    OPENSSL_cleanse(&cfg, sizeof(cfg));
    if (rc != 0) {
      fprintf(stderr, "qlinq-vpn: handshake test failed: %s\n",
              err[0] ? err : "unknown error");
      return 1;
    }
    printf("handshake ok (%s:%u)\n", host_copy, port_copy);
    return 0;
  }

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_signal;
  (void)sigaction(SIGINT, &sa, NULL);
  (void)sigaction(SIGTERM, &sa, NULL);
  (void)signal(SIGPIPE, SIG_IGN);

  /* open TUN explicitly when CLI caller manages routes */
  if (!opt_routes) {
    char if_name[IFNAMSIZ];
    cfg.borrowed_tun_fd = qlinq_vpn_os_tun_create(if_name, cfg.tun_name);
    if (cfg.borrowed_tun_fd < 0) {
      fprintf(stderr, "qlinq-vpn: cannot create TUN: %s\n", strerror(errno));
      goto invalid_config;
    }
    cfg.close_borrowed_tun = true;
    snprintf(cfg.tun_name, sizeof(cfg.tun_name), "%s", if_name);
    fprintf(stderr,
            "qlinq-vpn: created %s; configure addresses, MTU, routes, and DNS "
            "manually\n",
            if_name);
  }
  int rc = qlinq_vpn_run(&cfg, &g_stop_flag, err, sizeof(err));
  OPENSSL_cleanse(&cfg, sizeof(cfg));
  if (rc != 0) {
    fprintf(stderr, "qlinq-vpn: %s\n", err[0] ? err : "session failed");
    return 1;
  }
  return 0;

invalid_config:
  OPENSSL_cleanse(&cfg, sizeof(cfg));
  return 1;
}
