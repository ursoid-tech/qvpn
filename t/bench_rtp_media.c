#include "qlinq_vpn.h"

#include "os.h"

#include <arpa/inet.h>
#include <assert.h>
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PROXY_RING_CAP 4096U
#define MAX_FRAMES 256U
#define MAX_PKTS_PER_FRAME 32U

typedef struct {
  bool active;
  bool to_server;
  uint64_t deliver_ns;
  size_t len;
  uint8_t data[2048];
} proxy_pkt_t;

typedef struct {
  int sock_cli_side;
  int sock_srv_side;
  uint16_t proxy_port;
  uint16_t srv_port;
  uint64_t owd_ns;
  uint32_t loss_ppm;
  uint64_t rng_state;
  atomic_bool warmup_done;
  atomic_bool stop;
  pthread_t thread;
  proxy_pkt_t ring[PROXY_RING_CAP];
} udp_impair_proxy_t;

static uint64_t bench_mono_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_until_ns(uint64_t target_ns) {
  while (1) {
    uint64_t now = bench_mono_ns();
    if (now >= target_ns)
      break;
    uint64_t diff = target_ns - now;
    struct timespec req = {
        .tv_sec = (time_t)(diff / 1000000000ULL),
        .tv_nsec = (long)(diff % 1000000000ULL),
    };
    nanosleep(&req, NULL);
  }
}

static uint32_t xorshift_ppm(uint64_t *state) {
  uint64_t x = *state;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  *state = x;
  return (uint32_t)(x % 1000000ULL);
}

static void *proxy_worker(void *arg) {
  udp_impair_proxy_t *p = arg;
  struct sockaddr_in srv_addr;
  memset(&srv_addr, 0, sizeof(srv_addr));
  srv_addr.sin_family = AF_INET;
  srv_addr.sin_port = htons(p->srv_port);
  (void)inet_pton(AF_INET, "127.0.0.1", &srv_addr.sin_addr);

  struct sockaddr_in cli_addr;
  memset(&cli_addr, 0, sizeof(cli_addr));
  bool have_cli = false;

  while (!atomic_load_explicit(&p->stop, memory_order_relaxed)) {
    uint64_t now = bench_mono_ns();
    uint64_t next_due = UINT64_MAX;
    for (size_t i = 0; i < PROXY_RING_CAP; i++) {
      if (!p->ring[i].active)
        continue;
      if (now >= p->ring[i].deliver_ns) {
        if (p->ring[i].to_server) {
          (void)sendto(p->sock_srv_side, p->ring[i].data, p->ring[i].len, 0,
                       (const struct sockaddr *)&srv_addr, sizeof(srv_addr));
        } else if (have_cli) {
          (void)sendto(p->sock_cli_side, p->ring[i].data, p->ring[i].len, 0,
                       (const struct sockaddr *)&cli_addr, sizeof(cli_addr));
        }
        p->ring[i].active = false;
      } else if (p->ring[i].deliver_ns < next_due) {
        next_due = p->ring[i].deliver_ns;
      }
    }

    int timeout_ms = 1;
    if (next_due != UINT64_MAX) {
      uint64_t wait_ns = next_due > now ? next_due - now : 0ULL;
      timeout_ms = wait_ns >= 1000000ULL ? 1 : 0;
    }

    struct pollfd pfds[2] = {
        {.fd = p->sock_cli_side, .events = POLLIN},
        {.fd = p->sock_srv_side, .events = POLLIN},
    };
    (void)poll(pfds, 2, timeout_ms);
    now = bench_mono_ns();
    bool apply_loss =
        atomic_load_explicit(&p->warmup_done, memory_order_relaxed);

    if (pfds[0].revents & POLLIN) {
      for (unsigned b = 0; b < 64U; b++) {
        uint8_t buf[2048];
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(p->sock_cli_side, buf, sizeof(buf), 0,
                             (struct sockaddr *)&from, &flen);
        if (n <= 0)
          break;
        cli_addr = from;
        have_cli = true;
        /* impair forward C->S media path after handshake warmup */
        if (apply_loss && p->loss_ppm > 0U &&
            xorshift_ppm(&p->rng_state) < p->loss_ppm) {
          continue;
        }
        for (size_t s = 0; s < PROXY_RING_CAP; s++) {
          if (!p->ring[s].active) {
            p->ring[s].active = true;
            p->ring[s].to_server = true;
            p->ring[s].deliver_ns = now + p->owd_ns;
            p->ring[s].len = (size_t)n;
            memcpy(p->ring[s].data, buf, (size_t)n);
            break;
          }
        }
      }
    }
    if (pfds[1].revents & POLLIN) {
      for (unsigned b = 0; b < 64U; b++) {
        uint8_t buf[2048];
        ssize_t n = recvfrom(p->sock_srv_side, buf, sizeof(buf), 0, NULL, NULL);
        if (n <= 0)
          break;
        for (size_t s = 0; s < PROXY_RING_CAP; s++) {
          if (!p->ring[s].active) {
            p->ring[s].active = true;
            p->ring[s].to_server = false;
            p->ring[s].deliver_ns = now + p->owd_ns;
            p->ring[s].len = (size_t)n;
            memcpy(p->ring[s].data, buf, (size_t)n);
            break;
          }
        }
      }
    }
  }
  return NULL;
}

static void proxy_start(udp_impair_proxy_t *p, uint16_t proxy_port,
                        uint16_t srv_port, uint64_t rtt_ms, uint32_t loss_ppm,
                        uint64_t seed) {
  memset(p, 0, sizeof(*p));
  p->proxy_port = proxy_port;
  p->srv_port = srv_port;
  p->owd_ns = (rtt_ms * 1000000ULL) / 2ULL;
  p->loss_ppm = loss_ppm;
  p->rng_state = seed ? seed : 0x9e3779b97f4a7c15ULL;
  atomic_init(&p->warmup_done, false);
  atomic_init(&p->stop, false);

  p->sock_cli_side = socket(AF_INET, SOCK_DGRAM, 0);
  p->sock_srv_side = socket(AF_INET, SOCK_DGRAM, 0);
  assert(p->sock_cli_side >= 0 && p->sock_srv_side >= 0);
  int buf = 4 * 1024 * 1024;
  (void)setsockopt(p->sock_cli_side, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  (void)setsockopt(p->sock_cli_side, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
  (void)setsockopt(p->sock_srv_side, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  (void)setsockopt(p->sock_srv_side, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(proxy_port);
  (void)inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  assert(bind(p->sock_cli_side, (const struct sockaddr *)&addr, sizeof(addr)) ==
         0);

  addr.sin_port = 0;
  assert(bind(p->sock_srv_side, (const struct sockaddr *)&addr, sizeof(addr)) ==
         0);

  assert(qlinq_vpn_os_set_nonblocking(p->sock_cli_side));
  assert(qlinq_vpn_os_set_nonblocking(p->sock_srv_side));
  assert(pthread_create(&p->thread, NULL, proxy_worker, p) == 0);
}

static void proxy_stop(udp_impair_proxy_t *p) {
  atomic_store_explicit(&p->stop, true, memory_order_relaxed);
  (void)pthread_join(p->thread, NULL);
  close(p->sock_cli_side);
  close(p->sock_srv_side);
}

static uint16_t ipv4_csum(const uint8_t *hdr) {
  uint32_t s = 0;
  for (size_t i = 0; i < 20U; i += 2U)
    s += (uint32_t)((hdr[i] << 8) | hdr[i + 1U]);
  while (s >> 16)
    s = (s & 0xffffU) + (s >> 16);
  return (uint16_t)((~s) & 0xffffU);
}

static void build_rtp_ipv4_pkt(uint8_t *pkt, size_t ip_len, uint16_t rtp_seq,
                               uint32_t rtp_ts, bool marker, uint32_t frame_idx,
                               uint16_t pkt_idx, uint16_t frame_pkts,
                               uint64_t capture_ns) {
  memset(pkt, 0x42, ip_len);
  memset(pkt, 0, 28U);
  pkt[0] = 0x45U;
  pkt[2] = (uint8_t)(ip_len >> 8);
  pkt[3] = (uint8_t)(ip_len & 0xffU);
  pkt[8] = 64U;
  pkt[9] = 17U;
  pkt[12] = 192U;
  pkt[13] = 168U;
  pkt[14] = 192U;
  pkt[15] = 1U;
  pkt[16] = 192U;
  pkt[17] = 168U;
  pkt[18] = 192U;
  pkt[19] = 254U;
  uint16_t csum = ipv4_csum(pkt);
  pkt[10] = (uint8_t)(csum >> 8);
  pkt[11] = (uint8_t)(csum & 0xffU);

  uint16_t udp_len = (uint16_t)(ip_len - 20U);
  uint16_t sport = 49152U;
  uint16_t dport = frame_idx >= MAX_FRAMES ? 9000U : 54321U;
  pkt[20] = (uint8_t)(sport >> 8);
  pkt[21] = (uint8_t)(sport & 0xffU);
  pkt[22] = (uint8_t)(dport >> 8);
  pkt[23] = (uint8_t)(dport & 0xffU);
  pkt[24] = (uint8_t)(udp_len >> 8);
  pkt[25] = (uint8_t)(udp_len & 0xffU);

  if (frame_idx >= MAX_FRAMES) {
    /* non-RTP warmup payload so auto-detector starts cold at frame 0 */
    pkt[28] = 0x42U;
    return;
  }

  /* 12-byte RTP header at offset 28 */
  uint8_t *rtp = pkt + 28U;
  rtp[0] = 0x80U;
  rtp[1] = (uint8_t)((marker ? 0x80U : 0x00U) | 96U);
  rtp[2] = (uint8_t)(rtp_seq >> 8);
  rtp[3] = (uint8_t)(rtp_seq & 0xffU);
  rtp[4] = (uint8_t)(rtp_ts >> 24);
  rtp[5] = (uint8_t)((rtp_ts >> 16) & 0xffU);
  rtp[6] = (uint8_t)((rtp_ts >> 8) & 0xffU);
  rtp[7] = (uint8_t)(rtp_ts & 0xffU);
  rtp[8] = 0x12U;
  rtp[9] = 0x34U;
  rtp[10] = 0x56U;
  rtp[11] = 0x78U;

  /* 16-byte frame playout metadata at offset 40 */
  memcpy(pkt + 40U, &frame_idx, sizeof(frame_idx));
  memcpy(pkt + 44U, &pkt_idx, sizeof(pkt_idx));
  memcpy(pkt + 46U, &frame_pkts, sizeof(frame_pkts));
  memcpy(pkt + 48U, &capture_ns, sizeof(capture_ns));
}

typedef struct {
  int tun_read_fd;
  uint64_t playout_budget_ns;
  atomic_bool stop;
  uint32_t expected_pkts[MAX_FRAMES];
  uint32_t seen_mask[MAX_FRAMES];
  uint64_t max_pkt_lat_ns[MAX_FRAMES];
  uint64_t rx_rtp_packets;
} rtp_receiver_t;

static void *rtp_rx_worker(void *arg) {
  rtp_receiver_t *rx = arg;
  struct pollfd pfd = {.fd = rx->tun_read_fd, .events = POLLIN};
  uint8_t buf[2048];
  while (!atomic_load_explicit(&rx->stop, memory_order_relaxed)) {
    if (poll(&pfd, 1, 5) <= 0 || !(pfd.revents & POLLIN))
      continue;
    while (1) {
      ssize_t n = qlinq_vpn_os_tun_read(rx->tun_read_fd, buf, sizeof(buf));
      if (n <= 0)
        break;
      uint64_t arrival_ns = bench_mono_ns();
      uint16_t sp = 0, dp = 0;
      if ((size_t)n < 56U || !qlinq_vpn_udp_ports(buf, (size_t)n, &sp, &dp) ||
          dp != 54321U)
        continue;
      uint32_t fidx = 0;
      uint16_t pidx = 0, fpkts = 0;
      uint64_t cap_ns = 0;
      memcpy(&fidx, buf + 40U, sizeof(fidx));
      memcpy(&pidx, buf + 44U, sizeof(pidx));
      memcpy(&fpkts, buf + 46U, sizeof(fpkts));
      memcpy(&cap_ns, buf + 48U, sizeof(cap_ns));
      if (fidx >= MAX_FRAMES || pidx >= MAX_PKTS_PER_FRAME || fpkts == 0U ||
          fpkts > MAX_PKTS_PER_FRAME)
        continue;
      uint32_t bit = 1U << pidx;
      if ((rx->seen_mask[fidx] & bit) != 0U)
        continue;
      rx->rx_rtp_packets++;
      rx->expected_pkts[fidx] = fpkts;
      rx->seen_mask[fidx] |= bit;
      uint64_t lat = arrival_ns > cap_ns ? arrival_ns - cap_ns : 0ULL;
      if (lat > rx->max_pkt_lat_ns[fidx])
        rx->max_pkt_lat_ns[fidx] = lat;
    }
  }
  return NULL;
}

/* coded arms use fixed-rate RS FEC with reactive NACK repair enabled and
 * automatic RTP flow detection; unlim vs 65ms vary only packet lifetime */
typedef enum {
  ARM_STOCK_AUTO = 0,
  ARM_RS_REACTIVE_UNLIMITED = 1,
  ARM_RS_REACTIVE_FINITE = 2
} bench_arm_t;

typedef struct {
  uint32_t offered_frames;
  uint32_t complete_frames;
  uint32_t on_time_frames;
  uint64_t inner_rtp_bytes;
  qlinq_vpn_stats_t tx_delta;
  qlinq_vpn_stats_t rx_delta;
} arm_result_t;

static arm_result_t run_rtp_arm(uint16_t base_port, bench_arm_t arm,
                                uint32_t offered_frames, size_t pkt_size,
                                uint64_t pace_gap_ns, uint32_t rtt_ms,
                                uint32_t loss_ppm, uint32_t playout_ms,
                                uint32_t init_extra_pct, uint32_t max_extra_pct,
                                uint64_t seed) {
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  assert(qlinq_vpn_genkey(key));

  udp_impair_proxy_t *proxy = calloc(1, sizeof(*proxy));
  assert(proxy != NULL);
  proxy_start(proxy, base_port, (uint16_t)(base_port + 1U), rtt_ms, loss_ppm,
              seed);

  int cli_sv[2], srv_sv[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, cli_sv) == 0);
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, srv_sv) == 0);
  int sbuf = 1024 * 1024;
  for (int i = 0; i < 2; i++) {
    (void)setsockopt(cli_sv[i], SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
    (void)setsockopt(cli_sv[i], SOL_SOCKET, SO_RCVBUF, &sbuf, sizeof(sbuf));
    (void)setsockopt(srv_sv[i], SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
    (void)setsockopt(srv_sv[i], SOL_SOCKET, SO_RCVBUF, &sbuf, sizeof(sbuf));
  }
  assert(qlinq_vpn_os_set_nonblocking(srv_sv[0]));

  char err[256] = {0};
  qlinq_vpn_config_t srv_cfg;
  qlinq_vpn_config_init(&srv_cfg, QLINQ_VPN_ROLE_SERVER);
  memcpy(srv_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(srv_cfg.bind_ip, sizeof(srv_cfg.bind_ip), "127.0.0.1");
  srv_cfg.port = (uint16_t)(base_port + 1U);
  srv_cfg.mtu = 1460U;
  srv_cfg.mode = QLINQ_VPN_MODE_AUTO;
  srv_cfg.multipath = false;
  srv_cfg.configure_os_network = false;
  srv_cfg.borrowed_tun_fd = srv_sv[1];
  srv_cfg.close_borrowed_tun = true;
  if (arm != ARM_STOCK_AUTO) {
    srv_cfg.auto_media_lane = true;
    srv_cfg.media_max_initial_extra_pct = init_extra_pct;
    srv_cfg.media_max_extra_pct = max_extra_pct;
  }

  qlinq_vpn_session_t *srv =
      qlinq_vpn_session_start(&srv_cfg, err, sizeof(err));
  assert(srv != NULL);
  assert(qlinq_vpn_session_wait_connected(srv, 5000, err, sizeof(err)));

  qlinq_vpn_config_t cli_cfg;
  qlinq_vpn_config_init(&cli_cfg, QLINQ_VPN_ROLE_CLIENT);
  memcpy(cli_cfg.key, key, QLINQ_VPN_KEY_BYTES);
  snprintf(cli_cfg.server_host, sizeof(cli_cfg.server_host), "127.0.0.1");
  cli_cfg.port = base_port;
  cli_cfg.mtu = 1460U;
  cli_cfg.mode = QLINQ_VPN_MODE_AUTO;
  cli_cfg.multipath = false;
  cli_cfg.configure_os_network = false;
  cli_cfg.fwmark = 0;
  cli_cfg.borrowed_tun_fd = cli_sv[1];
  cli_cfg.close_borrowed_tun = true;
  if (arm != ARM_STOCK_AUTO) {
    cli_cfg.auto_media_lane = true;
    cli_cfg.media_max_initial_extra_pct = init_extra_pct;
    cli_cfg.media_max_extra_pct = max_extra_pct;
    cli_cfg.media_video_budget_ms = arm == ARM_RS_REACTIVE_FINITE
                                        ? playout_ms
                                        : QLINQ_VPN_MEDIA_BUDGET_UNLIMITED;
  }

  qlinq_vpn_session_t *cli =
      qlinq_vpn_session_start(&cli_cfg, err, sizeof(err));
  assert(cli != NULL);
  assert(qlinq_vpn_session_wait_connected(cli, 5000, err, sizeof(err)));

  rtp_receiver_t *rx = calloc(1, sizeof(*rx));
  assert(rx != NULL);
  rx->tun_read_fd = srv_sv[0];
  rx->playout_budget_ns = (uint64_t)playout_ms * 1000000ULL;
  atomic_init(&rx->stop, false);
  pthread_t rx_th;
  assert(pthread_create(&rx_th, NULL, rtp_rx_worker, rx) == 0);

  /* send 8 loss-free warmup packets so RTT/OWD/DPLPMTUD estimators converge */
  uint8_t warm_pkt[1500];
  for (uint16_t w = 0; w < 8U; w++) {
    build_rtp_ipv4_pkt(warm_pkt, pkt_size, w, 1000U, true, MAX_FRAMES + 1U, 0U,
                       1U, bench_mono_ns());
    assert(qlinq_vpn_os_tun_write(cli_sv[0], warm_pkt, pkt_size) ==
           (ssize_t)pkt_size);
    sleep_until_ns(bench_mono_ns() + 10000000ULL);
  }
  sleep_until_ns(bench_mono_ns() + 300000000ULL);

  qlinq_vpn_stats_t tx0 = {0}, rx0 = {0};
  qlinq_vpn_session_get_stats(cli, &tx0);
  qlinq_vpn_session_get_stats(srv, &rx0);
  if (arm != ARM_STOCK_AUTO)
    assert(tx0.media_flows_detected == 0U);
  atomic_store_explicit(&proxy->warmup_done, true, memory_order_relaxed);

  /* replay deterministic 30 fps GOP=30 RTP sequence (12-pkt I-frame, 4-pkt P)
   */
  const uint64_t frame_interval_ns = 33333333ULL;
  uint64_t stream_t0 = bench_mono_ns();
  uint16_t rtp_seq = 100U;
  uint64_t inner_bytes = 0ULL;

  for (uint32_t f = 0; f < offered_frames; f++) {
    uint64_t frame_cap_ns = stream_t0 + (uint64_t)f * frame_interval_ns;
    sleep_until_ns(frame_cap_ns);
    uint16_t fpkts = (f % 30U == 0U) ? 12U : 4U;
    rx->expected_pkts[f] = fpkts;
    uint32_t rtp_ts = 90000U + f * 3000U;
    for (uint16_t p = 0; p < fpkts; p++) {
      if (p > 0U && pace_gap_ns > 0ULL)
        sleep_until_ns(frame_cap_ns + (uint64_t)p * pace_gap_ns);
      uint8_t pkt[1500];
      build_rtp_ipv4_pkt(pkt, pkt_size, rtp_seq++, rtp_ts, p + 1U == fpkts, f,
                         p, fpkts, frame_cap_ns);
      assert(qlinq_vpn_os_tun_write(cli_sv[0], pkt, pkt_size) ==
             (ssize_t)pkt_size);
      inner_bytes += pkt_size;
    }
  }

  /* wait for tail playout and 250 ms periodic stats snapshot */
  sleep_until_ns(bench_mono_ns() + 450000000ULL);
  qlinq_vpn_stats_t tx1 = {0}, rx1 = {0};
  qlinq_vpn_session_get_stats(cli, &tx1);
  qlinq_vpn_session_get_stats(srv, &rx1);

  atomic_store_explicit(&rx->stop, true, memory_order_relaxed);
  (void)pthread_join(rx_th, NULL);

  close(cli_sv[0]);
  close(srv_sv[0]);
  qlinq_vpn_session_destroy(cli);
  qlinq_vpn_session_destroy(srv);
  proxy_stop(proxy);
  free(proxy);

  arm_result_t res;
  memset(&res, 0, sizeof(res));
  res.offered_frames = offered_frames;
  res.inner_rtp_bytes = inner_bytes;
  for (uint32_t f = 0; f < offered_frames; f++) {
    uint32_t full_mask = (1U << rx->expected_pkts[f]) - 1U;
    if (rx->seen_mask[f] == full_mask) {
      res.complete_frames++;
      if (rx->max_pkt_lat_ns[f] <= rx->playout_budget_ns)
        res.on_time_frames++;
    }
  }
  free(rx);

#define DELTA(field) res.tx_delta.field = tx1.field - tx0.field
  DELTA(udp_packets_sent);
  DELTA(udp_bytes_sent);
  DELTA(proactive_source_symbols_sent);
  DELTA(proactive_source_bytes_sent);
  DELTA(proactive_parity_symbols_sent);
  DELTA(proactive_parity_bytes_sent);
  DELTA(reactive_repair_bytes_sent);
  DELTA(publish_expired_before_wire);
  DELTA(repairs_suppressed_by_deadline);
  DELTA(tx_expired_before_publish);
  DELTA(media_flows_detected);
  DELTA(media_packets_promoted);
#undef DELTA
  if (arm != ARM_STOCK_AUTO)
    assert(res.tx_delta.media_flows_detected == 1U);
  res.rx_delta.fec_decoded = rx1.fec_decoded - rx0.fec_decoded;
  res.rx_delta.fec_recovered = rx1.fec_recovered - rx0.fec_recovered;
  res.rx_delta.records_expired_at_playout =
      rx1.records_expired_at_playout - rx0.records_expired_at_playout;
  res.rx_delta.nacks_suppressed_by_deadline =
      rx1.nacks_suppressed_by_deadline - rx0.nacks_suppressed_by_deadline;
  return res;
}

static const char *arm_label(bench_arm_t arm) {
  switch (arm) {
  case ARM_STOCK_AUTO:
    return "stock-auto";
  case ARM_RS_REACTIVE_UNLIMITED:
    return "rs-react-unlim";
  case ARM_RS_REACTIVE_FINITE:
    return "rs-react-65ms";
  default:
    return "?";
  }
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  uint32_t offered_frames = 120U;
  uint64_t pace_gap_ns = 0ULL;
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--quick") == 0) {
      offered_frames = 60U;
    } else if (strcmp(argv[i], "--paced") == 0) {
      pace_gap_ns = 800000ULL;
    } else {
      fprintf(stderr, "usage: %s [--quick] [--paced]\n", argv[0]);
      return 1;
    }
  }

  const uint32_t playout_ms = 65U;
  uint16_t port = 33000U;

  printf("=== CALIBRATION: 30 FPS RTP (1100B, 3%% LOSS, 65ms LIFETIME, "
         "PACE=%" PRIu64 "us) ===\n",
         (uint64_t)(pace_gap_ns / UINT64_C(1000)));
  printf("%-7s %-8s | %-10s %-8s %-10s %-10s %-10s %-8s\n", "RTT", "InitCap",
         "OnTime", "AvgBlkK", "SrcBytes", "ParBytes", "ReactBytes", "NackSup");
  const uint32_t rtts[2] = {25U, 50U};
  const uint32_t caps[3] = {15U, 25U, 35U};
  for (size_t r = 0; r < 2U; r++) {
    for (size_t c = 0; c < 3U; c++) {
      arm_result_t ar =
          run_rtp_arm(port, ARM_RS_REACTIVE_FINITE, offered_frames, 1100U,
                      pace_gap_ns, rtts[r], 30000U, playout_ms, caps[c], 100U,
                      0x12345678ULL + r * 10U + c);
      port += 4U;
      double avg_k = ar.rx_delta.fec_recovered > 0
                         ? (double)ar.tx_delta.proactive_source_symbols_sent /
                               (double)ar.rx_delta.fec_recovered
                         : 0.0;
      printf("%2u ms   %2u%%      | %3u/%-3u    %5.2f    %9" PRIu64
             "  %9" PRIu64 "  %9" PRIu64 "  %7" PRIu64 "\n",
             rtts[r], caps[c], ar.on_time_frames, ar.offered_frames, avg_k,
             ar.tx_delta.proactive_source_bytes_sent,
             ar.tx_delta.proactive_parity_bytes_sent,
             ar.tx_delta.reactive_repair_bytes_sent,
             ar.rx_delta.nacks_suppressed_by_deadline);
    }
  }

  printf("\n=== 3-ARM RTP BENCHMARK (%u FRAMES @ 30 FPS, 65ms PLAYOUT, "
         "AUTO-DETECTED FIXED-RATE RS + REACTIVE, 25%% INIT / 100%% MAX) ===\n",
         offered_frames);
  printf("%-7s %-12s %-15s | %-15s %-8s %-10s %-9s %-9s %-8s %-7s\n", "PktSz",
         "Link", "Arm", "OnTime/Offered", "Complete", "OuterB/OnT", "ParBytes",
         "ReactB", "NackSup", "PromPkt");

  const size_t pkt_sizes[2] = {1100U, 1440U};
  const struct {
    const char *label;
    uint32_t rtt_ms;
    uint32_t loss_ppm;
  } links[3] = {
      {"25ms/0%loss", 25U, 0U},
      {"25ms/3%loss", 25U, 30000U},
      {"50ms/3%loss", 50U, 30000U},
  };

  for (size_t s = 0; s < 2U; s++) {
    for (size_t l = 0; l < 3U; l++) {
      for (int a = 0; a < 3; a++) {
        /* identical PRNG seed across all 3 arms for identical loss pattern */
        uint64_t seed = 0x55aa0000ULL + s * 100U + l * 10U;
        arm_result_t ar = run_rtp_arm(
            port, (bench_arm_t)a, offered_frames, pkt_sizes[s], pace_gap_ns,
            links[l].rtt_ms, links[l].loss_ppm, playout_ms, 25U, 100U, seed);
        port += 4U;
        double pct =
            100.0 * (double)ar.on_time_frames / (double)ar.offered_frames;
        uint64_t outer_per_ontime =
            ar.on_time_frames > 0
                ? ar.tx_delta.udp_bytes_sent / ar.on_time_frames
                : 0ULL;
        printf("%4zu B  %-12s %-15s | %3u/%-3u (%5.1f%%) %3u/%-3u  %9" PRIu64
               "  %8" PRIu64 "  %8" PRIu64 "  %7" PRIu64 "  %6" PRIu64 "\n",
               pkt_sizes[s], links[l].label, arm_label((bench_arm_t)a),
               ar.on_time_frames, ar.offered_frames, pct, ar.complete_frames,
               ar.offered_frames, outer_per_ontime,
               ar.tx_delta.proactive_parity_bytes_sent,
               ar.tx_delta.reactive_repair_bytes_sent,
               ar.rx_delta.nacks_suppressed_by_deadline,
               ar.tx_delta.media_packets_promoted);
      }
      printf("-----------------------------------------------------------------"
             "---------------------------------------\n");
    }
  }
  return 0;
}
