#include "qlinq_vpn.h"

#include "crypto.h"
#include "os.h"
#include "repair_policy.h"
#include "transport.h"
#include "transport_drive.h"
#include "transport_paths.h"
#include "transport_tracks.h"
#include "transport_udp.h"
#include "transport_wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <math.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define INJECT_RING_CAP 512U
#define TUN_TX_RING_CAP 256U
#define MAX_DISCOVERED_IFACES 32U
#define QLINQ_VPN_MAX_LANES 3U
#define QLINQ_VPN_PROBE_TRACK_NAME "qlinq-vpn/probe"
#define QLINQ_VPN_AUTO_PROBE_TRACK_NAME "qlinq-vpn/auto/probe"
#define QLINQ_VPN_AUTO_STREAM_TRACK_NAME "qlinq-vpn/auto/stream"
#define QLINQ_VPN_AUTO_DGRAM_TRACK_NAME "qlinq-vpn/auto/dgram"
#define QLINQ_VPN_AUTO_MEDIA_PROBE_TRACK_NAME "qlinq-vpn/auto-media/probe"
#define QLINQ_VPN_AUTO_MEDIA_STREAM_TRACK_NAME "qlinq-vpn/auto-media/stream"
#define QLINQ_VPN_AUTO_MEDIA_DGRAM_TRACK_NAME "qlinq-vpn/auto-media/dgram"
#define QLINQ_VPN_AUTO_MEDIA_TRACK_NAME "qlinq-vpn/auto-media/media"
#define QLINQ_VPN_DGRAM_PENDING_MAX_NS 5000000ULL
#define QLINQ_VPN_MEDIA_DEFAULT_AUDIO_MS 40U
#define QLINQ_VPN_MEDIA_DEFAULT_VIDEO_MS 65U
#define QLINQ_VPN_MEDIA_FLOW_SETS 16U
#define QLINQ_VPN_MEDIA_FLOW_WAYS 4U
#define QLINQ_VPN_RX_MEDIA_PEERS 16U
#define QLINQ_VPN_MEDIA_WARMUP_PKTS 5U
#define QLINQ_VPN_MEDIA_WARMUP_MAX_NS 2000000000ULL
#define QLINQ_VPN_MEDIA_IDLE_MAX_NS 10000000000ULL
#define QLINQ_VPN_MEDIA_PROTO_RTP 0U
#define QLINQ_VPN_MEDIA_PROTO_MMTP 1U
#define QLINQ_VPN_RX_PEER_RTP (1U << 0)
#define QLINQ_VPN_RX_PEER_MMTP (1U << 1)
#define QLINQ_VPN_MMTP_TYPE_MPU 0x00U
#define QLINQ_VPN_MMTP_TYPE_SIGNALING 0x02U
#define FQ_BUCKETS 64U
#define FQ_POOL_CAP 2048U
#define FQ_QUANTUM_BYTES 1500
#define FQ_CODEL_TARGET_NS 10000000ULL
#define FQ_CODEL_INTERVAL_NS 100000000ULL
#define QLINQ_VPN_APP_ERROR_CODE_REPLACED 0x104U
#define QLINQ_VPN_APP_ERROR_REPLACED                                           \
  QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(QLINQ_VPN_APP_ERROR_CODE_REPLACED)

typedef struct {
  uint8_t data[QLINQ_VPN_MAX_PACKET_SIZE];
  size_t len;
  uint64_t ts_ns;
  uint64_t expires_at_ns;
  uint8_t deadline_mode;
} qlinq_vpn_pkt_slot_t;

typedef struct {
  struct sockaddr_storage addr;
  uint32_t ifindex;
  char ifname[IFNAMSIZ];
} qlinq_vpn_discovered_iface_t;

typedef struct {
  uint64_t id;
  uint64_t incarnation;
  int fd;
  struct sockaddr_storage local;
  socklen_t local_len;
  uint32_t ifindex;
  bool egress_confined;
  transport_udp_gro_t *gro;
} qlinq_vpn_udp_slot_t;

struct qlinq_vpn_session {
  qlinq_vpn_config_t cfg;
  pthread_t thread;
  bool thread_started;
  pthread_mutex_t mu;
  pthread_cond_t cv;

  atomic_bool stop_flag;
  qlinq_vpn_state_t state;
  char last_error[256];
  char resolved_ip[128];
  bool resolved_ip_ready;
  char active_tun_name[IFNAMSIZ];
  bool active_tun_name_ready;
  uint16_t bound_port;

  int wake_fds[2];
  qlinq_vpn_pkt_slot_t inject_ring[INJECT_RING_CAP];
  size_t inject_head;
  size_t inject_tail;
  size_t inject_count;

  qlinq_vpn_stats_t stats;
};

static uint64_t mono_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t wall_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

void qlinq_vpn_config_init(qlinq_vpn_config_t *cfg, qlinq_vpn_role_t role) {
  if (!cfg)
    return;
  memset(cfg, 0, sizeof(*cfg));
  cfg->role = role;
  snprintf(cfg->bind_ip, sizeof(cfg->bind_ip), "auto");
  cfg->port = QLINQ_VPN_DEFAULT_PORT;
  snprintf(cfg->tun_name, sizeof(cfg->tun_name), "auto");
  snprintf(cfg->local_tun_ip, sizeof(cfg->local_tun_ip), "%s",
           role == QLINQ_VPN_ROLE_SERVER ? QLINQ_VPN_DEFAULT_SERVER_IP
                                         : QLINQ_VPN_DEFAULT_CLIENT_IP);
  snprintf(cfg->remote_tun_ip, sizeof(cfg->remote_tun_ip), "%s",
           role == QLINQ_VPN_ROLE_SERVER ? QLINQ_VPN_DEFAULT_CLIENT_IP
                                         : QLINQ_VPN_DEFAULT_SERVER_IP);
  (void)qlinq_vpn_derive_ipv6_from_ipv4(cfg->local_tun_ip, cfg->local_tun_ip6);
  (void)qlinq_vpn_derive_ipv6_from_ipv4(cfg->remote_tun_ip,
                                        cfg->remote_tun_ip6);
  snprintf(cfg->ext_if_or_gw, sizeof(cfg->ext_if_or_gw), "auto");
  cfg->mtu = QLINQ_VPN_DEFAULT_MTU;
  cfg->mode = QLINQ_VPN_MODE_RELIABLE;
  cfg->cc = QLINQ_VPN_CC_BBR;
  cfg->pq = QLINQ_VPN_PQ_CLASSICAL;
  cfg->multipath = true;
  cfg->configure_os_network = true;
  cfg->block_ipv6_leak = true;
  cfg->fwmark = QLINQ_VPN_DEFAULT_FWMARK;
  cfg->borrowed_tun_fd = -1;
}

const char *qlinq_vpn_mode_name(qlinq_vpn_mode_t mode) {
  switch (mode) {
  case QLINQ_VPN_MODE_FIXEDRATE:
    return "fixedrate";
  case QLINQ_VPN_MODE_DATAGRAM:
    return "datagram";
  case QLINQ_VPN_MODE_RATELESS:
    return "rateless";
  case QLINQ_VPN_MODE_RELIABLE:
    return "reliable";
  case QLINQ_VPN_MODE_AUTO:
    return "auto";
  default:
    return "reliable";
  }
}

bool qlinq_vpn_mode_parse(const char *s, qlinq_vpn_mode_t *out) {
  if (!s || !out)
    return false;
  if (strcmp(s, "fixedrate") == 0) {
    *out = QLINQ_VPN_MODE_FIXEDRATE;
    return true;
  }
  if (strcmp(s, "datagram") == 0) {
    *out = QLINQ_VPN_MODE_DATAGRAM;
    return true;
  }
  if (strcmp(s, "rateless") == 0) {
    *out = QLINQ_VPN_MODE_RATELESS;
    return true;
  }
  if (strcmp(s, "reliable") == 0) {
    *out = QLINQ_VPN_MODE_RELIABLE;
    return true;
  }
  if (strcmp(s, "auto") == 0) {
    *out = QLINQ_VPN_MODE_AUTO;
    return true;
  }
  return false;
}

const char *qlinq_vpn_cc_name(qlinq_vpn_cc_t cc) {
  switch (cc) {
  case QLINQ_VPN_CC_BBR:
    return "bbr";
  case QLINQ_VPN_CC_CUBIC:
    return "cubic";
  case QLINQ_VPN_CC_RENO:
    return "reno";
  case QLINQ_VPN_CC_PICO:
    return "pico";
  default:
    return "bbr";
  }
}

bool qlinq_vpn_cc_parse(const char *s, qlinq_vpn_cc_t *out) {
  if (!s || !out)
    return false;
  if (strcmp(s, "bbr") == 0) {
    *out = QLINQ_VPN_CC_BBR;
    return true;
  }
  if (strcmp(s, "cubic") == 0) {
    *out = QLINQ_VPN_CC_CUBIC;
    return true;
  }
  if (strcmp(s, "reno") == 0) {
    *out = QLINQ_VPN_CC_RENO;
    return true;
  }
  if (strcmp(s, "pico") == 0) {
    *out = QLINQ_VPN_CC_PICO;
    return true;
  }
  return false;
}

const char *qlinq_vpn_pq_name(qlinq_vpn_pq_t pq) {
  switch (pq) {
  case QLINQ_VPN_PQ_CLASSICAL:
    return "classical";
  case QLINQ_VPN_PQ_PREFER_HYBRID:
    return "prefer-hybrid";
  case QLINQ_VPN_PQ_REQUIRE_HYBRID:
    return "require-hybrid";
  default:
    return "classical";
  }
}

const char *qlinq_vpn_path_state_name(qlinq_vpn_path_state_t st) {
  switch (st) {
  case QLINQ_VPN_PATH_DISCOVERED:
    return "discovered";
  case QLINQ_VPN_PATH_OPENING:
    return "opening";
  case QLINQ_VPN_PATH_VALIDATING:
    return "validating";
  case QLINQ_VPN_PATH_ACTIVE:
    return "active";
  case QLINQ_VPN_PATH_DRAINING:
    return "draining";
  case QLINQ_VPN_PATH_FAILED:
    return "failed";
  case QLINQ_VPN_PATH_NONE:
  default:
    return "none";
  }
}

static size_t json_append_escaped(char *buf, size_t cap, size_t off,
                                  const char *s) {
  if (off < cap)
    buf[off] = '"';
  off++;
  for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
    if (*p == '"' || *p == '\\') {
      if (off + 1 < cap) {
        buf[off] = '\\';
        buf[off + 1] = (char)*p;
      }
      off += 2;
    } else if (*p >= 0x20U) {
      if (off < cap)
        buf[off] = (char)*p;
      off++;
    }
  }
  if (off < cap)
    buf[off] = '"';
  off++;
  if (cap > 0)
    buf[off < cap ? off : cap - 1] = '\0';
  return off;
}

static size_t json_append_fmt(char *buf, size_t cap, size_t off,
                              const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(off < cap ? buf + off : NULL, off < cap ? cap - off : 0,
                    fmt, ap);
  va_end(ap);
  return n > 0 ? off + (size_t)n : off;
}

size_t qlinq_vpn_format_stats_json(const qlinq_vpn_stats_t *st, char *buf,
                                   size_t cap) {
  if (!buf)
    cap = 0;
  if (!st) {
    if (buf && cap > 0)
      buf[0] = '\0';
    return 0;
  }
  size_t off = 0;
  off = json_append_fmt(
      buf, cap, off,
      "{\"connected\":%s,\"tx_packets\":%llu,\"tx_bytes\":%llu,"
      "\"rx_packets\":%llu,\"rx_bytes\":%llu,\"dropped_packets\":%llu,"
      "\"tx_expired_before_publish\":%llu,\"tx_dgram_aged_drops\":%llu,"
      "\"tx_aqm_drops\":%llu,\"rx_expired_in_tun_ring\":%llu,"
      "\"fec_recovered\":%llu,\"fec_decoded\":%llu,\"fec_lost\":%llu,"
      "\"fec_pending_objects\":%llu,\"fec_oldest_pending_age_ms\":%llu,"
      "\"fec_assembly_ms_total\":%llu,\"fec_assembly_ms_max\":%llu,"
      "\"datagram_admission_waits\":%llu,"
      "\"datagram_admission_wait_max_ns\":%llu,"
      "\"publish_backpressure\":%llu,\"stream_egress_bytes\":%llu,"
      "\"stream_egress_blocked\":%llu,\"repair_requests_sent\":%llu,"
      "\"repair_requests_deferred\":%llu,\"repair_requests_received\":%llu,"
      "\"repair_queue_failures\":%llu,\"repair_cache_misses\":%llu,"
      "\"repair_build_failures\":%llu,\"recovery_cache_backpressure\":%llu,"
      "\"recovery_checkpoints_pending\":%llu,"
      "\"recovery_oldest_checkpoint_age_ms\":%llu,"
      "\"udp_packets_sent\":%llu,\"udp_bytes_sent\":%llu,"
      "\"udp_would_block\":%llu,\"udp_send_errors\":%llu,"
      "\"proactive_source_symbols_sent\":%llu,"
      "\"proactive_source_bytes_sent\":%llu,"
      "\"proactive_parity_symbols_sent\":%llu,"
      "\"proactive_parity_bytes_sent\":%llu,"
      "\"reactive_repair_bytes_sent\":%llu,"
      "\"publish_expired_before_wire\":%llu,"
      "\"records_expired_at_playout\":%llu,"
      "\"nacks_suppressed_by_deadline\":%llu,"
      "\"repairs_suppressed_by_deadline\":%llu,"
      "\"media_flows_detected\":%llu,\"media_packets_promoted\":%llu,"
      "\"reconnects\":%llu,\"rtt_ms\":%u,\"active_paths\":%u,"
      "\"multipath_negotiated\":%s,\"tls_hybrid\":%s,\"tls_group\":",
      st->connected ? "true" : "false", (unsigned long long)st->tx_packets,
      (unsigned long long)st->tx_bytes, (unsigned long long)st->rx_packets,
      (unsigned long long)st->rx_bytes, (unsigned long long)st->dropped_packets,
      (unsigned long long)st->tx_expired_before_publish,
      (unsigned long long)st->tx_dgram_aged_drops,
      (unsigned long long)st->tx_aqm_drops,
      (unsigned long long)st->rx_expired_in_tun_ring,
      (unsigned long long)st->fec_recovered,
      (unsigned long long)st->fec_decoded, (unsigned long long)st->fec_lost,
      (unsigned long long)st->fec_pending_objects,
      (unsigned long long)st->fec_oldest_pending_age_ms,
      (unsigned long long)st->fec_assembly_ms_total,
      (unsigned long long)st->fec_assembly_ms_max,
      (unsigned long long)st->datagram_admission_waits,
      (unsigned long long)st->datagram_admission_wait_max_ns,
      (unsigned long long)st->publish_backpressure,
      (unsigned long long)st->stream_egress_bytes,
      (unsigned long long)st->stream_egress_blocked,
      (unsigned long long)st->repair_requests_sent,
      (unsigned long long)st->repair_requests_deferred,
      (unsigned long long)st->repair_requests_received,
      (unsigned long long)st->repair_queue_failures,
      (unsigned long long)st->repair_cache_misses,
      (unsigned long long)st->repair_build_failures,
      (unsigned long long)st->recovery_cache_backpressure,
      (unsigned long long)st->recovery_checkpoints_pending,
      (unsigned long long)st->recovery_oldest_checkpoint_age_ms,
      (unsigned long long)st->udp_packets_sent,
      (unsigned long long)st->udp_bytes_sent,
      (unsigned long long)st->udp_would_block,
      (unsigned long long)st->udp_send_errors,
      (unsigned long long)st->proactive_source_symbols_sent,
      (unsigned long long)st->proactive_source_bytes_sent,
      (unsigned long long)st->proactive_parity_symbols_sent,
      (unsigned long long)st->proactive_parity_bytes_sent,
      (unsigned long long)st->reactive_repair_bytes_sent,
      (unsigned long long)st->publish_expired_before_wire,
      (unsigned long long)st->records_expired_at_playout,
      (unsigned long long)st->nacks_suppressed_by_deadline,
      (unsigned long long)st->repairs_suppressed_by_deadline,
      (unsigned long long)st->media_flows_detected,
      (unsigned long long)st->media_packets_promoted,
      (unsigned long long)st->reconnects, st->rtt_ms, st->active_paths,
      st->multipath_negotiated ? "true" : "false",
      st->tls_hybrid ? "true" : "false");
  off = json_append_escaped(buf, cap, off, st->tls_group);
  off = json_append_fmt(buf, cap, off, ",\"paths\":[");

  for (size_t i = 0; i < st->path_count && i < QLINQ_VPN_MAX_UPLINKS; i++) {
    const qlinq_vpn_path_stats_t *p = &st->paths[i];
    double rel_owd = isfinite(p->relative_one_way_delay_ms)
                         ? p->relative_one_way_delay_ms
                         : 0.0;
    double ewma_lat = isfinite(p->ewma_latency_ms) ? p->ewma_latency_ms : 0.0;
    if (i > 0)
      off = json_append_fmt(buf, cap, off, ",");
    off = json_append_fmt(buf, cap, off, "{\"interface\":");
    off = json_append_escaped(buf, cap, off, p->interface_name);
    off = json_append_fmt(buf, cap, off, ",\"address\":");
    off = json_append_escaped(buf, cap, off, p->local_address);
    off = json_append_fmt(buf, cap, off, ",\"state\":");
    off =
        json_append_escaped(buf, cap, off, qlinq_vpn_path_state_name(p->state));
    off = json_append_fmt(
        buf, cap, off,
        ",\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"packets_sent\":%llu,"
        "\"packets_acked\":%llu,\"packets_lost\":%llu,\"bytes_acked\":%llu,"
        "\"rtt_ms\":%u,\"cwnd_bytes\":%u,\"bytes_in_flight\":%u,"
        "\"relative_one_way_delay_ms\":%.3f,\"ewma_latency_ms\":%.3f,"
        "\"uplink_id\":%u,\"egress_confined\":%s}",
        (unsigned long long)p->tx_bytes, (unsigned long long)p->rx_bytes,
        (unsigned long long)p->packets_sent,
        (unsigned long long)p->packets_acked,
        (unsigned long long)p->packets_lost, (unsigned long long)p->bytes_acked,
        p->rtt_ms, p->cwnd_bytes, p->bytes_in_flight, rel_owd, ewma_lat,
        (unsigned)p->uplink_id, p->egress_confined ? "true" : "false");
  }
  off = json_append_fmt(buf, cap, off, "]}");
  return off;
}

bool qlinq_vpn_pq_parse(const char *s, qlinq_vpn_pq_t *out) {
  if (!s || !out)
    return false;
  if (strcmp(s, "classical") == 0) {
    *out = QLINQ_VPN_PQ_CLASSICAL;
    return true;
  }
  if (strcmp(s, "prefer-hybrid") == 0) {
    *out = QLINQ_VPN_PQ_PREFER_HYBRID;
    return true;
  }
  if (strcmp(s, "require-hybrid") == 0) {
    *out = QLINQ_VPN_PQ_REQUIRE_HYBRID;
    return true;
  }
  return false;
}

typedef struct {
  moq_track_id_t track;
  uint64_t next_seq;
  bool client_sub_ok;
  bool server_sub_ok;
} qlinq_vpn_lane_t;

typedef struct {
  uint16_t len;
  uint16_t next;
  uint8_t deadline_mode;
  uint8_t media_priority;
  bool media_keyframe;
  uint64_t ts_ns;
  uint64_t expires_at_ns;
  uint8_t data[QLINQ_VPN_MAX_PACKET_SIZE];
} qlinq_vpn_fq_node_t;

typedef struct {
  bool active;
  bool promoted;
  bool is_video;
  bool saw_ts_advance;
  bool saw_same_ts_burst;
  bool saw_bframe_pts;
  bool saw_marker_run;
  bool last_marker;
  uint8_t proto;
  uint8_t pt;
  uint8_t valid_streak;
  uint8_t bad_streak;
  uint16_t local_rtcp_port;
  uint16_t remote_rtcp_port;
  uint32_t last_seq;
  uint32_t last_counter;
  uint32_t init_ts;
  uint32_t last_ts;
  uint32_t ssrc;
  uint32_t tuple_hash;
  uint32_t bi_tuple_hash;
  uint32_t bi_even_tuple_hash;
  uint32_t bi_ip_hash;
  uint32_t max_payload_bytes;
  uint32_t max_pos_dts;
  uint64_t init_ns;
  uint64_t last_seen_ns;
} qlinq_vpn_media_flow_t;

typedef struct {
  bool active;
  uint8_t proto_mask;
  uint16_t local_rtcp_port;
  uint16_t remote_rtcp_port;
  uint32_t bi_tuple_hash;
  uint32_t bi_even_tuple_hash;
  uint32_t bi_ip_hash;
  uint64_t last_seen_ns;
} qlinq_vpn_rx_media_peer_t;

typedef struct {
  uint16_t head;
  uint16_t tail;
  uint16_t count;
  int32_t deficit;
  uint64_t first_above_ns;
  uint64_t drop_next_ns;
  uint32_t drop_count;
  bool dropping;
  uint8_t state;
  uint8_t next_active;
} qlinq_vpn_fq_bucket_t;

typedef struct {
  qlinq_vpn_fq_node_t *pool;
  uint16_t free_stack[FQ_POOL_CAP];
  uint16_t free_top;
  uint16_t total_queued;
  qlinq_vpn_fq_bucket_t buckets[FQ_BUCKETS];
  uint8_t new_head;
  uint8_t new_tail;
  uint8_t old_head;
  uint8_t old_tail;
} qlinq_vpn_fq_t;

/* runtime state owned exclusively by the session worker thread */
typedef struct {
  const qlinq_vpn_config_t *cfg;
  qlinq_vpn_session_t *session;
  volatile sig_atomic_t *ext_stop;
  qlinq_vpn_credentials_t creds;

  transport_t *transport;
  transport_conn_t *active_conn;
  transport_conn_t *authed_conns[TRANSPORT_DEFAULT_MAX_CONNECTIONS];
  uint8_t authed_sub_masks[TRANSPORT_DEFAULT_MAX_CONNECTIONS];
  qlinq_vpn_lane_t lanes[QLINQ_VPN_MAX_LANES];
  size_t lane_count;
  moq_track_id_t probe_track;
  size_t last_dgram_sym;
  bool peer_ready;
  bool client_auth_ok;
  bool fatal_failed;
  bool terminal_state_emitted;
  bool tun_failed;
  char fatal_reason[128];
  bool test_only;

  struct in_addr peer_v4;
  bool has_peer_v4;
  struct in6_addr peer_v6;
  bool has_peer_v6;

  qlinq_vpn_udp_slot_t sockets[TRANSPORT_MAX_PATHS];
  size_t socket_count;
  qlinq_vpn_discovered_iface_t discovered[MAX_DISCOVERED_IFACES];
  size_t discovered_count;
  int tun_fd;
  qlinq_vpn_fq_t fq;
  qlinq_vpn_pkt_slot_t tun_tx_ring[TUN_TX_RING_CAP];
  size_t tun_tx_head;
  size_t tun_tx_tail;
  size_t tun_tx_count;
  char tun_ifname[IFNAMSIZ];
  char default_ifname[IFNAMSIZ];
  char primary_ip[64];
  struct sockaddr_storage remote_addr;
  socklen_t remote_addr_len;
  bool is_loopback_peer;

  uint64_t tx_packets;
  uint64_t tx_bytes;
  uint64_t rx_packets;
  uint64_t rx_bytes;
  uint64_t dropped_packets;
  uint64_t tx_expired_before_publish;
  uint64_t tx_dgram_aged_drops;
  uint64_t tx_aqm_drops;
  uint64_t rx_expired_in_tun_ring;
  uint64_t media_flows_detected;
  uint64_t media_packets_promoted;
  qlinq_vpn_media_flow_t media_flows[QLINQ_VPN_MEDIA_FLOW_SETS]
                                    [QLINQ_VPN_MEDIA_FLOW_WAYS];
  qlinq_vpn_rx_media_peer_t rx_media_peers[QLINQ_VPN_RX_MEDIA_PEERS];
} qlinq_vpn_runtime_t;

static void emit_log(qlinq_vpn_runtime_t *rt, int level, const char *fmt, ...) {
  char msg[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);

  if (rt->cfg->log_cb) {
    rt->cfg->log_cb(level, msg, rt->cfg->log_user_data);
  } else if (level >= 1) {
    fprintf(stderr, "qlinq-vpn: %s\n", msg);
  }
}

static void sync_session_stats(qlinq_vpn_runtime_t *rt);

static void update_state(qlinq_vpn_runtime_t *rt, qlinq_vpn_state_t st,
                         const char *detail) {
  bool is_terminal =
      (st == QLINQ_VPN_STATE_STOPPED || st == QLINQ_VPN_STATE_FAILED);
  if (rt->terminal_state_emitted)
    return;
  if (is_terminal)
    rt->terminal_state_emitted = true;

  sync_session_stats(rt);
  if (rt->session) {
    pthread_mutex_lock(&rt->session->mu);
    rt->session->state = st;
    if (detail && *detail && st == QLINQ_VPN_STATE_FAILED)
      snprintf(rt->session->last_error, sizeof(rt->session->last_error), "%s",
               detail);
    pthread_cond_broadcast(&rt->session->cv);
    pthread_mutex_unlock(&rt->session->mu);
  }
  if (rt->cfg->state_cb)
    rt->cfg->state_cb(st, detail ? detail : "", rt->cfg->state_user_data);
}

static bool bind_socket_to_if(qlinq_vpn_runtime_t *rt, int fd, int family,
                              uint32_t ifindex, const char *ifname) {
  if (!ifindex && (!ifname || !*ifname))
    return true;
  char resolved[IFNAMSIZ] = {0};
  const char *dev = ifname;
  if ((!dev || !*dev) && ifindex && if_indextoname(ifindex, resolved))
    dev = resolved;
  if (rt->cfg->bind_iface) {
    if (!dev || !*dev ||
        rt->cfg->bind_iface(fd, dev, rt->cfg->bind_iface_user_data) != 0)
      return false;
#if defined(__linux__) && defined(SO_BINDTODEVICE)
    /* best-effort device bind on kernels permitting unprivileged callers */
    (void)setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev,
                     (socklen_t)strlen(dev) + 1U);
#endif
    return true;
  }
#if defined(__linux__) && defined(SO_BINDTODEVICE)
  (void)family;
  return dev && *dev &&
         setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev,
                    (socklen_t)strlen(dev) + 1U) == 0;
#elif defined(__APPLE__) && defined(IP_BOUND_IF)
  (void)dev;
  if (ifindex && family == AF_INET)
    return setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) ==
           0;
  if (ifindex && family == AF_INET6)
    return setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &ifindex,
                      sizeof(ifindex)) == 0;
  return false;
#else
  (void)fd;
  (void)family;
  (void)dev;
  return false;
#endif
}

static bool resolve_ifname_for_addr(const struct sockaddr *addr,
                                    char ifname_out[IFNAMSIZ]) {
  if (!addr || !ifname_out)
    return false;
  ifname_out[0] = '\0';
  if (transport_address_is_wildcard(addr))
    return false;
  struct ifaddrs *ifa = NULL;
  if (getifaddrs(&ifa) != 0 || !ifa)
    return false;
  bool found = false;
  for (const struct ifaddrs *it = ifa; it; it = it->ifa_next) {
    if (!it->ifa_addr || !it->ifa_name || (it->ifa_flags & IFF_UP) == 0 ||
        (it->ifa_flags & IFF_LOOPBACK) != 0)
      continue;
    if (transport_address_equal(it->ifa_addr, addr)) {
      snprintf(ifname_out, IFNAMSIZ, "%.*s", (int)(IFNAMSIZ - 1U),
               it->ifa_name);
      found = true;
      break;
    }
  }
  freeifaddrs(ifa);
  return found;
}

static bool host_open(void *ctx, transport_drive_path_t *path) {
  qlinq_vpn_runtime_t *rt = ctx;
  if (rt->socket_count >= TRANSPORT_MAX_PATHS)
    return false;

  int family = path->local.ss_family;
  int fd = socket(family, SOCK_DGRAM, 0);
  if (fd < 0)
    return false;

  int flags = fcntl(fd, F_GETFD, 0);
  if (flags >= 0)
    (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);

  if (family == AF_INET6) {
    int v6only = 1;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
  }

#if defined(__linux__) && defined(SO_MARK)
  if (!rt->test_only && rt->cfg->configure_os_network &&
      rt->cfg->role == QLINQ_VPN_ROLE_CLIENT) {
    uint32_t mark =
        rt->cfg->fwmark ? rt->cfg->fwmark : QLINQ_VPN_DEFAULT_FWMARK;
    if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) != 0) {
      emit_log(rt, 2, "cannot mark VPN socket for route bypass: %s",
               strerror(errno));
      close(fd);
      return false;
    }
  }
#endif

  /* protect outbound UDP socket from android VPN routing loop */
  if (rt->cfg->protect_fd) {
    if (rt->cfg->protect_fd(fd, rt->cfg->protect_user_data) != 0) {
      emit_log(rt, 2, "protect_fd failed for UDP socket %d", fd);
      close(fd);
      return false;
    }
  }

  int buf_sz = 16 * 1024 * 1024;
  if (
#if defined(__linux__) && defined(SO_SNDBUFFORCE)
      setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &buf_sz, sizeof(buf_sz)) != 0
#else
      1
#endif
  ) {
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
  }
  if (
#if defined(__linux__) && defined(SO_RCVBUFFORCE)
      setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &buf_sz, sizeof(buf_sz)) != 0
#else
      1
#endif
  ) {
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
  }
  if (family == AF_INET) {
#if defined(__linux__) && defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)
    int pmtu = IP_PMTUDISC_DO;
    (void)setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));
#elif defined(IP_DONTFRAG)
    int df = 1;
    (void)setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &df, sizeof(df));
#endif
  } else if (family == AF_INET6) {
#if defined(__linux__) && defined(IPV6_MTU_DISCOVER) &&                        \
    defined(IPV6_PMTUDISC_DO)
    int pmtu = IPV6_PMTUDISC_DO;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &pmtu, sizeof(pmtu));
#elif defined(IPV6_DONTFRAG)
    int df = 1;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &df, sizeof(df));
#endif
  }
  (void)transport_udp_enable_recv_ecn(fd, family);
  bool pktinfo_ok = transport_udp_enable_recv_pktinfo(fd, family);

  if (path->interface_index == 0 && path->interface_name[0])
    path->interface_index = if_nametoindex(path->interface_name);
  else if (path->interface_index != 0 && !path->interface_name[0]) {
    char ifn[IFNAMSIZ];
    if (if_indextoname(path->interface_index, ifn))
      snprintf(path->interface_name, sizeof(path->interface_name), "%s", ifn);
  }

  path->egress_confined = false;
  if (path->interface_index || path->interface_name[0]) {
    errno = 0;
    bool device_bound = bind_socket_to_if(rt, fd, family, path->interface_index,
                                          path->interface_name);
    int bind_err = device_bound ? 0 : (errno ? errno : ENODEV);
    bool pktinfo_confines = false;
#if defined(__linux__) && defined(IP_PKTINFO) && defined(IPV6_PKTINFO)
    pktinfo_confines =
        !device_bound && pktinfo_ok &&
        (bind_err == EPERM || bind_err == EACCES) &&
        path->interface_index != 0 &&
        !transport_address_is_wildcard((const struct sockaddr *)&path->local);
#else
    (void)pktinfo_ok;
    (void)bind_err;
#endif
    if (!device_bound && !pktinfo_confines) {
      emit_log(rt, 2, "cannot bind VPN path to interface %s",
               path->interface_name);
      close(fd);
      return false;
    }
    path->egress_confined = device_bound || pktinfo_confines;
  }

  if (bind(fd, (const struct sockaddr *)&path->local, path->local_len) != 0) {
    close(fd);
    return false;
  }

  socklen_t actual_len = sizeof(path->local);
  if (getsockname(fd, (struct sockaddr *)&path->local, &actual_len) == 0) {
    path->local_len = actual_len;
    if (rt->session && rt->socket_count == 0) {
      uint16_t p =
          family == AF_INET
              ? ntohs(((struct sockaddr_in *)&path->local)->sin_port)
              : ntohs(((struct sockaddr_in6 *)&path->local)->sin6_port);
      pthread_mutex_lock(&rt->session->mu);
      rt->session->bound_port = p;
      pthread_mutex_unlock(&rt->session->mu);
    }
  }

  if (!qlinq_vpn_os_set_nonblocking(fd)) {
    close(fd);
    return false;
  }
  /* tag the primary socket with its actual egress interface so named uplink
   * policies apply cleanly for both wildcard and explicit bind addresses */
  if (!path->interface_name[0] && !rt->is_loopback_peer) {
    if (transport_address_is_wildcard((const struct sockaddr *)&path->local)) {
      if (rt->default_ifname[0])
        snprintf(path->interface_name, sizeof(path->interface_name), "%s",
                 rt->default_ifname);
    } else {
      char resolved_if[IFNAMSIZ];
      if (resolve_ifname_for_addr((const struct sockaddr *)&path->local,
                                  resolved_if))
        snprintf(path->interface_name, sizeof(path->interface_name), "%s",
                 resolved_if);
    }
  }

  transport_udp_gro_t *gro = transport_udp_gro_create(fd);

  rt->sockets[rt->socket_count++] = (qlinq_vpn_udp_slot_t){
      .id = path->id,
      .incarnation = path->incarnation,
      .fd = fd,
      .local = path->local,
      .local_len = path->local_len,
      .ifindex = path->interface_index,
      .egress_confined = path->egress_confined,
      .gro = gro,
  };
  return true;
}

static void host_close(void *ctx, const transport_drive_path_t *path) {
  qlinq_vpn_runtime_t *rt = ctx;
  for (size_t i = 0; i < rt->socket_count; i++) {
    if (rt->sockets[i].id == path->id) {
      transport_udp_gro_destroy(rt->sockets[i].gro);
      close(rt->sockets[i].fd);
      memmove(&rt->sockets[i], &rt->sockets[i + 1],
              (rt->socket_count - i - 1) * sizeof(rt->sockets[0]));
      rt->socket_count--;
      return;
    }
  }
}

static bool host_writable(void *ctx, const transport_drive_path_t *path) {
  const qlinq_vpn_runtime_t *rt = ctx;
  for (size_t i = 0; i < rt->socket_count; i++) {
    if (rt->sockets[i].id == path->id) {
      struct pollfd pfd = {.fd = rt->sockets[i].fd, .events = POLLOUT};
      return poll(&pfd, 1, 0) != 0;
    }
  }
  return true;
}

static bool host_input_pending(void *ctx) {
  const qlinq_vpn_runtime_t *rt = ctx;
  for (size_t i = 0; i < rt->socket_count; i++) {
    if (rt->sockets[i].gro && transport_udp_gro_pending(rt->sockets[i].gro))
      return true;
  }
  return false;
}

static ssize_t host_send(void *ctx, const transport_drive_path_t *path,
                         const struct sockaddr *source,
                         const struct sockaddr *destination,
                         socklen_t destination_len, uint32_t interface_index,
                         uint8_t ecn, size_t max_gso_segments,
                         const struct iovec *datagrams, size_t count) {
  qlinq_vpn_runtime_t *rt = ctx;
  const qlinq_vpn_udp_slot_t *slot = NULL;
  for (size_t i = 0; i < rt->socket_count; i++) {
    if (rt->sockets[i].id == path->id) {
      slot = &rt->sockets[i];
      break;
    }
  }
  if (!slot) {
    errno = ENODEV;
    return -1;
  }
  if (slot->incarnation != path->incarnation) {
    errno = ESTALE;
    return -1;
  }
  if (path->restrict_egress && !slot->egress_confined) {
    errno = ENETUNREACH;
    return -1;
  }

  uint32_t effective_ifindex =
      interface_index ? interface_index : slot->ifindex;
  const struct sockaddr *effective_source =
      (source && source->sa_family != AF_UNSPEC)
          ? source
          : (const struct sockaddr *)&slot->local;

  if (slot->egress_confined && effective_ifindex != 0) {
    return transport_udp_send_batch_pktinfo(
        slot->fd, destination, destination_len, effective_source,
        effective_ifindex, datagrams, count, max_gso_segments, ecn);
  }
  if (transport_address_is_wildcard((const struct sockaddr *)&slot->local)) {
    struct sockaddr_storage wildcard_src;
    const struct sockaddr *pkt_src = source;
    if ((!pkt_src || pkt_src->sa_family == AF_UNSPEC) && interface_index != 0 &&
        destination) {
      memset(&wildcard_src, 0, sizeof(wildcard_src));
      wildcard_src.ss_family = destination->sa_family;
      pkt_src = (const struct sockaddr *)&wildcard_src;
    }
    if (pkt_src && pkt_src->sa_family != AF_UNSPEC) {
      return transport_udp_send_batch_pktinfo(
          slot->fd, destination, destination_len, pkt_src, interface_index,
          datagrams, count, max_gso_segments, ecn);
    }
  }
  return transport_udp_send_batch_ecn(slot->fd, destination, destination_len,
                                      datagrams, count, max_gso_segments, ecn);
}

static uint64_t host_mono_ns(void *ctx) {
  (void)ctx;
  return mono_ns();
}

static uint64_t host_wall_ms(void *ctx) {
  (void)ctx;
  return wall_ms();
}

static void host_rand(void *buf, size_t sz) {
  /* abort if CSPRNG fails since callback cannot return an error */
  if (sz > INT_MAX || RAND_bytes(buf, (int)sz) != 1)
    abort();
}

static bool is_ascii_digit(char c) {
  return c >= '0' && c <= '9';
}

static bool has_prefix(const char *s, const char *pfx) {
  return strncmp(s, pfx, strlen(pfx)) == 0;
}

/* allow mobile and WWAN raw-IP cellular bearers that set IFF_POINTOPOINT */
static bool is_cellular_iface(const char *n) {
  return has_prefix(n, "pdp_ip") || has_prefix(n, "rmnet") ||
         has_prefix(n, "ccmni") || has_prefix(n, "wwan") ||
         has_prefix(n, "wwp") || has_prefix(n, "mbim") || has_prefix(n, "qmi");
}

static bool is_loopback_ifname(const char *n) {
  return strcmp(n, "lo") == 0 || has_prefix(n, "lo:") ||
         (has_prefix(n, "lo") && is_ascii_digit(n[2]));
}

/* default auto-discovery filter blocking tunnels, overlays, CLAT, and bridges
 */
static bool is_virtual_or_loop_iface(const char *n) {
  static const char *const prefixes[] = {
      /* TUN/TAP, VPNs, and L2/L3 SD-WAN overlays */
      "tun", "utun", "tap", "vtap", "macvtap", "ql", "wg", "ppp", "pptp",
      "l2tp", "tailscale", "zt", "nebula", "warp", "CloudflareWARP", "proton",
      "nordlynx", "mullvad",
      /* IPsec and kernel encapsulation tunnels */
      "xfrm", "ipsec", "vti", "vxlan", "geneve", "gretap", "erspan", "gre",
      "ip6gre", "ip6tnl", "ipip", "sit", "gif", "stf",
      /* android 464XLAT duplicate paths and non-WAN cellular control bearers */
      "clat", "v4-", "r_rmnet", "ims", "oem", "epdg", "dummy",
      /* apple non-WAN peer-to-peer and companion interfaces */
      "awdl", "llw", "anpi", "ipw", "bridge",
      /* container, kubernetes, and VM bridges */
      "docker", "br-", "veth", "virbr", "lxcbr", "lxdbr", "cni", "flannel",
      "cali", "cilium", "kube", "podman", "vmnet", "vboxnet", "ipvlan",
      "macvlan", "ifb"};

  for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
    if (has_prefix(n, prefixes[i]))
      return true;
  }
  if ((has_prefix(n, "ts") && is_ascii_digit(n[2])) ||
      (has_prefix(n, "ap") && is_ascii_digit(n[2])) ||
      (has_prefix(n, "enc") && is_ascii_digit(n[3])))
    return true;

  return false;
}

static bool ip_equals_text(int af, const void *addr_bytes,
                           const char *candidate) {
  if (!candidate || !*candidate)
    return false;
  if (af == AF_INET) {
    struct in_addr cand;
    return inet_pton(AF_INET, candidate, &cand) == 1 &&
           memcmp(addr_bytes, &cand, sizeof(cand)) == 0;
  }
  if (af == AF_INET6) {
    struct in6_addr cand6;
    return inet_pton(AF_INET6, candidate, &cand6) == 1 &&
           memcmp(addr_bytes, &cand6, sizeof(cand6)) == 0;
  }
  return false;
}

bool qlinq_vpn_iface_allowed(const qlinq_vpn_config_t *cfg,
                             const char *active_tun_name, const char *ifname,
                             const char *local_ip, unsigned int ifa_flags) {
  if (!ifname || !*ifname || !local_ip || !*local_ip)
    return false;
  if ((ifa_flags & IFF_UP) == 0 || (ifa_flags & IFF_LOOPBACK) != 0)
    return false;
  if ((ifa_flags & IFF_POINTOPOINT) != 0 && !is_cellular_iface(ifname))
    return false;
  if (is_loopback_ifname(ifname))
    return false;

  /* unconditionally reject our own TUN interface by runtime or configured name
   */
  if (active_tun_name && active_tun_name[0] &&
      strcmp(ifname, active_tun_name) == 0)
    return false;
  if (cfg && cfg->tun_name[0] && strcmp(cfg->tun_name, "auto") != 0 &&
      strcmp(ifname, cfg->tun_name) == 0)
    return false;

  /* validate source address and guard against self-tunnel IP loops */
  struct in_addr v4;
  struct in6_addr v6;
  if (inet_pton(AF_INET, local_ip, &v4) == 1) {
    uint32_t h = ntohl(v4.s_addr);
    if (h == 0 || (h >> 24) == 127U || (h & 0xffff0000U) == 0xa9fe0000U ||
        (h & 0xf0000000U) == 0xe0000000U)
      return false;
    if (cfg && ip_equals_text(AF_INET, &v4, cfg->local_tun_ip))
      return false;
  } else if (inet_pton(AF_INET6, local_ip, &v6) == 1) {
    if (IN6_IS_ADDR_UNSPECIFIED(&v6) || IN6_IS_ADDR_LOOPBACK(&v6) ||
        IN6_IS_ADDR_LINKLOCAL(&v6) || IN6_IS_ADDR_MULTICAST(&v6))
      return false;
    /* reject RFC 6052 64:ff9b::/96 inner tunnel addresses on outer sockets */
    static const uint8_t nat64_pfx[12] = {0x00, 0x64, 0xff, 0x9b, 0, 0,
                                          0,    0,    0,    0,    0, 0};
    if (memcmp(v6.s6_addr, nat64_pfx, sizeof(nat64_pfx)) == 0)
      return false;
    if (cfg && ip_equals_text(AF_INET6, &v6, cfg->local_tun_ip6))
      return false;
  } else {
    return false;
  }

  if (cfg && cfg->uplink_count > 0) {
    for (size_t i = 0; i < cfg->uplink_count && i < QLINQ_VPN_MAX_UPLINKS;
         i++) {
      if (strcmp(cfg->uplinks[i], ifname) == 0)
        return true;
    }
    return false;
  }

  return !is_virtual_or_loop_iface(ifname);
}

static pthread_mutex_t g_test_ifaces_mu = PTHREAD_MUTEX_INITIALIZER;
static qlinq_vpn_test_iface_t g_test_ifaces[MAX_DISCOVERED_IFACES];
static size_t g_test_ifaces_count;
static bool g_test_ifaces_enabled;

void qlinq_vpn_test_set_ifaces(const qlinq_vpn_test_iface_t *ifaces,
                               size_t count, bool enabled) {
  pthread_mutex_lock(&g_test_ifaces_mu);
  g_test_ifaces_enabled = enabled;
  g_test_ifaces_count =
      (ifaces && enabled)
          ? (count < MAX_DISCOVERED_IFACES ? count : MAX_DISCOVERED_IFACES)
          : 0;
  if (g_test_ifaces_count > 0) {
    memcpy(g_test_ifaces, ifaces,
           g_test_ifaces_count * sizeof(g_test_ifaces[0]));
  }
  pthread_mutex_unlock(&g_test_ifaces_mu);
}

static bool iface_filter_cb(void *user_data,
                            const qlinq_interface_info_t *iface) {
  qlinq_vpn_runtime_t *rt = user_data;
  if (!rt || !iface)
    return false;
  pthread_mutex_lock(&g_test_ifaces_mu);
  bool test_enabled = g_test_ifaces_enabled;
  pthread_mutex_unlock(&g_test_ifaces_mu);
  if (test_enabled)
    return true;
  return qlinq_vpn_iface_allowed(rt->cfg, rt->tun_ifname, iface->interface_name,
                                 iface->local_address, IFF_UP);
}

static bool discovered_same(const qlinq_vpn_discovered_iface_t *a,
                            const qlinq_vpn_discovered_iface_t *b) {
  return a->ifindex == b->ifindex && strcmp(a->ifname, b->ifname) == 0 &&
         transport_address_equal((const struct sockaddr *)&a->addr,
                                 (const struct sockaddr *)&b->addr);
}

static bool discovered_contains(const qlinq_vpn_discovered_iface_t *list,
                                size_t count,
                                const qlinq_vpn_discovered_iface_t *needle) {
  for (size_t i = 0; i < count; i++) {
    if (discovered_same(&list[i], needle))
      return true;
  }
  return false;
}

static bool discovered_contains_addr(const qlinq_vpn_discovered_iface_t *list,
                                     size_t count,
                                     const struct sockaddr *addr) {
  for (size_t i = 0; i < count; i++) {
    if (transport_address_equal((const struct sockaddr *)&list[i].addr, addr))
      return true;
  }
  return false;
}

static bool
discovered_contains_ifname_family(const qlinq_vpn_discovered_iface_t *list,
                                  size_t count, const char *ifname,
                                  sa_family_t family) {
  for (size_t i = 0; i < count; i++) {
    if (list[i].addr.ss_family == family && strcmp(list[i].ifname, ifname) == 0)
      return true;
  }
  return false;
}

static bool is_wildcard_bind_spec(const char *s) {
  if (!s || !*s || strcmp(s, "auto") == 0)
    return true;
  struct in_addr v4;
  if (inet_pton(AF_INET, s, &v4) == 1)
    return v4.s_addr == htonl(INADDR_ANY);
  struct in6_addr v6;
  if (inet_pton(AF_INET6, s, &v6) == 1)
    return IN6_IS_ADDR_UNSPECIFIED(&v6) != 0;
  return false;
}

/* query kernel FIB for the wildcard socket's live source IP and interface */
static bool probe_primary_egress(qlinq_vpn_runtime_t *rt,
                                 const struct ifaddrs *ifa,
                                 struct sockaddr_storage *addr_out,
                                 char ifname_out[IFNAMSIZ]) {
  if (ifname_out)
    ifname_out[0] = '\0';
  if (!rt || rt->cfg->role != QLINQ_VPN_ROLE_CLIENT || rt->is_loopback_peer ||
      rt->remote_addr_len == 0 || !is_wildcard_bind_spec(rt->cfg->bind_ip))
    return false;

  int fd = socket(rt->remote_addr.ss_family, SOCK_DGRAM, 0);
  if (fd < 0)
    return false;

  int flags = fcntl(fd, F_GETFD, 0);
  if (flags >= 0)
    (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);

#if defined(__linux__) && defined(SO_MARK)
  if (!rt->test_only && rt->cfg->configure_os_network) {
    uint32_t mark =
        rt->cfg->fwmark ? rt->cfg->fwmark : QLINQ_VPN_DEFAULT_FWMARK;
    if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) != 0) {
      close(fd);
      return false;
    }
  }
#endif
  if (rt->cfg->protect_fd &&
      rt->cfg->protect_fd(fd, rt->cfg->protect_user_data) != 0) {
    close(fd);
    return false;
  }

  struct sockaddr_storage local;
  memset(&local, 0, sizeof(local));
  socklen_t local_len = sizeof(local);
  bool ok = connect(fd, (const struct sockaddr *)&rt->remote_addr,
                    rt->remote_addr_len) == 0 &&
            getsockname(fd, (struct sockaddr *)&local, &local_len) == 0;
  close(fd);
  if (!ok)
    return false;

  if (local.ss_family == AF_INET)
    ((struct sockaddr_in *)&local)->sin_port = 0;
  else if (local.ss_family == AF_INET6)
    ((struct sockaddr_in6 *)&local)->sin6_port = 0;
  else
    return false;

  if (transport_address_is_wildcard((const struct sockaddr *)&local))
    return false;

  char ip_str[64];
  if (getnameinfo((const struct sockaddr *)&local, local_len, ip_str,
                  sizeof(ip_str), NULL, 0, NI_NUMERICHOST) != 0)
    return false;

  /* ignore tunnel self-loop addresses if caller omitted server route */
  const void *raw =
      local.ss_family == AF_INET
          ? (const void *)&((const struct sockaddr_in *)&local)->sin_addr
          : (const void *)&((const struct sockaddr_in6 *)&local)->sin6_addr;
  if (ip_equals_text(local.ss_family, raw,
                     local.ss_family == AF_INET ? rt->cfg->local_tun_ip
                                                : rt->cfg->local_tun_ip6))
    return false;

  for (const struct ifaddrs *it = ifa; it; it = it->ifa_next) {
    if (!it->ifa_addr || !it->ifa_name || (it->ifa_flags & IFF_UP) == 0 ||
        (it->ifa_flags & IFF_LOOPBACK) != 0 || is_loopback_ifname(it->ifa_name))
      continue;
    if (rt->tun_ifname[0] && strcmp(it->ifa_name, rt->tun_ifname) == 0)
      return false;
    if (rt->cfg->tun_name[0] && strcmp(rt->cfg->tun_name, "auto") != 0 &&
        strcmp(it->ifa_name, rt->cfg->tun_name) == 0)
      return false;
    if (transport_address_equal(it->ifa_addr,
                                (const struct sockaddr *)&local)) {
      snprintf(rt->default_ifname, sizeof(rt->default_ifname), "%.*s",
               (int)(sizeof(rt->default_ifname) - 1U), it->ifa_name);
      snprintf(rt->primary_ip, sizeof(rt->primary_ip), "%s", ip_str);
      if (ifname_out) {
        snprintf(ifname_out, IFNAMSIZ, "%.*s", (int)(IFNAMSIZ - 1U),
                 it->ifa_name);
      }
      if (addr_out)
        *addr_out = local;
      return true;
    }
  }
  return false;
}

static void sync_primary_socket_ifname(qlinq_vpn_runtime_t *rt,
                                       const char *prev_ifname) {
  if (rt->transport && rt->socket_count > 0 && rt->default_ifname[0] &&
      strcmp(prev_ifname, rt->default_ifname) != 0 &&
      is_wildcard_bind_spec(rt->cfg->bind_ip)) {
    qlinq_uplink_policy_t sp = {0};
    const qlinq_uplink_policy_t *sp_ptr = NULL;
    if (!rt->cfg->multipath && rt->cfg->uplink_count > 0) {
      for (size_t i = 0; i < rt->cfg->uplink_count; i++) {
        if (strcmp(rt->cfg->uplinks[i], rt->default_ifname) == 0) {
          sp.priority = rt->cfg->uplink_priorities[i];
          sp.max_bytes_per_second = rt->cfg->uplink_max_bytes_per_sec[i];
          break;
        }
      }
      sp_ptr = &sp;
    }
    (void)transport_drive_update_path_interface(
        rt->transport, rt->sockets[0].id, rt->default_ifname, sp_ptr);
  }
}

static void refresh_primary_egress_label(qlinq_vpn_runtime_t *rt) {
  char prev_ifname[IFNAMSIZ];
  snprintf(prev_ifname, sizeof(prev_ifname), "%s", rt->default_ifname);
  struct ifaddrs *ifa = NULL;
  if (getifaddrs(&ifa) != 0 || !ifa)
    return;
  (void)probe_primary_egress(rt, ifa, NULL, NULL);
  freeifaddrs(ifa);
  sync_primary_socket_ifname(rt, prev_ifname);
}

/* diff successive interface scans and retire vanished paths before additions */
static void discover_multipath_interfaces(qlinq_vpn_runtime_t *rt) {
  if (!rt->cfg->multipath || !rt->transport)
    return;

  qlinq_vpn_discovered_iface_t curr[MAX_DISCOVERED_IFACES];
  size_t curr_count = 0;

  pthread_mutex_lock(&g_test_ifaces_mu);
  bool use_synthetic = g_test_ifaces_enabled;
  if (use_synthetic) {
    curr_count = g_test_ifaces_count;
    for (size_t i = 0; i < curr_count; i++) {
      curr[i].addr = g_test_ifaces[i].addr;
      curr[i].ifindex = g_test_ifaces[i].ifindex;
      snprintf(curr[i].ifname, sizeof(curr[i].ifname), "%s",
               g_test_ifaces[i].ifname);
    }
  }
  pthread_mutex_unlock(&g_test_ifaces_mu);

  if (!use_synthetic) {
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0 || !ifa)
      return;

    char prev_ifname[IFNAMSIZ];
    snprintf(prev_ifname, sizeof(prev_ifname), "%s", rt->default_ifname);
    struct sockaddr_storage primary_addr;
    memset(&primary_addr, 0, sizeof(primary_addr));
    char primary_ifname[IFNAMSIZ];
    bool has_primary =
        probe_primary_egress(rt, ifa, &primary_addr, primary_ifname);
    sync_primary_socket_ifname(rt, prev_ifname);

    for (struct ifaddrs *it = ifa; it && curr_count < MAX_DISCOVERED_IFACES;
         it = it->ifa_next) {
      if (!it->ifa_addr || !it->ifa_name)
        continue;

      int fam = it->ifa_addr->sa_family;
      if (fam != AF_INET && fam != AF_INET6)
        continue;

      /* skip the interface already carried by the wildcard primary path */
      if (has_primary && fam == primary_addr.ss_family &&
          ((primary_ifname[0] && strcmp(it->ifa_name, primary_ifname) == 0) ||
           transport_address_equal(it->ifa_addr,
                                   (const struct sockaddr *)&primary_addr)))
        continue;
      if (discovered_contains_ifname_family(curr, curr_count, it->ifa_name,
                                            (sa_family_t)fam))
        continue;

      char ip_str[64];
      socklen_t alen = fam == AF_INET ? (socklen_t)sizeof(struct sockaddr_in)
                                      : (socklen_t)sizeof(struct sockaddr_in6);
      if (getnameinfo(it->ifa_addr, alen, ip_str, sizeof(ip_str), NULL, 0,
                      NI_NUMERICHOST) != 0)
        continue;

      if (!qlinq_vpn_iface_allowed(rt->cfg, rt->tun_ifname, it->ifa_name,
                                   ip_str, it->ifa_flags))
        continue;

      qlinq_vpn_discovered_iface_t entry;
      memset(&entry, 0, sizeof(entry));
      memcpy(&entry.addr, it->ifa_addr, alen);
      if (fam == AF_INET)
        ((struct sockaddr_in *)&entry.addr)->sin_port = 0;
      else
        ((struct sockaddr_in6 *)&entry.addr)->sin6_port = 0;
      entry.ifindex = if_nametoindex(it->ifa_name);
      snprintf(entry.ifname, sizeof(entry.ifname), "%.*s",
               (int)(sizeof(entry.ifname) - 1U), it->ifa_name);
      if (!discovered_contains(curr, curr_count, &entry))
        curr[curr_count++] = entry;
    }
    freeifaddrs(ifa);
  }

  for (size_t i = 0; i < rt->discovered_count; i++) {
    if (!discovered_contains(curr, curr_count, &rt->discovered[i])) {
      (void)transport_drive_interface(
          rt->transport, false, &rt->discovered[i].addr,
          rt->discovered[i].ifindex, rt->discovered[i].ifname);
    }
  }

  if (!rt->cfg->bind_ip[0] || strcmp(rt->cfg->bind_ip, "auto") == 0) {
    transport_drive_path_t live[TRANSPORT_MAX_PATHS];
    size_t live_n =
        transport_drive_paths(rt->transport, live, TRANSPORT_MAX_PATHS);
    for (size_t i = 0; i < live_n; i++) {
      const struct sockaddr *sa = (const struct sockaddr *)&live[i].local;
      if (!transport_address_is_wildcard(sa) &&
          !discovered_contains_addr(curr, curr_count, sa)) {
        (void)transport_drive_interface(rt->transport, false, &live[i].local,
                                        live[i].interface_index,
                                        live[i].interface_name);
      }
    }
  }

  for (size_t i = 0; i < curr_count; i++) {
    (void)transport_drive_interface(rt->transport, true, &curr[i].addr,
                                    curr[i].ifindex, curr[i].ifname);
  }

  rt->discovered_count = curr_count;
  if (curr_count > 0)
    memcpy(rt->discovered, curr, curr_count * sizeof(curr[0]));
}

static void on_transport_log(void *user_data, const qlinq_log_event_t *ev) {
  qlinq_vpn_runtime_t *rt = user_data;
  if (!ev || ev->level < QLINQ_LOG_WARNING)
    return;
  emit_log(rt, ev->level == QLINQ_LOG_ERROR ? 2 : 1, "[%s] %s",
           ev->component ? ev->component : "qlinq",
           ev->message ? ev->message : "");
}

static void note_tun_write_errno(qlinq_vpn_runtime_t *rt, int err) {
  /* EIO on Linux TUN means link is not IFF_UP yet; drop packet without failing
   */
  if (err == EBADF || err == ENODEV || err == EPIPE
#ifdef EBADFD
      || err == EBADFD
#endif
  ) {
    rt->tun_failed = true;
  }
}

static bool is_excluded_auto_media_port(uint16_t port) {
  return port == 53U || port == 67U || port == 68U || port == 123U ||
         port == 443U || port == 500U || port == 4500U;
}

static bool dscp_media_profile(uint8_t dscp, bool *out_is_audio) {
  /* voice: EF (46), VOICE-ADMIT (44), CS5 (40) */
  if (dscp == 46U || dscp == 44U || dscp == 40U) {
    *out_is_audio = true;
    return true;
  }
  /* video: CS4 (32), AF41 (34), AF42 (36), AF43 (38) */
  if (dscp == 32U || dscp == 34U || dscp == 36U || dscp == 38U) {
    *out_is_audio = false;
    return true;
  }
  return false;
}

static bool is_valid_rtcp_packet(const uint8_t *p, size_t len) {
  if (!p || len < 8U || (p[0] >> 6) != 2U)
    return false;
  if (p[1] < 192U || p[1] > 223U)
    return false;
  uint16_t first_words = (uint16_t)((p[2] << 8) | p[3]);
  return ((size_t)first_words + 1U) * 4U <= len;
}

typedef struct {
  bool marker;
  uint8_t pt;
  uint16_t seq;
  uint32_t ts;
  uint32_t ssrc;
} parsed_rtp_hdr_t;

static bool parse_rtp_or_srtp_header(const uint8_t *p, size_t len,
                                     parsed_rtp_hdr_t *out) {
  if (!p || len < 12U || (p[0] >> 6) != 2U)
    return false;
  /* RFC 5761 reserves payload types 64..95 (unmasked 192..223) for RTCP */
  uint8_t pt = p[1] & 0x7fU;
  if (pt >= 64U && pt <= 95U)
    return false;
  uint8_t cc = p[0] & 0x0fU;
  bool has_ext = (p[0] & 0x10U) != 0U;
  size_t hdr_len = 12U + (size_t)cc * 4U;
  if (has_ext) {
    if (hdr_len + 4U > len)
      return false;
    uint16_t ext_words = (uint16_t)((p[hdr_len + 2U] << 8) | p[hdr_len + 3U]);
    hdr_len += 4U + (size_t)ext_words * 4U;
  }
  if (hdr_len >= len)
    return false;
  uint32_t ssrc = ((uint32_t)p[8] << 24) | ((uint32_t)p[9] << 16) |
                  ((uint32_t)p[10] << 8) | (uint32_t)p[11];
  if (ssrc == 0U)
    return false;
  out->marker = (p[1] & 0x80U) != 0U;
  out->pt = pt;
  out->seq = (uint16_t)((p[2] << 8) | p[3]);
  out->ts = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) |
            ((uint32_t)p[6] << 8) | (uint32_t)p[7];
  out->ssrc = ssrc;
  return true;
}

typedef struct {
  uint8_t ver;
  uint8_t type;
  bool has_counter;
  bool rap;
  uint16_t packet_id;
  uint32_t ts;
  uint32_t seq;
  uint32_t counter;
} parsed_mmtp_hdr_t;

static bool parse_mmtp_header(const uint8_t *p, size_t len,
                              parsed_mmtp_hdr_t *out) {
  if (!p || len < 13U)
    return false;
  uint8_t ver = (uint8_t)(p[0] >> 6);
  if (ver > 1U)
    return false;
  bool has_counter = (p[0] & 0x20U) != 0U;
  /* skip AL-FEC source/repair (FEC_type != 0) to avoid double parity */
  if (((p[0] >> 3) & 0x03U) != 0U)
    return false;
  bool has_ext = false;
  bool rap = false;
  bool has_qos = false;
  uint8_t type = 0U;
  if (ver == 0U) {
    /* ISO/IEC 23008-1 v0 reserved bits: byte 0 bit 2 and byte 1 bits 7..6 */
    if ((p[0] & 0x04U) != 0U || (p[1] & 0xc0U) != 0U)
      return false;
    has_ext = (p[0] & 0x02U) != 0U;
    rap = (p[0] & 0x01U) != 0U;
    type = (uint8_t)(p[1] & 0x3fU);
  } else {
    /* ISO/IEC 23008-1 v1: X=bit 2, R=bit 1, Q=bit 0, type=low 4 bits */
    has_ext = (p[0] & 0x04U) != 0U;
    rap = (p[0] & 0x02U) != 0U;
    has_qos = (p[0] & 0x01U) != 0U;
    type = (uint8_t)(p[1] & 0x0fU);
  }
  if (type != QLINQ_VPN_MMTP_TYPE_MPU && type != QLINQ_VPN_MMTP_TYPE_SIGNALING)
    return false;
  size_t hdr_len = 12U + (has_counter ? 4U : 0U) + (has_qos ? 2U : 0U);
  if (hdr_len >= len)
    return false;
  if (has_ext && (ver == 0U || (p[1] & 0xf0U) == 0U)) {
    if (hdr_len + 4U > len)
      return false;
    uint16_t ext_len = (uint16_t)((p[hdr_len + 2U] << 8) | p[hdr_len + 3U]);
    hdr_len += 4U + (size_t)ext_len;
    if (hdr_len >= len)
      return false;
  }
  uint16_t packet_id = (uint16_t)((p[2] << 8) | p[3]);
  /* packet_id 0 is reserved for PA signaling, never MPU media */
  if (packet_id == 0U && type == QLINQ_VPN_MMTP_TYPE_MPU)
    return false;
  out->ver = ver;
  out->type = type;
  out->has_counter = has_counter;
  out->rap = rap;
  out->packet_id = packet_id;
  out->ts = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) |
            ((uint32_t)p[6] << 8) | (uint32_t)p[7];
  out->seq = ((uint32_t)p[8] << 24) | ((uint32_t)p[9] << 16) |
             ((uint32_t)p[10] << 8) | (uint32_t)p[11];
  out->counter = has_counter
                     ? (((uint32_t)p[12] << 24) | ((uint32_t)p[13] << 16) |
                        ((uint32_t)p[14] << 8) | (uint32_t)p[15])
                     : 0U;
  return true;
}

static void note_rx_media_packet(qlinq_vpn_runtime_t *rt, const uint8_t *pkt,
                                 size_t ip_len) {
  qlinq_vpn_udp_info_t udp;
  if (!qlinq_vpn_inspect_udp(pkt, ip_len, &udp) ||
      is_excluded_auto_media_port(udp.src_port) ||
      is_excluded_auto_media_port(udp.dst_port))
    return;
  parsed_rtp_hdr_t rtp;
  parsed_mmtp_hdr_t mmtp;
  bool dscp_audio = false;
  uint8_t proto_mask = 0U;
  if (parse_rtp_or_srtp_header(udp.payload, udp.payload_len, &rtp))
    proto_mask |= QLINQ_VPN_RX_PEER_RTP;
  if (parse_mmtp_header(udp.payload, udp.payload_len, &mmtp) &&
      mmtp.type != QLINQ_VPN_MMTP_TYPE_SIGNALING)
    proto_mask |= QLINQ_VPN_RX_PEER_MMTP;
  if (dscp_media_profile(udp.dscp, &dscp_audio))
    proto_mask |= QLINQ_VPN_RX_PEER_RTP;
  if (proto_mask == 0U)
    return;

  uint64_t now_ns = mono_ns();
  uint16_t local_rtcp = (uint16_t)((udp.dst_port & ~1U) + 1U);
  uint16_t remote_rtcp = (uint16_t)((udp.src_port & ~1U) + 1U);
  size_t pick = 0;
  for (size_t i = 0; i < QLINQ_VPN_RX_MEDIA_PEERS; i++) {
    qlinq_vpn_rx_media_peer_t *p = &rt->rx_media_peers[i];
    if (p->active && p->bi_tuple_hash == udp.bi_tuple_hash) {
      p->proto_mask |= proto_mask;
      p->bi_even_tuple_hash = udp.bi_even_tuple_hash;
      p->bi_ip_hash = udp.bi_ip_hash;
      p->local_rtcp_port = local_rtcp;
      p->remote_rtcp_port = remote_rtcp;
      p->last_seen_ns = now_ns;
      return;
    }
    if (!p->active) {
      pick = i;
    } else if (rt->rx_media_peers[pick].active &&
               p->last_seen_ns < rt->rx_media_peers[pick].last_seen_ns) {
      pick = i;
    }
  }
  qlinq_vpn_rx_media_peer_t *dst = &rt->rx_media_peers[pick];
  dst->active = true;
  dst->proto_mask = proto_mask;
  dst->local_rtcp_port = local_rtcp;
  dst->remote_rtcp_port = remote_rtcp;
  dst->bi_tuple_hash = udp.bi_tuple_hash;
  dst->bi_even_tuple_hash = udp.bi_even_tuple_hash;
  dst->bi_ip_hash = udp.bi_ip_hash;
  dst->last_seen_ns = now_ns;
}

static bool rtcp_matches_peer_tuple(const qlinq_vpn_udp_info_t *udp,
                                    bool odd_port, uint32_t bi_tuple_hash,
                                    uint32_t bi_even_tuple_hash,
                                    uint32_t bi_ip_hash,
                                    uint16_t local_rtcp_port,
                                    uint16_t remote_rtcp_port) {
  if (bi_tuple_hash == udp->bi_tuple_hash)
    return true;
  if (odd_port && bi_even_tuple_hash == udp->bi_even_tuple_hash)
    return true;
  if (bi_ip_hash == udp->bi_ip_hash &&
      (udp->src_port == local_rtcp_port || udp->dst_port == remote_rtcp_port))
    return true;
  return false;
}

static bool has_promoted_rtp_peer(const qlinq_vpn_runtime_t *rt,
                                  const qlinq_vpn_udp_info_t *udp,
                                  uint64_t now_ns) {
  bool odd_port = ((udp->src_port | udp->dst_port) & 1U) != 0U;
  for (size_t s = 0; s < QLINQ_VPN_MEDIA_FLOW_SETS; s++) {
    for (size_t w = 0; w < QLINQ_VPN_MEDIA_FLOW_WAYS; w++) {
      const qlinq_vpn_media_flow_t *e = &rt->media_flows[s][w];
      if (!e->active || !e->promoted || e->proto != QLINQ_VPN_MEDIA_PROTO_RTP)
        continue;
      if (now_ns > e->last_seen_ns &&
          now_ns - e->last_seen_ns > QLINQ_VPN_MEDIA_IDLE_MAX_NS)
        continue;
      if (rtcp_matches_peer_tuple(udp, odd_port, e->bi_tuple_hash,
                                  e->bi_even_tuple_hash, e->bi_ip_hash,
                                  e->local_rtcp_port, e->remote_rtcp_port))
        return true;
    }
  }
  for (size_t i = 0; i < QLINQ_VPN_RX_MEDIA_PEERS; i++) {
    const qlinq_vpn_rx_media_peer_t *p = &rt->rx_media_peers[i];
    if (!p->active || (p->proto_mask & QLINQ_VPN_RX_PEER_RTP) == 0U)
      continue;
    if (now_ns > p->last_seen_ns &&
        now_ns - p->last_seen_ns > QLINQ_VPN_MEDIA_IDLE_MAX_NS)
      continue;
    if (rtcp_matches_peer_tuple(udp, odd_port, p->bi_tuple_hash,
                                p->bi_even_tuple_hash, p->bi_ip_hash,
                                p->local_rtcp_port, p->remote_rtcp_port))
      return true;
  }
  return false;
}

static bool has_promoted_mmtp_peer(const qlinq_vpn_runtime_t *rt,
                                   const qlinq_vpn_udp_info_t *udp,
                                   uint64_t now_ns) {
  for (size_t s = 0; s < QLINQ_VPN_MEDIA_FLOW_SETS; s++) {
    for (size_t w = 0; w < QLINQ_VPN_MEDIA_FLOW_WAYS; w++) {
      const qlinq_vpn_media_flow_t *e = &rt->media_flows[s][w];
      if (!e->active || !e->promoted || e->proto != QLINQ_VPN_MEDIA_PROTO_MMTP)
        continue;
      if (now_ns > e->last_seen_ns &&
          now_ns - e->last_seen_ns > QLINQ_VPN_MEDIA_IDLE_MAX_NS)
        continue;
      if (e->bi_tuple_hash == udp->bi_tuple_hash)
        return true;
    }
  }
  for (size_t i = 0; i < QLINQ_VPN_RX_MEDIA_PEERS; i++) {
    const qlinq_vpn_rx_media_peer_t *p = &rt->rx_media_peers[i];
    if (!p->active || (p->proto_mask & QLINQ_VPN_RX_PEER_MMTP) == 0U)
      continue;
    if (now_ns > p->last_seen_ns &&
        now_ns - p->last_seen_ns > QLINQ_VPN_MEDIA_IDLE_MAX_NS)
      continue;
    if (p->bi_tuple_hash == udp->bi_tuple_hash)
      return true;
  }
  return false;
}

/* distinguish single-packet low-bitrate video from <= 48 kHz audio */
static bool evaluate_rtp_flow_is_video(const qlinq_vpn_media_flow_t *e,
                                       uint32_t cur_ts, uint64_t now_ns) {
  if (e->pt >= 25U && e->pt <= 34U)
    return true;
  if (e->max_payload_bytes > 400U || e->saw_same_ts_burst ||
      e->saw_bframe_pts || e->saw_marker_run)
    return true;
  if (e->pt <= 18U)
    return false;
  if (now_ns > e->init_ns && now_ns - e->init_ns > 3600000000000ULL)
    return e->is_video;
  bool have_rate = false;
  uint64_t ticks_per_sec = 0ULL;
  if (now_ns > e->init_ns && now_ns - e->init_ns >= 40000000ULL &&
      (int32_t)(cur_ts - e->init_ts) > 0) {
    uint64_t dt_ns = now_ns - e->init_ns;
    uint32_t total_ticks = (uint32_t)(cur_ts - e->init_ts);
    ticks_per_sec = ((uint64_t)total_ticks * 1000000000ULL) / dt_ns;
    have_rate = true;
  }
  if (e->max_pos_dts > 960U)
    return !have_rate || ticks_per_sec > 64000ULL;
  return have_rate && ticks_per_sec > 64000ULL;
}

static void init_media_flow_slot(qlinq_vpn_media_flow_t *e,
                                 const qlinq_vpn_udp_info_t *udp,
                                 const parsed_rtp_hdr_t *rtp, uint64_t now_ns) {
  memset(e, 0, sizeof(*e));
  e->active = true;
  e->last_marker = rtp->marker;
  e->pt = rtp->pt;
  e->valid_streak = 1U;
  e->last_seq = rtp->seq;
  e->local_rtcp_port = (uint16_t)((udp->src_port & ~1U) + 1U);
  e->remote_rtcp_port = (uint16_t)((udp->dst_port & ~1U) + 1U);
  e->init_ts = rtp->ts;
  e->last_ts = rtp->ts;
  e->ssrc = rtp->ssrc;
  e->tuple_hash = udp->five_tuple_hash;
  e->bi_tuple_hash = udp->bi_tuple_hash;
  e->bi_even_tuple_hash = udp->bi_even_tuple_hash;
  e->bi_ip_hash = udp->bi_ip_hash;
  e->max_payload_bytes = (uint32_t)udp->payload_len;
  e->is_video = udp->payload_len > 400U || (rtp->pt >= 25U && rtp->pt <= 34U);
  e->init_ns = now_ns;
  e->last_seen_ns = now_ns;
}

static void update_media_flow_signals(qlinq_vpn_media_flow_t *e,
                                      const qlinq_vpn_udp_info_t *udp,
                                      const parsed_rtp_hdr_t *rtp,
                                      uint16_t dseq, int32_t dts,
                                      uint64_t now_ns) {
  if ((uint32_t)udp->payload_len > e->max_payload_bytes)
    e->max_payload_bytes = (uint32_t)udp->payload_len;
  if (dts == 0) {
    e->saw_same_ts_burst = true;
  } else {
    if (dts <= -8)
      e->saw_bframe_pts = true;
    if (dts > 0 && dseq > 0U) {
      uint32_t step = (uint32_t)dts / (uint32_t)dseq;
      if (step > e->max_pos_dts)
        e->max_pos_dts = step;
    }
    if (rtp->marker && e->last_marker)
      e->saw_marker_run = true;
    e->last_marker = rtp->marker;
  }
  e->is_video = evaluate_rtp_flow_is_video(e, rtp->ts, now_ns);
}

static qlinq_vpn_media_flow_t *
find_or_alloc_media_flow_slot(qlinq_vpn_runtime_t *rt, uint8_t proto,
                              uint32_t tuple_hash, uint32_t stream_id,
                              uint64_t now_ns, bool *out_created) {
  size_t set = (size_t)((tuple_hash ^ (stream_id * 0x9e3779b1U) ^
                         ((uint32_t)proto * 0x85ebca6bU)) &
                        (QLINQ_VPN_MEDIA_FLOW_SETS - 1U));
  qlinq_vpn_media_flow_t *ways = rt->media_flows[set];
  for (size_t w = 0; w < QLINQ_VPN_MEDIA_FLOW_WAYS; w++) {
    if (ways[w].active && ways[w].proto == proto &&
        ways[w].tuple_hash == tuple_hash && ways[w].ssrc == stream_id) {
      *out_created = false;
      return &ways[w];
    }
  }
  /* prefer inactive/expired slots, then unpromoted LRU, then global LRU */
  size_t pick = 0;
  for (size_t w = 0; w < QLINQ_VPN_MEDIA_FLOW_WAYS; w++) {
    if (!ways[w].active ||
        (now_ns > ways[w].last_seen_ns &&
         now_ns - ways[w].last_seen_ns > QLINQ_VPN_MEDIA_IDLE_MAX_NS)) {
      *out_created = true;
      return &ways[w];
    }
  }
  bool found_unprom = false;
  for (size_t w = 0; w < QLINQ_VPN_MEDIA_FLOW_WAYS; w++) {
    if (!ways[w].promoted) {
      if (!found_unprom || ways[w].last_seen_ns < ways[pick].last_seen_ns) {
        pick = w;
        found_unprom = true;
      }
    } else if (!found_unprom &&
               ways[w].last_seen_ns < ways[pick].last_seen_ns) {
      pick = w;
    }
  }
  *out_created = true;
  return &ways[pick];
}

static bool track_rtp_media_flow(qlinq_vpn_runtime_t *rt,
                                 const qlinq_vpn_udp_info_t *udp,
                                 const parsed_rtp_hdr_t *rtp, uint64_t now_ns,
                                 bool *out_is_video) {
  bool created = false;
  qlinq_vpn_media_flow_t *e = find_or_alloc_media_flow_slot(
      rt, QLINQ_VPN_MEDIA_PROTO_RTP, udp->five_tuple_hash, rtp->ssrc, now_ns,
      &created);
  if (created) {
    init_media_flow_slot(e, udp, rtp, now_ns);
    return false;
  }

  if (now_ns > e->last_seen_ns &&
      now_ns - e->last_seen_ns > QLINQ_VPN_MEDIA_IDLE_MAX_NS) {
    init_media_flow_slot(e, udp, rtp, now_ns);
    return false;
  }

  uint16_t dseq = (uint16_t)(rtp->seq - (uint16_t)e->last_seq);
  int32_t dts = (int32_t)(rtp->ts - e->last_ts);
  if (!e->promoted) {
    bool within_warmup =
        now_ns <= e->last_seen_ns ||
        now_ns - e->last_seen_ns <= QLINQ_VPN_MEDIA_WARMUP_MAX_NS;
    bool pt_ok = rtp->pt == e->pt || rtp->pt == 13U;
    bool seq_ok = dseq >= 1U && dseq <= 16U;
    /* allow decode-order B-frame PTS steps in -90000..-8 alongside forward PTS
     */
    bool ts_ok =
        dts == 0 || (dts >= 8 && dts <= 180000) || (dts <= -8 && dts >= -90000);
    if (!within_warmup || !pt_ok || !seq_ok || !ts_ok) {
      init_media_flow_slot(e, udp, rtp, now_ns);
      return false;
    }
    if ((int32_t)(rtp->ts - e->init_ts) >= 8)
      e->saw_ts_advance = true;
    update_media_flow_signals(e, udp, rtp, dseq, dts, now_ns);
    e->last_seq = rtp->seq;
    e->last_ts = rtp->ts;
    e->last_seen_ns = now_ns;
    if (e->valid_streak < UINT8_MAX)
      e->valid_streak++;
    if (e->valid_streak >= QLINQ_VPN_MEDIA_WARMUP_PKTS && e->saw_ts_advance) {
      e->promoted = true;
      rt->media_flows_detected++;
      *out_is_video = e->is_video;
      return true;
    }
    return false;
  }

  /* maintain promoted SSRC across minor reordering; demote on sustained drift
   */
  uint16_t back = (uint16_t)((uint16_t)e->last_seq - rtp->seq);
  bool fwd_ok = dseq >= 1U && dseq <= 64U && dts >= -90000 && dts <= 360000;
  bool reord_ok = back >= 1U && back <= 32U && dts >= -360000 && dts <= 90000;
  if (!fwd_ok && !reord_ok) {
    e->bad_streak++;
    if (e->bad_streak >= 8U) {
      init_media_flow_slot(e, udp, rtp, now_ns);
      return false;
    }
    *out_is_video = e->is_video;
    return true;
  }
  e->bad_streak = 0U;
  e->last_seen_ns = now_ns;
  if (fwd_ok) {
    update_media_flow_signals(e, udp, rtp, dseq, dts, now_ns);
    e->last_seq = rtp->seq;
    e->last_ts = rtp->ts;
  } else {
    if ((uint32_t)udp->payload_len > e->max_payload_bytes)
      e->max_payload_bytes = (uint32_t)udp->payload_len;
    e->is_video = evaluate_rtp_flow_is_video(e, e->last_ts, now_ns);
  }
  *out_is_video = e->is_video;
  return true;
}

static void init_mmtp_flow_slot(qlinq_vpn_media_flow_t *e,
                                const qlinq_vpn_udp_info_t *udp,
                                const parsed_mmtp_hdr_t *mmtp, uint8_t meta,
                                uint64_t now_ns) {
  memset(e, 0, sizeof(*e));
  e->active = true;
  e->proto = QLINQ_VPN_MEDIA_PROTO_MMTP;
  e->pt = meta;
  e->valid_streak = 1U;
  e->last_seq = mmtp->seq;
  e->last_counter = mmtp->counter;
  e->init_ts = mmtp->ts;
  e->last_ts = mmtp->ts;
  e->ssrc = (uint32_t)mmtp->packet_id;
  e->tuple_hash = udp->five_tuple_hash;
  e->bi_tuple_hash = udp->bi_tuple_hash;
  e->bi_even_tuple_hash = udp->bi_even_tuple_hash;
  e->bi_ip_hash = udp->bi_ip_hash;
  e->max_payload_bytes = (uint32_t)udp->payload_len;
  e->is_video = udp->payload_len > 400U;
  e->init_ns = now_ns;
  e->last_seen_ns = now_ns;
}

static bool track_mmtp_media_flow(qlinq_vpn_runtime_t *rt,
                                  const qlinq_vpn_udp_info_t *udp,
                                  const parsed_mmtp_hdr_t *mmtp,
                                  uint64_t now_ns, bool *out_is_video) {
  uint8_t meta = (uint8_t)((mmtp->ver << 4) | (mmtp->has_counter ? 0x08U : 0U) |
                           mmtp->type);
  bool created = false;
  qlinq_vpn_media_flow_t *e = find_or_alloc_media_flow_slot(
      rt, QLINQ_VPN_MEDIA_PROTO_MMTP, udp->five_tuple_hash,
      (uint32_t)mmtp->packet_id, now_ns, &created);
  if (created) {
    init_mmtp_flow_slot(e, udp, mmtp, meta, now_ns);
    return false;
  }

  if (now_ns > e->last_seen_ns &&
      now_ns - e->last_seen_ns > QLINQ_VPN_MEDIA_IDLE_MAX_NS) {
    init_mmtp_flow_slot(e, udp, mmtp, meta, now_ns);
    return false;
  }

  uint32_t dseq = mmtp->seq - e->last_seq;
  int32_t dts = (int32_t)(mmtp->ts - e->last_ts);
  uint32_t dcnt = mmtp->counter - e->last_counter;
  if (!e->promoted) {
    bool within_warmup =
        now_ns <= e->last_seen_ns ||
        now_ns - e->last_seen_ns <= QLINQ_VPN_MEDIA_WARMUP_MAX_NS;
    bool meta_ok = meta == e->pt;
    bool seq_ok = dseq >= 1U && dseq <= 16U;
    bool cnt_ok = !mmtp->has_counter || (dcnt >= dseq && dcnt <= 1024U);
    /* NTP short-format delivery timestamp: 65536 ticks/s, 0 within burst */
    bool ts_ok = dts == 0 || (dts >= 4 && dts <= 131072);
    if (!within_warmup || !meta_ok || !seq_ok || !cnt_ok || !ts_ok) {
      init_mmtp_flow_slot(e, udp, mmtp, meta, now_ns);
      return false;
    }
    if ((int32_t)(mmtp->ts - e->init_ts) >= 16)
      e->saw_ts_advance = true;
    if ((uint32_t)udp->payload_len > e->max_payload_bytes)
      e->max_payload_bytes = (uint32_t)udp->payload_len;
    if (dts == 0)
      e->saw_same_ts_burst = true;
    e->is_video = e->max_payload_bytes > 400U || e->saw_same_ts_burst;
    e->last_seq = mmtp->seq;
    e->last_counter = mmtp->counter;
    e->last_ts = mmtp->ts;
    e->last_seen_ns = now_ns;
    if (e->valid_streak < UINT8_MAX)
      e->valid_streak++;
    if (e->valid_streak >= QLINQ_VPN_MEDIA_WARMUP_PKTS && e->saw_ts_advance) {
      e->promoted = true;
      rt->media_flows_detected++;
      *out_is_video = e->is_video;
      return true;
    }
    return false;
  }

  /* maintain promoted packet_id across minor reordering; demote on drift */
  uint32_t back = e->last_seq - mmtp->seq;
  uint32_t cback = e->last_counter - mmtp->counter;
  bool meta_ok = meta == e->pt;
  bool fwd_ok = meta_ok && dseq >= 1U && dseq <= 64U && dts >= 0 &&
                dts <= 327680 &&
                (!mmtp->has_counter || (dcnt >= dseq && dcnt <= 4096U));
  bool reord_ok = meta_ok && back >= 1U && back <= 32U && dts >= -327680 &&
                  dts <= 0 &&
                  (!mmtp->has_counter || (cback >= back && cback <= 4096U));
  if (!fwd_ok && !reord_ok) {
    e->bad_streak++;
    if (e->bad_streak >= 8U) {
      init_mmtp_flow_slot(e, udp, mmtp, meta, now_ns);
      return false;
    }
    *out_is_video = e->is_video;
    return true;
  }
  e->bad_streak = 0U;
  e->last_seen_ns = now_ns;
  if ((uint32_t)udp->payload_len > e->max_payload_bytes)
    e->max_payload_bytes = (uint32_t)udp->payload_len;
  if (fwd_ok) {
    if (dts == 0)
      e->saw_same_ts_burst = true;
    e->last_seq = mmtp->seq;
    e->last_counter = mmtp->counter;
    e->last_ts = mmtp->ts;
  }
  e->is_video = e->max_payload_bytes > 400U || e->saw_same_ts_burst;
  *out_is_video = e->is_video;
  return true;
}

static void apply_media_budget(uint32_t budget_ms, uint64_t ingress_ns,
                               uint8_t *out_mode, uint64_t *out_expires_ns) {
  if (budget_ms == QLINQ_VPN_MEDIA_BUDGET_UNLIMITED) {
    *out_mode = QLINQ_DEADLINE_NONE;
    *out_expires_ns = 0ULL;
    return;
  }
  uint64_t delta_ns = (uint64_t)budget_ms * 1000000ULL;
  *out_mode = QLINQ_DEADLINE_FINITE;
  *out_expires_ns =
      ingress_ns <= UINT64_MAX - delta_ns ? ingress_ns + delta_ns : UINT64_MAX;
}

static void classify_tx_media_packet(qlinq_vpn_runtime_t *rt,
                                     const uint8_t *pkt, size_t len,
                                     uint64_t ingress_ns, uint8_t *out_mode,
                                     uint64_t *out_expires_ns,
                                     uint8_t *out_priority,
                                     bool *out_keyframe) {
  *out_mode = QLINQ_DEADLINE_INHERIT;
  *out_expires_ns = 0ULL;
  *out_priority = 1U;
  *out_keyframe = false;

  const qlinq_vpn_config_t *cfg = rt ? rt->cfg : NULL;
  if (!cfg || cfg->mode != QLINQ_VPN_MODE_AUTO || !cfg->auto_media_lane)
    return;

  qlinq_vpn_udp_info_t udp;
  if (!qlinq_vpn_inspect_udp(pkt, len, &udp) ||
      is_excluded_auto_media_port(udp.src_port) ||
      is_excluded_auto_media_port(udp.dst_port))
    return;

  uint32_t audio_ms = cfg->media_audio_budget_ms
                          ? cfg->media_audio_budget_ms
                          : QLINQ_VPN_MEDIA_DEFAULT_AUDIO_MS;
  uint32_t video_ms = cfg->media_video_budget_ms
                          ? cfg->media_video_budget_ms
                          : QLINQ_VPN_MEDIA_DEFAULT_VIDEO_MS;

  /* 1. RTCP / SRTCP feedback associated with a TX or RX media peer */
  if (is_valid_rtcp_packet(udp.payload, udp.payload_len) &&
      has_promoted_rtp_peer(rt, &udp, ingress_ns)) {
    apply_media_budget(audio_ms, ingress_ns, out_mode, out_expires_ns);
    *out_priority = 2U;
    *out_keyframe = true;
    rt->media_packets_promoted++;
    return;
  }

  /* 2. update stateful (5-tuple, SSRC/packet_id) RTP/SRTP or MMTP tracker */
  bool flow_promoted = false;
  bool flow_is_video = false;
  bool flow_keyframe = false;
  parsed_rtp_hdr_t rtp;
  parsed_mmtp_hdr_t mmtp;
  if (parse_rtp_or_srtp_header(udp.payload, udp.payload_len, &rtp)) {
    flow_promoted =
        track_rtp_media_flow(rt, &udp, &rtp, ingress_ns, &flow_is_video);
  } else if (parse_mmtp_header(udp.payload, udp.payload_len, &mmtp)) {
    if (mmtp.type == QLINQ_VPN_MMTP_TYPE_SIGNALING) {
      if (has_promoted_mmtp_peer(rt, &udp, ingress_ns)) {
        apply_media_budget(audio_ms, ingress_ns, out_mode, out_expires_ns);
        *out_priority = 2U;
        *out_keyframe = true;
        rt->media_packets_promoted++;
        return;
      }
    } else {
      flow_promoted =
          track_mmtp_media_flow(rt, &udp, &mmtp, ingress_ns, &flow_is_video);
      flow_keyframe = flow_promoted && mmtp.rap;
    }
  }

  /* 3. voice/video DSCP promotes independent of payload bytes or warmup */
  bool dscp_is_audio = false;
  bool have_dscp = dscp_media_profile(udp.dscp, &dscp_is_audio);
  if (!flow_promoted && !have_dscp)
    return;

  bool is_audio = have_dscp ? dscp_is_audio : !flow_is_video;
  uint32_t budget_ms = is_audio ? audio_ms : video_ms;
  apply_media_budget(budget_ms, ingress_ns, out_mode, out_expires_ns);
  *out_priority = is_audio ? 2U : 1U;
  *out_keyframe = is_audio || flow_keyframe;
  rt->media_packets_promoted++;
}

static void flush_tun_tx_ring(qlinq_vpn_runtime_t *rt) {
  while (rt->tun_fd >= 0 && rt->tun_tx_count > 0 && !rt->tun_failed) {
    qlinq_vpn_pkt_slot_t *slot = &rt->tun_tx_ring[rt->tun_tx_head];
    if (slot->expires_at_ns != 0ULL && mono_ns() >= slot->expires_at_ns) {
      rt->tun_tx_head = (rt->tun_tx_head + 1U) % TUN_TX_RING_CAP;
      rt->tun_tx_count--;
      rt->rx_expired_in_tun_ring++;
      rt->dropped_packets++;
      continue;
    }
    ssize_t n = qlinq_vpn_os_tun_write(rt->tun_fd, slot->data, slot->len);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
      return;
    size_t expected = slot->len;
    rt->tun_tx_head = (rt->tun_tx_head + 1U) % TUN_TX_RING_CAP;
    rt->tun_tx_count--;
    if (n == (ssize_t)expected) {
      rt->rx_packets++;
      rt->rx_bytes += expected;
    } else {
      rt->dropped_packets++;
      if (n < 0)
        note_tun_write_errno(rt, errno);
    }
  }
}

static bool server_source_allowed(const qlinq_vpn_runtime_t *rt,
                                  const uint8_t *pkt, size_t ip_len) {
  int ver = qlinq_vpn_ip_packet_version(pkt, ip_len);
  if (ver == 4)
    return ip_len >= 20U && rt->has_peer_v4 &&
           memcmp(pkt + 12, &rt->peer_v4, sizeof(rt->peer_v4)) == 0;
  if (ver == 6)
    return ip_len >= 40U && rt->has_peer_v6 &&
           memcmp(pkt + 8, &rt->peer_v6, sizeof(rt->peer_v6)) == 0;
  return false;
}

/* clamp TCP MSS to fit a single QUIC datagram symbol without splitting */
static uint16_t effective_tcp_mss_mtu(const qlinq_vpn_runtime_t *rt) {
  uint16_t mtu = rt->cfg->mtu;
  if (rt->cfg->mode == QLINQ_VPN_MODE_RELIABLE ||
      rt->cfg->mode == QLINQ_VPN_MODE_AUTO || !rt->transport)
    return mtu;
  size_t sym = transport_get_datagram_symbol_size(rt->transport);
  if (sym == 0)
    return mtu;
  size_t overhead = (rt->cfg->mode == QLINQ_VPN_MODE_FIXEDRATE ||
                     rt->cfg->mode == QLINQ_VPN_MODE_RATELESS)
                        ? QLINQ_WIRE_SYMBOL_FRAME_SIZE
                        : 0U;
  if (sym > overhead + 128U) {
    size_t fit = sym - overhead;
    if (fit < mtu)
      mtu = (uint16_t)fit;
  }
  return mtu;
}

static void emit_inner_packet(qlinq_vpn_runtime_t *rt, const uint8_t *pkt,
                              size_t ip_len, uint64_t playout_expires_ns) {
  if (playout_expires_ns != 0ULL && mono_ns() >= playout_expires_ns) {
    rt->rx_expired_in_tun_ring++;
    rt->dropped_packets++;
    return;
  }

  if (rt->tun_fd >= 0) {
    flush_tun_tx_ring(rt);
    if (rt->tun_failed) {
      rt->dropped_packets++;
      return;
    }
    if (playout_expires_ns != 0ULL && mono_ns() >= playout_expires_ns) {
      rt->rx_expired_in_tun_ring++;
      rt->dropped_packets++;
      return;
    }
    if (rt->tun_tx_count == 0) {
      ssize_t n = qlinq_vpn_os_tun_write(rt->tun_fd, pkt, ip_len);
      if (n == (ssize_t)ip_len) {
        rt->rx_packets++;
        rt->rx_bytes += ip_len;
        return;
      }
      if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
        rt->dropped_packets++;
        if (n < 0)
          note_tun_write_errno(rt, errno);
        return;
      }
    }
    if (rt->tun_tx_count >= TUN_TX_RING_CAP) {
      rt->dropped_packets++;
      return;
    }
    qlinq_vpn_pkt_slot_t *slot = &rt->tun_tx_ring[rt->tun_tx_tail];
    memcpy(slot->data, pkt, ip_len);
    slot->len = ip_len;
    slot->ts_ns = mono_ns();
    slot->expires_at_ns = playout_expires_ns;
    slot->deadline_mode =
        playout_expires_ns != 0ULL ? QLINQ_DEADLINE_FINITE : 0U;
    rt->tun_tx_tail = (rt->tun_tx_tail + 1U) % TUN_TX_RING_CAP;
    rt->tun_tx_count++;
  } else if (rt->cfg->tun_output) {
    rt->rx_packets++;
    rt->rx_bytes += ip_len;
    rt->cfg->tun_output(pkt, ip_len, rt->cfg->tun_output_user_data);
  }
}

static void deliver_inner_packet(qlinq_vpn_runtime_t *rt, const uint8_t *raw,
                                 size_t raw_len, uint64_t playout_expires_ns,
                                 bool from_media_lane) {
  if (!raw || raw_len == 0 || raw_len > QLINQ_VPN_MAX_PACKET_SIZE) {
    rt->dropped_packets++;
    return;
  }
  uint8_t pkt[QLINQ_VPN_MAX_PACKET_SIZE];
  memcpy(pkt, raw, raw_len);
  size_t ip_len = qlinq_vpn_ip_packet_len(pkt, raw_len);
  if (ip_len == 0) {
    rt->dropped_packets++;
    return;
  }
  if (rt->cfg->role == QLINQ_VPN_ROLE_SERVER &&
      !server_source_allowed(rt, pkt, ip_len)) {
    rt->dropped_packets++;
    return;
  }
  if (from_media_lane)
    note_rx_media_packet(rt, pkt, ip_len);
  qlinq_vpn_clamp_tcp_mss(pkt, ip_len, effective_tcp_mss_mtu(rt));

  emit_inner_packet(rt, pkt, ip_len, playout_expires_ns);
}

static int authed_conn_slot(const qlinq_vpn_runtime_t *rt,
                            const transport_conn_t *conn) {
  if (!conn)
    return -1;
  for (size_t i = 0; i < TRANSPORT_DEFAULT_MAX_CONNECTIONS; i++) {
    if (rt->authed_conns[i] == conn)
      return (int)i;
  }
  return -1;
}

static bool authed_conn_add(qlinq_vpn_runtime_t *rt, transport_conn_t *conn) {
  if (!conn)
    return false;
  int existing = authed_conn_slot(rt, conn);
  if (existing >= 0)
    return true;
  for (size_t i = 0; i < TRANSPORT_DEFAULT_MAX_CONNECTIONS; i++) {
    if (!rt->authed_conns[i]) {
      rt->authed_conns[i] = conn;
      rt->authed_sub_masks[i] = 0U;
      return true;
    }
  }
  return false;
}

static void authed_conn_remove(qlinq_vpn_runtime_t *rt,
                               const transport_conn_t *conn) {
  if (!conn)
    return;
  for (size_t i = 0; i < TRANSPORT_DEFAULT_MAX_CONNECTIONS; i++) {
    if (rt->authed_conns[i] == conn) {
      rt->authed_conns[i] = NULL;
      rt->authed_sub_masks[i] = 0U;
    }
  }
}

static void fail_client_session(qlinq_vpn_runtime_t *rt, const char *reason) {
  rt->fatal_failed = true;
  rt->peer_ready = false;
  snprintf(rt->fatal_reason, sizeof(rt->fatal_reason), "%s",
           reason && *reason ? reason : "session failed");
  update_state(rt, QLINQ_VPN_STATE_FAILED, rt->fatal_reason);
}

static bool classify_fatal_client_close(const transport_disconnect_t *info,
                                        const char **msg_out) {
  const qlinq_disconnect_t *d = &info->info;
  bool replaced = d->application_error &&
                  d->error_code == QLINQ_VPN_APP_ERROR_CODE_REPLACED;
  bool fatal_crypto = !d->application_error && info->quic_error &&
                      d->error_code >= 0x100U && d->error_code <= 0x1ffU;
  bool fatal_app =
      replaced || (d->application_error &&
                   (d->error_code == 0x101U || d->error_code == 0x103U ||
                    (d->error_code == 0x100U && d->reason &&
                     (strstr(d->reason, "delivery mode") != NULL ||
                      strstr(d->reason, "unexpected VPN track") != NULL))));
  if (!fatal_crypto && !fatal_app)
    return false;
  if (msg_out) {
    *msg_out = replaced ? "session replaced by newer client"
               : (d->reason && d->reason[0]) ? d->reason
               : fatal_crypto ? "TLS certificate or handshake rejected"
                              : "authentication failed";
  }
  return true;
}

/* inspect closing QUIC state before 3*PTO drain so fatal TLS errors fail fast
 */
static void check_client_closing_error(qlinq_vpn_runtime_t *rt) {
  transport_disconnect_t info;
  const char *msg = NULL;
  if (rt->cfg->role != QLINQ_VPN_ROLE_CLIENT || rt->fatal_failed ||
      !rt->transport || !transport_get_client_close(rt->transport, &info))
    return;
  if (classify_fatal_client_close(&info, &msg))
    fail_client_session(rt, msg);
}

static int find_lane_index_by_name(const qlinq_vpn_runtime_t *rt,
                                   const moq_track_id_t *tid) {
  if (!rt || !tid)
    return -1;
  for (size_t i = 0; i < rt->lane_count; i++) {
    if (rt->lanes[i].track.type == tid->type &&
        strcmp(rt->lanes[i].track.name, tid->name) == 0)
      return (int)i;
  }
  return -1;
}

static qlinq_vpn_lane_t *find_lane_by_name(qlinq_vpn_runtime_t *rt,
                                           const moq_track_id_t *tid) {
  int idx = find_lane_index_by_name(rt, tid);
  return idx >= 0 ? &rt->lanes[idx] : NULL;
}

static void reset_lane_subscriptions(qlinq_vpn_runtime_t *rt, bool client_side,
                                     bool server_side) {
  for (size_t i = 0; i < rt->lane_count; i++) {
    if (client_side)
      rt->lanes[i].client_sub_ok = false;
    if (server_side)
      rt->lanes[i].server_sub_ok = false;
  }
  rt->last_dgram_sym = 0;
}

static bool all_client_lanes_subscribed(const qlinq_vpn_runtime_t *rt) {
  for (size_t i = 0; i < rt->lane_count; i++) {
    if (!rt->lanes[i].client_sub_ok)
      return false;
  }
  return rt->lane_count > 0;
}

static bool all_server_lanes_subscribed(const qlinq_vpn_runtime_t *rt) {
  for (size_t i = 0; i < rt->lane_count; i++) {
    if (!rt->lanes[i].server_sub_ok)
      return false;
  }
  return rt->lane_count > 0;
}

static bool any_lane_ready(const qlinq_vpn_runtime_t *rt) {
  if (!rt || !rt->transport)
    return false;
  for (size_t i = 0; i < rt->lane_count; i++) {
    if (transport_is_track_ready(rt->transport, &rt->lanes[i].track))
      return true;
  }
  return false;
}

static void on_transport_event(void *user_data, const transport_event_t *ev) {
  qlinq_vpn_runtime_t *rt = user_data;
  if (!rt || !ev)
    return;

  switch (ev->type) {
  case TRANSPORT_EVENT_CONNECTED:
    if (rt->cfg->role == QLINQ_VPN_ROLE_CLIENT) {
      rt->active_conn = ev->conn;
      rt->client_auth_ok = false;
      reset_lane_subscriptions(rt, true, false);
      if (!transport_send_auth(rt->transport, ev->conn, rt->creds.auth_token,
                               sizeof(rt->creds.auth_token))) {
        fail_client_session(rt, "cannot send authentication request");
      }
    }
    break;

  case TRANSPORT_EVENT_AUTH:
    if (rt->cfg->role == QLINQ_VPN_ROLE_SERVER) {
      bool ok = ev->auth.token &&
                ev->auth.token_len == sizeof(rt->creds.auth_token) &&
                CRYPTO_memcmp(ev->auth.token, rt->creds.auth_token,
                              sizeof(rt->creds.auth_token)) == 0;
      if (!transport_respond_auth(rt->transport, ev->conn, ok)) {
        transport_close_conn(rt->transport, ev->conn);
        break;
      }
      if (ok) {
        if (!authed_conn_add(rt, ev->conn)) {
          transport_close_conn(rt->transport, ev->conn);
          break;
        }
      } else {
        emit_log(rt, 1, "rejected unauthenticated peer");
      }
    }
    break;

  case TRANSPORT_EVENT_AUTH_COMPLETE:
    if (rt->cfg->role == QLINQ_VPN_ROLE_CLIENT && ev->conn == rt->active_conn) {
      if (ev->auth.success) {
        rt->client_auth_ok = true;
        if (rt->test_only) {
          if (!transport_subscribe_conn(rt->transport, ev->conn,
                                        rt->probe_track)) {
            fail_client_session(rt, "cannot subscribe to VPN track");
            break;
          }
        } else {
          for (size_t i = 0; i < rt->lane_count; i++) {
            if (!transport_subscribe_conn(rt->transport, ev->conn,
                                          rt->lanes[i].track)) {
              fail_client_session(rt, "cannot subscribe to VPN track");
              break;
            }
          }
          if (rt->fatal_failed)
            break;
          if (all_client_lanes_subscribed(rt) && !rt->peer_ready) {
            rt->peer_ready = true;
            update_state(rt, QLINQ_VPN_STATE_CONNECTED, "connected");
          }
        }
      } else {
        fail_client_session(rt, "authentication rejected");
      }
    }
    break;

  case TRANSPORT_EVENT_SUBSCRIBE:
    if (rt->cfg->role == QLINQ_VPN_ROLE_CLIENT && ev->conn == rt->active_conn) {
      if (rt->test_only) {
        if (ev->track_id.type != rt->probe_track.type ||
            strcmp(ev->track_id.name, rt->probe_track.name) != 0) {
          if (has_prefix(ev->track_id.name, "qlinq-vpn/")) {
            rt->active_conn = NULL;
            transport_close_conn_with_error(rt->transport, ev->conn,
                                            TRANSPORT_APP_ERROR_PROTOCOL,
                                            "delivery mode mismatch");
            fail_client_session(rt, "delivery mode mismatch with server");
          }
          break;
        }
        if (ev->track_id.flags != rt->probe_track.flags) {
          rt->active_conn = NULL;
          transport_close_conn_with_error(rt->transport, ev->conn,
                                          TRANSPORT_APP_ERROR_PROTOCOL,
                                          "delivery mode mismatch");
          fail_client_session(rt, "delivery mode mismatch with server");
          break;
        }
        if (rt->client_auth_ok && !rt->peer_ready)
          rt->peer_ready = true;
        break;
      }

      qlinq_vpn_lane_t *lane = find_lane_by_name(rt, &ev->track_id);
      if (!lane) {
        if (has_prefix(ev->track_id.name, "qlinq-vpn/")) {
          rt->active_conn = NULL;
          transport_close_conn_with_error(rt->transport, ev->conn,
                                          TRANSPORT_APP_ERROR_PROTOCOL,
                                          "delivery mode mismatch");
          fail_client_session(rt, "delivery mode mismatch with server");
        }
        break;
      }
      if (ev->track_id.flags != lane->track.flags) {
        rt->active_conn = NULL;
        transport_close_conn_with_error(rt->transport, ev->conn,
                                        TRANSPORT_APP_ERROR_PROTOCOL,
                                        "delivery mode mismatch");
        fail_client_session(rt, "delivery mode mismatch with server");
        break;
      }
      lane->client_sub_ok = true;
      if (rt->client_auth_ok && all_client_lanes_subscribed(rt) &&
          !rt->peer_ready) {
        rt->peer_ready = true;
        update_state(rt, QLINQ_VPN_STATE_CONNECTED, "connected");
      }
    } else if (rt->cfg->role == QLINQ_VPN_ROLE_SERVER) {
      int auth_slot = authed_conn_slot(rt, ev->conn);
      if (auth_slot < 0)
        break;
      bool is_probe = ev->track_id.type == rt->probe_track.type &&
                      strcmp(ev->track_id.name, rt->probe_track.name) == 0;
      int lane_idx = is_probe ? -1 : find_lane_index_by_name(rt, &ev->track_id);
      qlinq_vpn_lane_t *lane = lane_idx >= 0 ? &rt->lanes[lane_idx] : NULL;
      if (!is_probe && !lane) {
        bool mode_mismatch = has_prefix(ev->track_id.name, "qlinq-vpn/");
        if (mode_mismatch)
          emit_log(rt, 1, "rejected peer with incompatible delivery mode");
        authed_conn_remove(rt, ev->conn);
        transport_close_conn_with_error(
            rt->transport, ev->conn, TRANSPORT_APP_ERROR_PROTOCOL,
            mode_mismatch ? "delivery mode mismatch" : "unexpected VPN track");
        break;
      }
      uint8_t expected_flags =
          is_probe ? rt->probe_track.flags : lane->track.flags;
      if (ev->track_id.flags != expected_flags) {
        emit_log(rt, 1, "rejected peer with incompatible delivery mode");
        authed_conn_remove(rt, ev->conn);
        transport_close_conn_with_error(rt->transport, ev->conn,
                                        TRANSPORT_APP_ERROR_PROTOCOL,
                                        "delivery mode mismatch");
        break;
      }
      if (is_probe) {
        if (!transport_subscribe_conn(rt->transport, ev->conn, ev->track_id)) {
          authed_conn_remove(rt, ev->conn);
          transport_close_conn(rt->transport, ev->conn);
        }
        break;
      }
      /* stage lane subscriptions before replacing an active client */
      rt->authed_sub_masks[auth_slot] |= (uint8_t)(1U << (unsigned)lane_idx);
      uint8_t full_mask = (uint8_t)((1U << rt->lane_count) - 1U);
      if (rt->active_conn != ev->conn) {
        if ((rt->authed_sub_masks[auth_slot] & full_mask) != full_mask)
          break;
        if (rt->active_conn) {
          authed_conn_remove(rt, rt->active_conn);
          transport_close_conn_with_error(rt->transport, rt->active_conn,
                                          QLINQ_VPN_APP_ERROR_REPLACED,
                                          "replaced by newer client");
        }
        rt->active_conn = ev->conn;
        rt->peer_ready = false;
        reset_lane_subscriptions(rt, false, true);
        bool sub_failed = false;
        for (size_t i = 0; i < rt->lane_count; i++) {
          rt->lanes[i].server_sub_ok = true;
          if (!transport_subscribe_conn(rt->transport, ev->conn,
                                        rt->lanes[i].track)) {
            sub_failed = true;
            break;
          }
        }
        if (sub_failed) {
          rt->active_conn = NULL;
          rt->peer_ready = false;
          reset_lane_subscriptions(rt, false, true);
          authed_conn_remove(rt, ev->conn);
          transport_close_conn(rt->transport, ev->conn);
          break;
        }
        rt->peer_ready = true;
        update_state(rt, QLINQ_VPN_STATE_CONNECTED, "client authenticated");
        break;
      }
      bool was_ready = rt->peer_ready;
      lane->server_sub_ok = true;
      if (!transport_subscribe_conn(rt->transport, ev->conn, lane->track)) {
        rt->active_conn = NULL;
        rt->peer_ready = false;
        reset_lane_subscriptions(rt, false, true);
        authed_conn_remove(rt, ev->conn);
        transport_close_conn(rt->transport, ev->conn);
        break;
      }
      if (!was_ready && all_server_lanes_subscribed(rt)) {
        rt->peer_ready = true;
        update_state(rt, QLINQ_VPN_STATE_CONNECTED, "client authenticated");
      }
    }
    break;

  case TRANSPORT_EVENT_OBJECT: {
    if (ev->conn != rt->active_conn || !ev->object.data ||
        ev->object.size == 0) {
      rt->dropped_packets++;
      break;
    }
    qlinq_vpn_lane_t *lane = find_lane_by_name(rt, &ev->track_id);
    bool lane_ready =
        lane && ev->track_id.flags == lane->track.flags &&
        (rt->cfg->role == QLINQ_VPN_ROLE_SERVER ? lane->server_sub_ok
                                                : rt->peer_ready);
    if (!lane_ready) {
      rt->dropped_packets++;
      break;
    }
    uint64_t playout_exp_ns =
        ev->has_playout_deadline ? ev->playout_expires_ns : 0ULL;
    bool from_media_lane = rt->lane_count >= 3U && lane == &rt->lanes[2];
    deliver_inner_packet(rt, ev->object.data, ev->object.size, playout_exp_ns,
                         from_media_lane);
    break;
  }

  case TRANSPORT_EVENT_DISCONNECTED: {
    authed_conn_remove(rt, ev->conn);
    bool was_active = (ev->conn == rt->active_conn);
    if (was_active) {
      rt->active_conn = NULL;
      rt->peer_ready = false;
      rt->client_auth_ok = false;
      reset_lane_subscriptions(rt, true, true);
    }
    if (rt->cfg->role == QLINQ_VPN_ROLE_CLIENT && !rt->fatal_failed &&
        (was_active || rt->active_conn == NULL)) {
      const char *msg = NULL;
      if (classify_fatal_client_close(&ev->disconnect, &msg)) {
        fail_client_session(rt, msg);
      } else if (was_active && !rt->test_only) {
        update_state(rt, QLINQ_VPN_STATE_RECONNECTING,
                     ev->disconnect.info.reason && ev->disconnect.info.reason[0]
                         ? ev->disconnect.info.reason
                         : "reconnecting");
      }
    }
    break;
  }

  default:
    break;
  }
}

static qlinq_vpn_lane_t *select_packet_lane(qlinq_vpn_runtime_t *rt,
                                            const uint8_t *pkt, size_t ip_len,
                                            uint8_t deadline_mode) {
  if (rt->cfg->mode != QLINQ_VPN_MODE_AUTO || rt->lane_count < 2U)
    return &rt->lanes[0];
  if (deadline_mode != QLINQ_DEADLINE_INHERIT && rt->lane_count >= 3U)
    return &rt->lanes[2];
  if (qlinq_vpn_classify_packet(pkt, ip_len) != QLINQ_VPN_PKT_DATAGRAM)
    return &rt->lanes[0];
  size_t sym = transport_get_datagram_symbol_size(rt->transport);
  if (sym > 0)
    rt->last_dgram_sym = sym;
  size_t fit = sym > 0 ? sym : rt->last_dgram_sym;
  /* spill oversized UDP/ICMP onto reliable stream to avoid 2-symbol splits */
  if (fit == 0 || ip_len > fit)
    return &rt->lanes[0];
  return &rt->lanes[1];
}

static bool send_inner_packet(qlinq_vpn_runtime_t *rt, uint8_t *pkt, size_t len,
                              uint8_t deadline_mode, uint64_t expires_at_ns,
                              uint8_t media_priority, bool media_keyframe) {
  size_t ip_len = qlinq_vpn_ip_packet_len(pkt, len);
  if (ip_len == 0 || ip_len > (size_t)rt->cfg->mtu + 40U) {
    rt->dropped_packets++;
    return true;
  }
  uint64_t rem_us = 0ULL;
  if (deadline_mode == QLINQ_DEADLINE_FINITE) {
    uint64_t pub_now = mono_ns();
    if (pub_now >= expires_at_ns) {
      rt->tx_expired_before_publish++;
      rt->dropped_packets++;
      return true;
    }
    rem_us = (expires_at_ns - pub_now) / 1000ULL;
    if (rem_us == 0ULL)
      rem_us = 1ULL;
  }
  qlinq_vpn_clamp_tcp_mss(pkt, ip_len, effective_tcp_mss_mtu(rt));

  qlinq_vpn_lane_t *lane = select_packet_lane(rt, pkt, ip_len, deadline_mode);
  bool is_reliable = (lane->track.flags & MOQ_TRACK_FLAG_RELIABLE) != 0;
  bool media_mode =
      rt->cfg->mode == QLINQ_VPN_MODE_AUTO && rt->cfg->auto_media_lane;
  moq_object_t obj = {
      .track_id = lane->track,
      .group_id = 0,
      .object_id = lane->next_seq,
      .data = pkt,
      .size = ip_len,
      .is_keyframe = media_mode ? (is_reliable ? true : media_keyframe) : true,
      .priority = media_mode ? (is_reliable ? 1U : media_priority) : 0U,
      .deadline_mode = deadline_mode,
      .deadline_budget_us =
          deadline_mode == QLINQ_DEADLINE_FINITE ? rem_us : 0ULL,
      .fec_bucket_class =
          (media_mode && rt->lane_count >= 3U && lane == &rt->lanes[2])
              ? media_priority
              : 0U,
  };
  qlinq_send_result_t res = transport_publish_ex(rt->transport, &obj);
  if (res == QLINQ_SEND_WOULD_BLOCK)
    return false;
  lane->next_seq++;
  if (res == QLINQ_SEND_SENT || res == QLINQ_SEND_BUFFERED ||
      res == QLINQ_SEND_PARTIAL) {
    rt->tx_packets++;
    rt->tx_bytes += ip_len;
  } else if (res != QLINQ_SEND_NO_SUBSCRIBERS) {
    rt->dropped_packets++;
  }
  return true;
}

static uint32_t fq_isqrt(uint32_t v) {
  if (v <= 1U)
    return 1U;
  uint32_t x = v;
  uint32_t y = (x + 1U) >> 1;
  while (y < x) {
    x = y;
    y = (x + v / x) >> 1;
  }
  return x ? x : 1U;
}

static void fq_init(qlinq_vpn_fq_t *fq) {
  fq->free_top = FQ_POOL_CAP;
  for (size_t i = 0; i < FQ_POOL_CAP; i++)
    fq->free_stack[i] = (uint16_t)(FQ_POOL_CAP - 1U - i);
  fq->total_queued = 0;
  fq->new_head = fq->new_tail = 0xffU;
  fq->old_head = fq->old_tail = 0xffU;
  for (size_t i = 0; i < FQ_BUCKETS; i++) {
    fq->buckets[i].head = fq->buckets[i].tail = 0xffffU;
    fq->buckets[i].next_active = 0xffU;
  }
}

static void fq_push_new(qlinq_vpn_fq_t *fq, uint8_t b) {
  fq->buckets[b].state = 1U;
  fq->buckets[b].next_active = 0xffU;
  if (fq->new_head == 0xffU) {
    fq->new_head = fq->new_tail = b;
  } else {
    fq->buckets[fq->new_tail].next_active = b;
    fq->new_tail = b;
  }
}

static void fq_push_old(qlinq_vpn_fq_t *fq, uint8_t b) {
  fq->buckets[b].state = 2U;
  fq->buckets[b].next_active = 0xffU;
  if (fq->old_head == 0xffU) {
    fq->old_head = fq->old_tail = b;
  } else {
    fq->buckets[fq->old_tail].next_active = b;
    fq->old_tail = b;
  }
}

static uint8_t fq_pop_new_head(qlinq_vpn_fq_t *fq) {
  uint8_t b = fq->new_head;
  fq->new_head = fq->buckets[b].next_active;
  if (fq->new_head == 0xffU)
    fq->new_tail = 0xffU;
  fq->buckets[b].next_active = 0xffU;
  return b;
}

static uint8_t fq_pop_old_head(qlinq_vpn_fq_t *fq) {
  uint8_t b = fq->old_head;
  fq->old_head = fq->buckets[b].next_active;
  if (fq->old_head == 0xffU)
    fq->old_tail = 0xffU;
  fq->buckets[b].next_active = 0xffU;
  return b;
}

static uint32_t fq_fnv1a_bytes(uint32_t h, const uint8_t *buf, size_t len) {
  for (size_t i = 0; i < len; i++) {
    h ^= buf[i];
    h *= 16777619U;
  }
  return h;
}

static uint8_t fq_hash_packet(const uint8_t *pkt, size_t len) {
  uint32_t h = 2166136261U;
  int ver = qlinq_vpn_ip_packet_version(pkt, len);
  if (ver == 4 && len >= 20U) {
    size_t ihl = (size_t)((pkt[0] & 0x0fU) * 4U);
    h = fq_fnv1a_bytes(h, pkt + 9U, 1U);
    h = fq_fnv1a_bytes(h, pkt + 12U, 8U);
    if ((pkt[9] == 6U || pkt[9] == 17U) && len >= ihl + 4U)
      h = fq_fnv1a_bytes(h, pkt + ihl, 4U);
  } else if (ver == 6 && len >= 40U) {
    uint16_t sp = 0;
    uint16_t dp = 0;
    h = fq_fnv1a_bytes(h, pkt + 6U, 1U);
    h = fq_fnv1a_bytes(h, pkt + 8U, 32U);
    if (qlinq_vpn_udp_ports(pkt, len, &sp, &dp)) {
      uint8_t ports[4] = {(uint8_t)(sp >> 8), (uint8_t)(sp & 0xffU),
                          (uint8_t)(dp >> 8), (uint8_t)(dp & 0xffU)};
      h = fq_fnv1a_bytes(h, ports, sizeof(ports));
    } else if (pkt[6] == 6U && len >= 44U) {
      h = fq_fnv1a_bytes(h, pkt + 40U, 4U);
    }
  }
  return (uint8_t)((h ^ (h >> 8) ^ (h >> 16)) & (FQ_BUCKETS - 1U));
}

static void fq_unlink_head(qlinq_vpn_fq_t *fq, qlinq_vpn_fq_bucket_t *bk) {
  uint16_t idx = bk->head;
  bk->head = fq->pool[idx].next;
  bk->count--;
  if (bk->count == 0)
    bk->tail = 0xffffU;
  fq->free_stack[fq->free_top++] = idx;
  fq->total_queued--;
}

static void fq_enqueue(qlinq_vpn_runtime_t *rt, const uint8_t *pkt, size_t len,
                       uint64_t ts_ns) {
  qlinq_vpn_fq_t *fq = &rt->fq;
  if (!fq->pool || len == 0 || len > QLINQ_VPN_MAX_PACKET_SIZE) {
    rt->dropped_packets++;
    return;
  }
  if (fq->free_top == 0) {
    /* drop head packet from fattest bucket on pool exhaustion */
    uint8_t fat = 0;
    for (uint8_t i = 1; i < FQ_BUCKETS; i++) {
      if (fq->buckets[i].count > fq->buckets[fat].count)
        fat = i;
    }
    if (fq->buckets[fat].count == 0) {
      rt->tx_aqm_drops++;
      rt->dropped_packets++;
      return;
    }
    fq_unlink_head(fq, &fq->buckets[fat]);
    rt->tx_aqm_drops++;
    rt->dropped_packets++;
  }
  uint16_t idx = fq->free_stack[--fq->free_top];
  memcpy(fq->pool[idx].data, pkt, len);
  fq->pool[idx].len = (uint16_t)len;
  fq->pool[idx].next = 0xffffU;
  fq->pool[idx].ts_ns = ts_ns;
  classify_tx_media_packet(rt, pkt, len, ts_ns, &fq->pool[idx].deadline_mode,
                           &fq->pool[idx].expires_at_ns,
                           &fq->pool[idx].media_priority,
                           &fq->pool[idx].media_keyframe);
  uint8_t b = fq_hash_packet(pkt, len);
  qlinq_vpn_fq_bucket_t *bk = &fq->buckets[b];
  if (bk->count == 0) {
    bk->head = bk->tail = idx;
  } else {
    fq->pool[bk->tail].next = idx;
    bk->tail = idx;
  }
  bk->count++;
  fq->total_queued++;
  if (bk->state == 0U) {
    bk->deficit = FQ_QUANTUM_BYTES;
    fq_push_new(fq, b);
  }
}

/* apply codel sojourn check (ECN-CE mark or head drop) before emitting */
static void fq_codel_trim(qlinq_vpn_runtime_t *rt, qlinq_vpn_fq_bucket_t *bk,
                          uint64_t now_ns) {
  qlinq_vpn_fq_t *fq = &rt->fq;
  while (bk->count > 0 &&
         fq->pool[bk->head].deadline_mode == QLINQ_DEADLINE_FINITE &&
         now_ns >= fq->pool[bk->head].expires_at_ns) {
    fq_unlink_head(fq, bk);
    rt->tx_expired_before_publish++;
    rt->dropped_packets++;
  }
  if (bk->count == 0) {
    bk->first_above_ns = 0;
    bk->dropping = false;
    return;
  }
  /* let media-lane packets honor their explicit lifetime rather than 10 ms AQM
   */
  if (fq->pool[bk->head].deadline_mode != QLINQ_DEADLINE_INHERIT) {
    bk->first_above_ns = 0;
    bk->dropping = false;
    return;
  }
  uint64_t sojourn = now_ns > fq->pool[bk->head].ts_ns
                         ? now_ns - fq->pool[bk->head].ts_ns
                         : 0ULL;
  if (sojourn < FQ_CODEL_TARGET_NS || bk->count <= 1U) {
    bk->first_above_ns = 0;
    bk->dropping = false;
    return;
  }
  if (bk->first_above_ns == 0) {
    bk->first_above_ns = now_ns + FQ_CODEL_INTERVAL_NS;
    return;
  }
  if (bk->dropping) {
    while (bk->count > 1U && now_ns >= bk->drop_next_ns) {
      qlinq_vpn_fq_node_t *head = &fq->pool[bk->head];
      if (head->deadline_mode != QLINQ_DEADLINE_INHERIT)
        break;
      bool marked = qlinq_vpn_mark_ip_ecn_ce(head->data, head->len);
      bk->drop_count++;
      uint64_t step = FQ_CODEL_INTERVAL_NS / fq_isqrt(bk->drop_count);
      if (marked) {
        bk->drop_next_ns = (bk->drop_next_ns + step > now_ns)
                               ? bk->drop_next_ns + step
                               : now_ns + step;
        break;
      }
      fq_unlink_head(fq, bk);
      rt->tx_aqm_drops++;
      rt->dropped_packets++;
      sojourn = now_ns > fq->pool[bk->head].ts_ns
                    ? now_ns - fq->pool[bk->head].ts_ns
                    : 0ULL;
      if (sojourn < FQ_CODEL_TARGET_NS) {
        bk->dropping = false;
        bk->first_above_ns = 0;
        break;
      }
      bk->drop_next_ns += step;
    }
  } else if (now_ns >= bk->first_above_ns && bk->count > 1U) {
    qlinq_vpn_fq_node_t *head = &fq->pool[bk->head];
    bool marked = qlinq_vpn_mark_ip_ecn_ce(head->data, head->len);
    bk->dropping = true;
    bk->drop_count = 1U;
    bk->drop_next_ns = now_ns + FQ_CODEL_INTERVAL_NS;
    if (!marked) {
      fq_unlink_head(fq, bk);
      rt->tx_aqm_drops++;
      rt->dropped_packets++;
    }
  }
}

static bool fq_drain_to_transport(qlinq_vpn_runtime_t *rt) {
  qlinq_vpn_fq_t *fq = &rt->fq;
  if (!fq->pool || !rt->peer_ready || fq->total_queued == 0 ||
      !any_lane_ready(rt))
    return false;
  bool sent_any = false;
  unsigned since_tick = 0;
  unsigned auto_rotations = 0;
  uint8_t first_blocked = 0xffU;
  uint64_t now_ns = mono_ns();
  while (fq->new_head != 0xffU || fq->old_head != 0xffU) {
    bool from_new = (fq->new_head != 0xffU);
    uint8_t b = from_new ? fq->new_head : fq->old_head;
    qlinq_vpn_fq_bucket_t *bk = &fq->buckets[b];
    if (bk->count == 0) {
      if (from_new) {
        (void)fq_pop_new_head(fq);
        fq_push_old(fq, b);
      } else {
        (void)fq_pop_old_head(fq);
        bk->state = 0U;
      }
      continue;
    }
    if (!from_new && first_blocked != 0xffU && b == first_blocked)
      break;
    if (bk->deficit <= 0) {
      bk->deficit += FQ_QUANTUM_BYTES;
      if (from_new)
        (void)fq_pop_new_head(fq);
      else
        (void)fq_pop_old_head(fq);
      fq_push_old(fq, b);
      continue;
    }
    fq_codel_trim(rt, bk, now_ns);
    if (bk->count == 0)
      continue;
    qlinq_vpn_fq_node_t *node = &fq->pool[bk->head];
    if (!send_inner_packet(rt, node->data, node->len, node->deadline_mode,
                           node->expires_at_ns, node->media_priority,
                           node->media_keyframe)) {
      if (since_tick > 0) {
        (void)transport_drive_tick(rt->transport, mono_ns());
        since_tick = 0;
        now_ns = mono_ns();
        if (send_inner_packet(rt, node->data, node->len, node->deadline_mode,
                              node->expires_at_ns, node->media_priority,
                              node->media_keyframe))
          goto pkt_sent;
      }
      if (rt->cfg->mode == QLINQ_VPN_MODE_AUTO) {
        size_t ip_len = qlinq_vpn_ip_packet_len(node->data, node->len);
        qlinq_vpn_lane_t *lane =
            select_packet_lane(rt, node->data, ip_len, node->deadline_mode);
        if (lane == &rt->lanes[1] && now_ns > node->ts_ns &&
            now_ns - node->ts_ns >= QLINQ_VPN_DGRAM_PENDING_MAX_NS) {
          /* drop aged best-effort datagram so stream flows stay responsive */
          fq_unlink_head(fq, bk);
          rt->tx_dgram_aged_drops++;
          rt->dropped_packets++;
          first_blocked = 0xffU;
          continue;
        }
        /* rotate any blocked flow so other buckets on unblocked lanes run */
        if (auto_rotations < FQ_BUCKETS) {
          if (first_blocked == 0xffU)
            first_blocked = b;
          if (from_new)
            (void)fq_pop_new_head(fq);
          else
            (void)fq_pop_old_head(fq);
          fq_push_old(fq, b);
          auto_rotations++;
          continue;
        }
      }
      break;
    }
  pkt_sent:
    auto_rotations = 0;
    first_blocked = 0xffU;
    bk->deficit -= (int32_t)node->len;
    fq_unlink_head(fq, bk);
    sent_any = true;
    if (++since_tick >= 32U) {
      (void)transport_drive_tick(rt->transport, mono_ns());
      since_tick = 0;
      now_ns = mono_ns();
    }
  }
  if (sent_any) {
    bool allow_eager_flush =
        !(rt->cfg->mode == QLINQ_VPN_MODE_AUTO && rt->cfg->auto_media_lane);
    if (allow_eager_flush &&
        (fq->total_queued == 0 || rt->cfg->mode == QLINQ_VPN_MODE_RELIABLE))
      (void)transport_publish_flush(rt->transport);
    if (since_tick > 0 || fq->total_queued == 0 ||
        rt->cfg->mode == QLINQ_VPN_MODE_RELIABLE)
      (void)transport_drive_tick(rt->transport, mono_ns());
  }
  return sent_any;
}

static bool udp_slot_still_open(const qlinq_vpn_runtime_t *rt,
                                const qlinq_vpn_udp_slot_t *slot) {
  for (size_t i = 0; i < rt->socket_count; i++) {
    if (rt->sockets[i].id == slot->id && rt->sockets[i].fd == slot->fd)
      return true;
  }
  return false;
}

static void normalize_udp_dst(struct sockaddr_storage *dst,
                              const qlinq_vpn_udp_slot_t *slot) {
  if (dst->ss_family == AF_UNSPEC)
    *dst = slot->local;
  else if (dst->ss_family == AF_INET)
    ((struct sockaddr_in *)dst)->sin_port =
        ((const struct sockaddr_in *)&slot->local)->sin_port;
  else if (dst->ss_family == AF_INET6)
    ((struct sockaddr_in6 *)dst)->sin6_port =
        ((const struct sockaddr_in6 *)&slot->local)->sin6_port;
}

static void drain_udp_socket(qlinq_vpn_runtime_t *rt, size_t slot_idx) {
  /* snapshot slot in case callbacks mutate socket array */
  qlinq_vpn_udp_slot_t saved_slot = rt->sockets[slot_idx];
  const qlinq_vpn_udp_slot_t *slot = &saved_slot;

  if (slot->gro) {
    transport_udp_view_t views[TRANSPORT_UDP_RECEIVE_BATCH];
    for (unsigned batch = 0; batch < 32U; batch++) {
      if (!udp_slot_still_open(rt, slot))
        break;
      bool more = false;
      ssize_t count = transport_udp_gro_receive(
          slot->gro, slot->fd, views, TRANSPORT_UDP_RECEIVE_BATCH, &more);
      if (count <= 0)
        break;
      (void)transport_drive_time(rt->transport, mono_ns());
      for (ssize_t i = 0; i < count; i++) {
        if (!udp_slot_still_open(rt, slot))
          return;
        if (views[i].dropped || views[i].truncated) {
          rt->dropped_packets++;
          continue;
        }
        struct sockaddr_storage dst = views[i].destination;
        normalize_udp_dst(&dst, slot);
        uint32_t ifidx = views[i].ifindex ? views[i].ifindex : slot->ifindex;
        (void)transport_drive_receive(rt->transport, slot->id, views[i].data,
                                      views[i].size, &views[i].source, &dst,
                                      ifidx, views[i].ecn);
      }
      if (!more)
        break;
    }
    return;
  }

  transport_udp_datagram_t dgrams[TRANSPORT_UDP_RECEIVE_BATCH];
  for (unsigned batch = 0; batch < 32U; batch++) {
    if (!udp_slot_still_open(rt, slot))
      break;
    ssize_t count = transport_udp_receive_batch(slot->fd, dgrams,
                                                TRANSPORT_UDP_RECEIVE_BATCH);
    if (count <= 0)
      break;
    (void)transport_drive_time(rt->transport, mono_ns());
    for (ssize_t i = 0; i < count; i++) {
      if (!udp_slot_still_open(rt, slot))
        return;
      if (dgrams[i].truncated) {
        rt->dropped_packets++;
        continue;
      }
      struct sockaddr_storage dst = dgrams[i].destination;
      normalize_udp_dst(&dst, slot);
      uint32_t ifidx = dgrams[i].ifindex ? dgrams[i].ifindex : slot->ifindex;
      (void)transport_drive_receive(rt->transport, slot->id, dgrams[i].data,
                                    dgrams[i].size, &dgrams[i].source, &dst,
                                    ifidx, dgrams[i].ecn);
    }
    if ((size_t)count < TRANSPORT_UDP_RECEIVE_BATCH)
      break;
  }
}

static qlinq_vpn_path_state_t map_path_lifecycle(qlinq_path_state_t lc) {
  switch (lc) {
  case QLINQ_PATH_DISCOVERED:
    return QLINQ_VPN_PATH_DISCOVERED;
  case QLINQ_PATH_OPENING:
    return QLINQ_VPN_PATH_OPENING;
  case QLINQ_PATH_VALIDATING:
    return QLINQ_VPN_PATH_VALIDATING;
  case QLINQ_PATH_ACTIVE:
    return QLINQ_VPN_PATH_ACTIVE;
  case QLINQ_PATH_DRAINING:
    return QLINQ_VPN_PATH_DRAINING;
  case QLINQ_PATH_FAILED:
    return QLINQ_VPN_PATH_FAILED;
  default:
    return QLINQ_VPN_PATH_NONE;
  }
}

static void collect_stats_snapshot(qlinq_vpn_runtime_t *rt,
                                   qlinq_vpn_stats_t *out) {
  memset(out, 0, sizeof(*out));
  transport_stats_t ts;
  memset(&ts, 0, sizeof(ts));
  if (rt->transport)
    (void)transport_get_stats(rt->transport, &ts);

  uint32_t active_paths = 0;
  uint32_t min_rtt = 0;
  size_t path_count = 0;
  if (rt->transport) {
    for (size_t i = 0;
         i < TRANSPORT_MAX_PATHS && path_count < QLINQ_VPN_MAX_UPLINKS; i++) {
      transport_path_stats_t ps;
      if (!transport_get_path_stats(rt->transport, i, &ps))
        continue;
      qlinq_vpn_path_stats_t *dst = &out->paths[path_count++];
      dst->state = map_path_lifecycle(ps.state);
      snprintf(dst->local_address, sizeof(dst->local_address), "%s",
               ps.local_address);

      if (strcmp(ps.interface_name, "0.0.0.0") == 0 ||
          strcmp(ps.interface_name, "::") == 0 || !ps.interface_name[0]) {
        if (rt->is_loopback_peer)
          snprintf(dst->interface_name, sizeof(dst->interface_name), "lo");
        else if (rt->default_ifname[0])
          snprintf(dst->interface_name, sizeof(dst->interface_name), "%s",
                   rt->default_ifname);
        else
          snprintf(dst->interface_name, sizeof(dst->interface_name), "primary");
      } else if (strcmp(ps.local_address, "127.0.0.1") == 0 ||
                 strcmp(ps.local_address, "::1") == 0) {
        snprintf(dst->interface_name, sizeof(dst->interface_name), "lo");
      } else {
        snprintf(dst->interface_name, sizeof(dst->interface_name), "%s",
                 ps.interface_name);
      }
      if (!rt->is_loopback_peer && rt->primary_ip[0] &&
          (strcmp(ps.local_address, "0.0.0.0") == 0 ||
           strcmp(ps.local_address, "::") == 0)) {
        snprintf(dst->local_address, sizeof(dst->local_address), "%s",
                 rt->primary_ip);
      }

      dst->tx_bytes = ps.bytes_sent;
      dst->rx_bytes = ps.bytes_received;
      dst->packets_sent = ps.packets_sent;
      dst->packets_acked = ps.packets_acked;
      dst->packets_lost = ps.packets_lost;
      dst->bytes_acked = ps.bytes_acked;
      dst->rtt_ms = ps.smoothed_rtt_ms;
      dst->cwnd_bytes = ps.congestion_window_bytes;
      dst->bytes_in_flight = ps.bytes_in_flight;
      dst->relative_one_way_delay_ms = ps.relative_one_way_delay_ms;
      dst->ewma_latency_ms = ps.ewma_latency_ms;
      dst->uplink_id = ps.uplink_id;
      dst->egress_confined = ps.egress_confined;

      if (ps.state == QLINQ_PATH_ACTIVE) {
        active_paths++;
        if (ps.smoothed_rtt_ms > 0 &&
            (min_rtt == 0 || ps.smoothed_rtt_ms < min_rtt))
          min_rtt = ps.smoothed_rtt_ms;
      }
    }
  }

  out->tx_packets = rt->tx_packets;
  out->tx_bytes = rt->tx_bytes;
  out->rx_packets = rt->rx_packets;
  out->rx_bytes = rt->rx_bytes;
  out->dropped_packets = rt->dropped_packets + ts.ep.egress_packets_dropped;
  out->tx_expired_before_publish = rt->tx_expired_before_publish;
  out->tx_dgram_aged_drops = rt->tx_dgram_aged_drops;
  out->tx_aqm_drops = rt->tx_aqm_drops;
  out->rx_expired_in_tun_ring = rt->rx_expired_in_tun_ring;
  out->fec_recovered = ts.ep.fec_objects_recovered;
  out->fec_decoded = ts.ep.fec_objects_decoded;
  out->fec_lost = ts.ep.fec_objects_lost;
  out->fec_pending_objects = (uint64_t)ts.ep.fec_pending_objects;
  out->fec_oldest_pending_age_ms = ts.ep.fec_oldest_pending_age_ms;
  out->fec_assembly_ms_total = ts.ep.fec_assembly_ms_total;
  out->fec_assembly_ms_max = ts.ep.fec_assembly_ms_max;
  out->datagram_admission_waits = ts.ep.datagram_admission_waits;
  out->datagram_admission_wait_max_ns = ts.ep.datagram_admission_wait_max_ns;
  out->publish_backpressure = ts.ep.publish_backpressure;
  out->stream_egress_bytes = (uint64_t)ts.ep.stream_egress_bytes;
  out->stream_egress_blocked = ts.ep.stream_egress_blocked;
  out->repair_requests_sent = ts.ep.repair_requests_sent;
  out->repair_requests_deferred = ts.ep.repair_requests_deferred;
  out->repair_requests_received = ts.ep.repair_requests_received;
  out->repair_queue_failures = ts.ep.repair_queue_failures;
  out->repair_cache_misses = ts.ep.repair_cache_misses;
  out->repair_build_failures = ts.ep.repair_build_failures;
  out->recovery_cache_backpressure = ts.ep.recovery_cache_backpressure;
  out->recovery_checkpoints_pending =
      (uint64_t)ts.ep.recovery_checkpoints_pending;
  out->recovery_oldest_checkpoint_age_ms =
      ts.ep.recovery_oldest_checkpoint_age_ms;
  out->udp_packets_sent = ts.ep.udp_packets_sent;
  out->udp_bytes_sent = ts.ep.udp_bytes_sent;
  out->udp_would_block = ts.ep.udp_would_block;
  out->udp_send_errors = ts.ep.udp_send_errors;
  out->proactive_source_symbols_sent = ts.ep.proactive_source_symbols_sent;
  out->proactive_source_bytes_sent = ts.ep.proactive_source_bytes_sent;
  out->proactive_parity_symbols_sent = ts.ep.proactive_parity_symbols_sent;
  out->proactive_parity_bytes_sent = ts.ep.proactive_parity_bytes_sent;
  out->reactive_repair_bytes_sent = ts.ep.reactive_repair_bytes_sent;
  out->publish_expired_before_wire = ts.ep.publish_expired_before_wire;
  out->records_expired_at_playout = ts.ep.records_expired_at_playout;
  out->nacks_suppressed_by_deadline = ts.ep.nacks_suppressed_by_deadline;
  out->repairs_suppressed_by_deadline = ts.ep.repairs_suppressed_by_deadline;
  out->media_flows_detected = rt->media_flows_detected;
  out->media_packets_promoted = rt->media_packets_promoted;
  out->reconnects = ts.ep.reconnect_attempts;
  out->rtt_ms = min_rtt;
  out->active_paths = active_paths;
  out->path_count = path_count;
  out->connected = rt->peer_ready;
  transport_conn_stats_t cstats;
  memset(&cstats, 0, sizeof(cstats));
  if (rt->transport && rt->active_conn &&
      transport_get_conn_stats(rt->transport, rt->active_conn, &cstats)) {
    out->multipath_negotiated = cstats.multipath_negotiated;
    out->tls_hybrid = cstats.peer.tls.exchange == QLINQ_TLS_EXCHANGE_HYBRID;
    snprintf(out->tls_group, sizeof(out->tls_group), "%s",
             cstats.peer.tls.selected_group_name);
  }
}

static void sync_session_stats(qlinq_vpn_runtime_t *rt) {
  if (!rt->session || !rt->transport)
    return;
  qlinq_vpn_stats_t snap;
  collect_stats_snapshot(rt, &snap);
  pthread_mutex_lock(&rt->session->mu);
  rt->session->stats = snap;
  pthread_mutex_unlock(&rt->session->mu);
}

static bool key_is_provisioned(const uint8_t key[QLINQ_VPN_KEY_BYTES]) {
  static const uint8_t zero[QLINQ_VPN_KEY_BYTES] = {0};
  return CRYPTO_memcmp(key, zero, QLINQ_VPN_KEY_BYTES) != 0;
}

static bool config_valid(const qlinq_vpn_config_t *cfg, char *err_buf,
                         size_t err_cap) {
  bool valid =
      cfg &&
      (cfg->role == QLINQ_VPN_ROLE_CLIENT ||
       cfg->role == QLINQ_VPN_ROLE_SERVER) &&
      cfg->mtu >= QLINQ_VPN_MIN_MTU && cfg->mtu <= QLINQ_VPN_MAX_MTU &&
      cfg->port != 0 && cfg->mode >= QLINQ_VPN_MODE_FIXEDRATE &&
      cfg->mode <= QLINQ_VPN_MODE_AUTO && cfg->cc >= QLINQ_VPN_CC_BBR &&
      cfg->cc <= QLINQ_VPN_CC_PICO && cfg->pq >= QLINQ_VPN_PQ_CLASSICAL &&
      cfg->pq <= QLINQ_VPN_PQ_REQUIRE_HYBRID &&
      cfg->uplink_count <= QLINQ_VPN_MAX_UPLINKS &&
      (cfg->media_audio_budget_ms <= 60000U ||
       cfg->media_audio_budget_ms == QLINQ_VPN_MEDIA_BUDGET_UNLIMITED) &&
      (cfg->media_video_budget_ms <= 60000U ||
       cfg->media_video_budget_ms == QLINQ_VPN_MEDIA_BUDGET_UNLIMITED) &&
      cfg->media_max_initial_extra_pct <= QLINQ_REPAIR_MAX_PERCENT &&
      cfg->media_max_extra_pct <= QLINQ_REPAIR_MAX_PERCENT &&
      (cfg->media_proactive_confidence == 0U ||
       (cfg->media_proactive_confidence >= 50U &&
        cfg->media_proactive_confidence <= 99U)) &&
      cfg->borrowed_tun_fd >= -1;
  if (valid && cfg->auto_media_lane && cfg->mode != QLINQ_VPN_MODE_AUTO) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "media lane options require auto mode");
    return false;
  }
  if (valid && cfg->media_max_initial_extra_pct != 0U &&
      cfg->media_max_extra_pct != 0U &&
      cfg->media_max_initial_extra_pct > cfg->media_max_extra_pct) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap,
               "media initial repair cap exceeds total repair cap");
    return false;
  }
  if (valid && !key_is_provisioned(cfg->key)) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "VPN key is not provisioned");
    return false;
  }
  if (valid) {
#define TERMINATED(field) memchr(cfg->field, '\0', sizeof(cfg->field))
    valid = TERMINATED(bind_ip) && TERMINATED(server_host) &&
            TERMINATED(tun_name) && TERMINATED(local_tun_ip) &&
            TERMINATED(remote_tun_ip) && TERMINATED(local_tun_ip6) &&
            TERMINATED(remote_tun_ip6) && TERMINATED(ext_if_or_gw);
#undef TERMINATED
    for (size_t i = 0; valid && i < cfg->uplink_count; i++)
      valid = cfg->uplinks[i][0] &&
              memchr(cfg->uplinks[i], '\0', sizeof(cfg->uplinks[i]));
  }
  if (!valid && err_buf && err_cap)
    snprintf(err_buf, err_cap, "invalid VPN configuration");
  return valid;
}

typedef struct {
  pthread_mutex_t mu;
  unsigned int refs;
  int pipe_w;
  char host[256];
  uint16_t port;
  bool ok;
  char numeric_ip[128];
  struct sockaddr_storage addr;
} qlinq_vpn_dns_job_t;

static void dns_job_release(qlinq_vpn_dns_job_t *job) {
  pthread_mutex_lock(&job->mu);
  if (job->pipe_w >= 0) {
    close(job->pipe_w);
    job->pipe_w = -1;
  }
  unsigned int rem = --job->refs;
  pthread_mutex_unlock(&job->mu);
  if (rem == 0) {
    pthread_mutex_destroy(&job->mu);
    free(job);
  }
}

static void *dns_resolve_worker(void *arg) {
  qlinq_vpn_dns_job_t *job = arg;
  char ip[128] = {0};
  struct sockaddr_storage ss;
  memset(&ss, 0, sizeof(ss));
  bool ok = qlinq_vpn_os_resolve_host(job->host, job->port, ip, &ss, NULL);

  pthread_mutex_lock(&job->mu);
  job->ok = ok;
  if (ok) {
    snprintf(job->numeric_ip, sizeof(job->numeric_ip), "%s", ip);
    job->addr = ss;
  }
  if (job->pipe_w >= 0) {
    uint8_t byte = 1;
    (void)write(job->pipe_w, &byte, 1);
    close(job->pipe_w);
    job->pipe_w = -1;
  }
  unsigned int rem = --job->refs;
  pthread_mutex_unlock(&job->mu);
  if (rem == 0) {
    pthread_mutex_destroy(&job->mu);
    free(job);
  }
  return NULL;
}

static bool parse_numeric_host_fast(const char *host, uint16_t port,
                                    char numeric_ip[128],
                                    struct sockaddr_storage *addr_out) {
  char clean[256];
  size_t hlen = strlen(host);
  if (hlen >= 2 && host[0] == '[' && host[hlen - 1] == ']') {
    if (hlen - 2 >= sizeof(clean))
      return false;
    memcpy(clean, host + 1, hlen - 2);
    clean[hlen - 2] = '\0';
  } else {
    if (hlen >= sizeof(clean))
      return false;
    strcpy(clean, host);
  }
  struct in_addr v4;
  if (inet_pton(AF_INET, clean, &v4) == 1) {
    memset(addr_out, 0, sizeof(*addr_out));
    struct sockaddr_in *sin = (struct sockaddr_in *)addr_out;
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    sin->sin_addr = v4;
    snprintf(numeric_ip, 128, "%s", clean);
    return true;
  }
  struct in6_addr v6;
  if (inet_pton(AF_INET6, clean, &v6) == 1 && !strchr(clean, '%')) {
    memset(addr_out, 0, sizeof(*addr_out));
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr_out;
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(port);
    sin6->sin6_addr = v6;
    snprintf(numeric_ip, 128, "%s", clean);
    return true;
  }
  return false;
}

/* returns 1 on resolved, 0 on cancelled, -1 on error, -2 on timeout */
static int resolve_host_cancellable(const char *host, uint16_t port,
                                    qlinq_vpn_session_t *session,
                                    volatile sig_atomic_t *ext_stop,
                                    uint64_t start_ns, uint32_t timeout_ms,
                                    char numeric_ip[128],
                                    struct sockaddr_storage *addr_out) {
  if (!host || !*host)
    return -1;
  if (parse_numeric_host_fast(host, port, numeric_ip, addr_out))
    return 1;

  int pfd[2] = {-1, -1};
  if (pipe(pfd) != 0)
    return -1;
  for (int i = 0; i < 2; i++) {
    if (!qlinq_vpn_os_set_nonblocking(pfd[i]) ||
        fcntl(pfd[i], F_SETFD, FD_CLOEXEC) != 0) {
      close(pfd[0]);
      close(pfd[1]);
      return -1;
    }
  }

  qlinq_vpn_dns_job_t *job = calloc(1, sizeof(*job));
  if (!job || pthread_mutex_init(&job->mu, NULL) != 0) {
    free(job);
    close(pfd[0]);
    close(pfd[1]);
    return -1;
  }
  job->refs = 2U;
  job->pipe_w = pfd[1];
  snprintf(job->host, sizeof(job->host), "%s", host);
  job->port = port;

  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_t th;
  if (pthread_create(&th, &attr, dns_resolve_worker, job) != 0) {
    pthread_attr_destroy(&attr);
    pthread_mutex_destroy(&job->mu);
    free(job);
    close(pfd[0]);
    close(pfd[1]);
    return -1;
  }
  pthread_attr_destroy(&attr);

  int res = -1;
  while (1) {
    if ((ext_stop && *ext_stop) ||
        (session &&
         atomic_load_explicit(&session->stop_flag, memory_order_relaxed))) {
      res = 0;
      break;
    }
    uint64_t elapsed_ms = (mono_ns() - start_ns) / 1000000ULL;
    if (timeout_ms > 0 && elapsed_ms >= timeout_ms) {
      res = -2;
      break;
    }
    int wait_ms = 50;
    if (timeout_ms > 0 && (uint64_t)wait_ms > (timeout_ms - elapsed_ms))
      wait_ms = (int)(timeout_ms - elapsed_ms);

    struct pollfd pfds[2];
    nfds_t nfds = 0;
    pfds[nfds++] = (struct pollfd){.fd = pfd[0], .events = POLLIN};
    if (session && session->wake_fds[0] >= 0)
      pfds[nfds++] =
          (struct pollfd){.fd = session->wake_fds[0], .events = POLLIN};

    int prc = poll(pfds, nfds, wait_ms);
    if (prc > 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
      pthread_mutex_lock(&job->mu);
      bool ok = job->ok;
      if (ok) {
        snprintf(numeric_ip, 128, "%s", job->numeric_ip);
        *addr_out = job->addr;
      }
      pthread_mutex_unlock(&job->mu);
      res = ok ? 1 : -1;
      break;
    }
  }

  dns_job_release(job);
  close(pfd[0]);
  return res;
}

static void clamp_udp_payload_to_if_mtu(const char *ifname, size_t outer_hdr,
                                        size_t *max_udp_payload) {
  uint16_t if_mtu = 0;
  if (ifname && ifname[0] && qlinq_vpn_os_get_if_mtu(ifname, &if_mtu) &&
      if_mtu > outer_hdr && (size_t)if_mtu - outer_hdr < *max_udp_payload) {
    *max_udp_payload = (size_t)if_mtu - outer_hdr;
  }
}

static int run_internal(const qlinq_vpn_config_t *cfg,
                        qlinq_vpn_session_t *session,
                        volatile sig_atomic_t *ext_stop, bool test_only,
                        uint32_t test_timeout_ms, char *err_buf,
                        size_t err_cap) {
  if (err_buf && err_cap)
    err_buf[0] = '\0';
  if (!config_valid(cfg, err_buf, err_cap)) {
    if (!session && !test_only && cfg && cfg->close_borrowed_tun &&
        cfg->borrowed_tun_fd >= 0)
      close(cfg->borrowed_tun_fd);
    return -1;
  }

  qlinq_vpn_runtime_t *rt = calloc(1, sizeof(*rt));
  if (!rt) {
    if (!session && !test_only && cfg->close_borrowed_tun &&
        cfg->borrowed_tun_fd >= 0)
      close(cfg->borrowed_tun_fd);
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "cannot allocate VPN runtime");
    return -1;
  }
  rt->cfg = cfg;
  rt->session = session;
  rt->ext_stop = ext_stop;
  rt->tun_fd = -1;
  rt->test_only = test_only;
  int rc = -1;
  bool os_net_configured = false;
  bool owns_tun = !session && !test_only && cfg->close_borrowed_tun &&
                  cfg->borrowed_tun_fd >= 0;
  qlinq_vpn_os_network_state_t net_state = {0};
  if (!test_only && cfg->borrowed_tun_fd >= 0)
    rt->tun_fd = cfg->borrowed_tun_fd;

  if (cfg->role == QLINQ_VPN_ROLE_SERVER) {
    rt->has_peer_v4 = inet_pton(AF_INET, cfg->remote_tun_ip, &rt->peer_v4) == 1;
    char peer6[64];
    snprintf(peer6, sizeof(peer6), "%s", cfg->remote_tun_ip6);
    if (!peer6[0])
      (void)qlinq_vpn_derive_ipv6_from_ipv4(cfg->remote_tun_ip, peer6);
    rt->has_peer_v6 = peer6[0] && inet_pton(AF_INET6, peer6, &rt->peer_v6) == 1;
  }

  if (cfg->mode == QLINQ_VPN_MODE_AUTO) {
    rt->lane_count = cfg->auto_media_lane ? 3U : 2U;
    rt->lanes[0].track.type = MOQ_TRACK_DATA;
    rt->lanes[0].track.flags = MOQ_TRACK_FLAG_RELIABLE;
    snprintf(rt->lanes[0].track.name, sizeof(rt->lanes[0].track.name), "%s",
             cfg->auto_media_lane ? QLINQ_VPN_AUTO_MEDIA_STREAM_TRACK_NAME
                                  : QLINQ_VPN_AUTO_STREAM_TRACK_NAME);
    rt->lanes[1].track.type = MOQ_TRACK_DATA;
    rt->lanes[1].track.flags = 0;
    snprintf(rt->lanes[1].track.name, sizeof(rt->lanes[1].track.name), "%s",
             cfg->auto_media_lane ? QLINQ_VPN_AUTO_MEDIA_DGRAM_TRACK_NAME
                                  : QLINQ_VPN_AUTO_DGRAM_TRACK_NAME);
    if (cfg->auto_media_lane) {
      rt->lanes[2].track.type = MOQ_TRACK_DATA;
      rt->lanes[2].track.flags = MOQ_TRACK_FLAG_FEC_ENABLED;
      snprintf(rt->lanes[2].track.name, sizeof(rt->lanes[2].track.name), "%s",
               QLINQ_VPN_AUTO_MEDIA_TRACK_NAME);
    }
    rt->probe_track = rt->lanes[0].track;
    snprintf(rt->probe_track.name, sizeof(rt->probe_track.name), "%s",
             cfg->auto_media_lane ? QLINQ_VPN_AUTO_MEDIA_PROBE_TRACK_NAME
                                  : QLINQ_VPN_AUTO_PROBE_TRACK_NAME);
  } else {
    rt->lane_count = 1U;
    rt->lanes[0].track.type = MOQ_TRACK_DATA;
    snprintf(rt->lanes[0].track.name, sizeof(rt->lanes[0].track.name), "%s",
             QLINQ_VPN_TRACK_NAME);
    switch (cfg->mode) {
    case QLINQ_VPN_MODE_FIXEDRATE:
      rt->lanes[0].track.flags = MOQ_TRACK_FLAG_FEC_ENABLED;
      break;
    case QLINQ_VPN_MODE_RATELESS:
      rt->lanes[0].track.flags =
          MOQ_TRACK_FLAG_FEC_ENABLED | MOQ_TRACK_FLAG_FEC_RATELESS;
      break;
    case QLINQ_VPN_MODE_RELIABLE:
      rt->lanes[0].track.flags = MOQ_TRACK_FLAG_RELIABLE;
      break;
    case QLINQ_VPN_MODE_DATAGRAM:
    default:
      rt->lanes[0].track.flags = 0;
      break;
    }
    rt->probe_track = rt->lanes[0].track;
    snprintf(rt->probe_track.name, sizeof(rt->probe_track.name), "%s",
             QLINQ_VPN_PROBE_TRACK_NAME);
  }

  uint64_t start_ns = mono_ns();
  update_state(rt, QLINQ_VPN_STATE_STARTING, "initializing");

  char remote_ip[128] = {0};
  struct sockaddr_storage remote_ss;
  memset(&remote_ss, 0, sizeof(remote_ss));
  if (cfg->role == QLINQ_VPN_ROLE_CLIENT) {
    uint32_t dns_timeout_ms = test_only ? test_timeout_ms : 10000U;
    int drc = resolve_host_cancellable(cfg->server_host, cfg->port, session,
                                       ext_stop, start_ns, dns_timeout_ms,
                                       remote_ip, &remote_ss);
    if (drc == 0) {
      rc = 0;
      goto cleanup;
    }
    if (drc < 0) {
      if (err_buf && err_cap) {
        if (drc == -2 && test_only)
          snprintf(err_buf, err_cap, "handshake timed out after %u ms",
                   test_timeout_ms);
        else if (drc == -2)
          snprintf(err_buf, err_cap, "DNS resolution timed out for '%s'",
                   cfg->server_host);
        else
          snprintf(err_buf, err_cap, "cannot resolve server host '%s'",
                   cfg->server_host);
      }
      update_state(rt, QLINQ_VPN_STATE_FAILED,
                   drc == -2 ? "DNS resolution timed out"
                             : "DNS resolution failed");
      goto cleanup;
    }
    rt->remote_addr = remote_ss;
    rt->remote_addr_len = remote_ss.ss_family == AF_INET
                              ? (socklen_t)sizeof(struct sockaddr_in)
                              : (socklen_t)sizeof(struct sockaddr_in6);
    rt->is_loopback_peer =
        (strcmp(remote_ip, "127.0.0.1") == 0 || strcmp(remote_ip, "::1") == 0);
    if (session) {
      pthread_mutex_lock(&session->mu);
      if (!session->resolved_ip_ready) {
        snprintf(session->resolved_ip, sizeof(session->resolved_ip), "%s",
                 remote_ip);
        session->resolved_ip_ready = true;
      }
      pthread_mutex_unlock(&session->mu);
    }
  }

  if (!qlinq_vpn_credentials_create(cfg->key, cfg->role, &rt->creds, err_buf,
                                    err_cap)) {
    update_state(rt, QLINQ_VPN_STATE_FAILED, "credential derivation failed");
    goto cleanup;
  }

  if (!test_only) {
    if (cfg->borrowed_tun_fd >= 0) {
      rt->tun_fd = cfg->borrowed_tun_fd;
      if (!qlinq_vpn_os_set_nonblocking(rt->tun_fd)) {
        if (err_buf && err_cap)
          snprintf(err_buf, err_cap,
                   "cannot configure borrowed TUN descriptor");
        goto cleanup;
      }
      if (cfg->tun_name[0] && strcmp(cfg->tun_name, "auto") != 0)
        snprintf(rt->tun_ifname, sizeof(rt->tun_ifname), "%.*s",
                 (int)(sizeof(rt->tun_ifname) - 1), cfg->tun_name);
      else
        (void)qlinq_vpn_os_tun_query_name(rt->tun_fd, rt->tun_ifname);
      if (rt->tun_ifname[0])
        (void)qlinq_vpn_os_tun_set_txqlen(rt->tun_ifname,
                                          QLINQ_VPN_DEFAULT_TUN_TXQLEN);
    } else if (cfg->configure_os_network) {
      rt->tun_fd = qlinq_vpn_os_tun_create(rt->tun_ifname, cfg->tun_name);
      if (rt->tun_fd < 0) {
        if (err_buf && err_cap)
          snprintf(err_buf, err_cap, "cannot create TUN device: %s",
                   strerror(errno));
        update_state(rt, QLINQ_VPN_STATE_FAILED, "TUN creation failed");
        goto cleanup;
      }
      owns_tun = true;
      if (!qlinq_vpn_os_set_nonblocking(rt->tun_fd)) {
        if (err_buf && err_cap)
          snprintf(err_buf, err_cap, "cannot configure TUN descriptor");
        goto cleanup;
      }
      if (!qlinq_vpn_os_setup_network(cfg, rt->tun_ifname, remote_ip,
                                      &net_state, err_buf, err_cap)) {
        update_state(rt, QLINQ_VPN_STATE_FAILED, "OS routing setup failed");
        goto cleanup;
      }
      os_net_configured = true;
    }
    if (rt->tun_fd >= 0 || session != NULL) {
      rt->fq.pool = malloc(FQ_POOL_CAP * sizeof(*rt->fq.pool));
      if (!rt->fq.pool) {
        if (err_buf && err_cap)
          snprintf(err_buf, err_cap, "cannot allocate TUN packet queue");
        update_state(rt, QLINQ_VPN_STATE_FAILED, "TUN queue allocation failed");
        goto cleanup;
      }
      fq_init(&rt->fq);
    }
    if (session && rt->tun_ifname[0]) {
      pthread_mutex_lock(&session->mu);
      if (!session->active_tun_name_ready) {
        snprintf(session->active_tun_name, sizeof(session->active_tun_name),
                 "%s", rt->tun_ifname);
        session->active_tun_name_ready = true;
      }
      pthread_mutex_unlock(&session->mu);
    }
  }

  char bind_host[128];
  if (cfg->bind_ip[0] && strcmp(cfg->bind_ip, "auto") != 0) {
    snprintf(bind_host, sizeof(bind_host), "%s", cfg->bind_ip);
  } else if (cfg->role == QLINQ_VPN_ROLE_CLIENT &&
             remote_ss.ss_family == AF_INET6) {
    snprintf(bind_host, sizeof(bind_host), "::");
  } else {
    snprintf(bind_host, sizeof(bind_host), "0.0.0.0");
  }

  transport_drive_host_t dhost = {
      .context = rt,
      .initial_time_ns = mono_ns(),
      .supports_egress_confinement = true,
      .open = host_open,
      .close = host_close,
      .send = host_send,
      .input_pending = host_input_pending,
      .monotonic_ns = host_mono_ns,
      .wall_time_ms = host_wall_ms,
      .random_bytes = host_rand,
      .writable = host_writable,
  };

  qlinq_congestion_control_t cc_val = QLINQ_CC_BBR;
  qlinq_pacing_t pacing_val = QLINQ_PACING_ENABLED;
  switch (cfg->cc) {
  case QLINQ_VPN_CC_CUBIC:
    cc_val = QLINQ_CC_CUBIC;
    break;
  case QLINQ_VPN_CC_RENO:
    cc_val = QLINQ_CC_RENO;
    break;
  case QLINQ_VPN_CC_PICO:
    cc_val = QLINQ_CC_PICO;
    break;
  case QLINQ_VPN_CC_BBR:
  default:
    cc_val = QLINQ_CC_BBR;
    break;
  }

  qlinq_tls_group_policy_t tls_policy = QLINQ_TLS_GROUP_CLASSICAL;
  if (cfg->pq == QLINQ_VPN_PQ_PREFER_HYBRID)
    tls_policy = QLINQ_TLS_GROUP_PREFER_HYBRID;
  else if (cfg->pq == QLINQ_VPN_PQ_REQUIRE_HYBRID)
    tls_policy = QLINQ_TLS_GROUP_REQUIRE_HYBRID;

  const char *uplink_ptrs[QLINQ_VPN_MAX_UPLINKS];
  size_t uplink_n = cfg->uplink_count <= QLINQ_VPN_MAX_UPLINKS
                        ? cfg->uplink_count
                        : QLINQ_VPN_MAX_UPLINKS;
  for (size_t i = 0; i < uplink_n; i++)
    uplink_ptrs[i] = cfg->uplinks[i];

  bool enable_mp = cfg->multipath && !test_only;
  transport_config_t tcfg = {
      .ep =
          {
              .bind_addresses = {bind_host},
              .bind_address_count = 1,
              .port = cfg->port,
              .idle_timeout_ms = 30000,
              .path_probe_interval_ms = 5000,
              .receive_object_timeout_ms =
                  cfg->mode == QLINQ_VPN_MODE_RATELESS ? 2000 : 250,
              .reconnect_enabled =
                  (cfg->role == QLINQ_VPN_ROLE_CLIENT && !test_only),
              .reconnect_initial_delay_ms = 250,
              .reconnect_max_delay_ms = 10000,
              .security =
                  {
                      .verify_peer = true,
                      .tls_group_policy = tls_policy,
                      .certificate_pem = {rt->creds.cert_pem,
                                          rt->creds.cert_pem_len},
                      .private_key_pem = {rt->creds.key_pem,
                                          rt->creds.key_pem_len},
                      .trust_store_pem = {rt->creds.ca_cert_pem,
                                          rt->creds.ca_cert_pem_len},
                      .peer_spki_sha256 =
                          {rt->creds.expected_peer_spki_sha256,
                           sizeof(rt->creds.expected_peer_spki_sha256)},
                      .tls_server_name = cfg->role == QLINQ_VPN_ROLE_CLIENT
                                             ? QLINQ_VPN_TLS_SERVER_NAME
                                             : NULL,
                  },
              .repair_mode = QLINQ_REPAIR_AUTO,
              .congestion_control = cc_val,
              .pacing = pacing_val,
              .multihome = enable_mp,
          },
      .callback = on_transport_event,
      .user_data = rt,
      .log_callback = on_transport_log,
      .log_user_data = rt,
      .interface_callback = enable_mp ? iface_filter_cb : NULL,
      .interface_user_data = enable_mp ? rt : NULL,
      .drive_host = &dhost,
  };
  bool is_loopback_bind =
      (strcmp(bind_host, "127.0.0.1") == 0 || strcmp(bind_host, "::1") == 0);
  if (cfg->role == QLINQ_VPN_ROLE_CLIENT && !test_only && !rt->is_loopback_peer)
    refresh_primary_egress_label(rt);
  if (!rt->default_ifname[0] && !rt->is_loopback_peer && !is_loopback_bind)
    (void)qlinq_vpn_os_default_ext_if(rt->default_ifname);

  bool is_ipv6_outer = (cfg->role == QLINQ_VPN_ROLE_CLIENT)
                           ? (remote_ss.ss_family == AF_INET6)
                           : (strchr(bind_host, ':') != NULL);
  size_t outer_hdr = is_ipv6_outer ? 48U : 28U;
  size_t max_udp_payload = is_ipv6_outer ? 1452U : 1472U;
  if (!rt->is_loopback_peer && !is_loopback_bind) {
    clamp_udp_payload_to_if_mtu(rt->default_ifname, outer_hdr,
                                &max_udp_payload);
    if (strcmp(cfg->ext_if_or_gw, "auto") != 0)
      clamp_udp_payload_to_if_mtu(cfg->ext_if_or_gw, outer_hdr,
                                  &max_udp_payload);
    if (enable_mp) {
      for (size_t i = 0; i < uplink_n; i++)
        clamp_udp_payload_to_if_mtu(uplink_ptrs[i], outer_hdr,
                                    &max_udp_payload);
    }
    if (max_udp_payload < 1200U)
      max_udp_payload = 1200U;
  }

  tcfg.ep.limits.max_udp_payload_bytes = max_udp_payload;
  tcfg.ep.limits.max_egress_packets_per_socket = 4096U;
  tcfg.ep.limits.max_egress_bytes_per_socket = 8U * 1024U * 1024U;
  tcfg.ep.limits.max_stream_egress_bytes = 16U * 1024U * 1024U;
  tcfg.ep.limits.max_total_stream_egress_bytes = 64U * 1024U * 1024U;
  tcfg.ep.limits.max_stream_unsent_bytes = 384U * 1024U;
  if (cfg->mode == QLINQ_VPN_MODE_RATELESS) {
    tcfg.ep.limits.max_recovery_cache_bytes = 32U * 1024U * 1024U;
    tcfg.ep.limits.max_active_receive_objects_per_peer = 1024U;
  }
  if (enable_mp && uplink_n > 0) {
    for (size_t i = 0; i < uplink_n; i++) {
      tcfg.ep.path_interface_names[i] = uplink_ptrs[i];
      tcfg.ep.uplink_policies[i].priority = cfg->uplink_priorities[i];
      tcfg.ep.uplink_policies[i].max_bytes_per_second =
          cfg->uplink_max_bytes_per_sec[i];
    }
    tcfg.ep.path_interface_count = uplink_n;
  } else if (!enable_mp && uplink_n > 0 && !is_loopback_bind &&
             !rt->is_loopback_peer) {
    /* keep path_interface_count == 0 so --no-multipath stays single-path,
     * applying only the policy matching the sending socket's interface */
    char primary_if[IFNAMSIZ] = {0};
    if (is_wildcard_bind_spec(bind_host)) {
      snprintf(primary_if, sizeof(primary_if), "%s", rt->default_ifname);
    } else {
      struct sockaddr_storage bind_ss = {0};
      struct in_addr v4;
      struct in6_addr v6;
      if (inet_pton(AF_INET, bind_host, &v4) == 1) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&bind_ss;
        sin->sin_family = AF_INET;
        sin->sin_addr = v4;
        (void)resolve_ifname_for_addr((const struct sockaddr *)&bind_ss,
                                      primary_if);
      } else if (inet_pton(AF_INET6, bind_host, &v6) == 1) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&bind_ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = v6;
        (void)resolve_ifname_for_addr((const struct sockaddr *)&bind_ss,
                                      primary_if);
      }
    }
    if (primary_if[0]) {
      for (size_t i = 0; i < uplink_n; i++) {
        if (strcmp(cfg->uplinks[i], primary_if) == 0) {
          tcfg.ep.uplink_policies[0].priority = cfg->uplink_priorities[i];
          tcfg.ep.uplink_policies[0].max_bytes_per_second =
              cfg->uplink_max_bytes_per_sec[i];
          break;
        }
      }
    }
  }

  if (cfg->role == QLINQ_VPN_ROLE_CLIENT) {
    tcfg.ep.remote_addresses[0] = remote_ip;
    tcfg.ep.remote_address_count = 1;
  }

  rt->transport = transport_drive_create(&tcfg);
  /* cleanse and release in-memory PEM buffers once transport has loaded them */
  qlinq_vpn_credentials_clear_pem(&rt->creds);

  if (!rt->transport) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "failed to initialize qlinq QUIC transport");
    update_state(rt, QLINQ_VPN_STATE_FAILED, "transport init failed");
    goto cleanup;
  }

  if (cfg->mode == QLINQ_VPN_MODE_RATELESS) {
    /* hybrid adaptive ARQ: P_0=0 on clean links, light proactive FEC under
     * loss, SACK for small drops and rateless IR for bursts */
    qlinq_repair_policy_t rpol;
    qlinq_repair_policy_init(&rpol);
    rpol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE |
                   QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_RACK;
    rpol.proactive_confidence = 95.0;
    rpol.reactive_repair = true;
    rpol.max_initial_extra_percent = 15U;
    rpol.rack_repair = true;
    if (!transport_set_track_repair_policy(rt->transport, &rt->lanes[0].track,
                                           &rpol)) {
      if (err_buf && err_cap)
        snprintf(err_buf, err_cap,
                 "failed to configure rateless HARQ repair policy");
      update_state(rt, QLINQ_VPN_STATE_FAILED, "rateless policy init failed");
      goto cleanup;
    }
  } else if (cfg->mode == QLINQ_VPN_MODE_AUTO && cfg->auto_media_lane) {
    uint32_t init_pct = cfg->media_max_initial_extra_pct
                            ? cfg->media_max_initial_extra_pct
                            : 25U;
    uint32_t max_pct =
        cfg->media_max_extra_pct ? cfg->media_max_extra_pct : 100U;
    if (init_pct > max_pct)
      init_pct = max_pct;
    uint8_t conf =
        cfg->media_proactive_confidence ? cfg->media_proactive_confidence : 95U;
    qlinq_repair_policy_t mpol;
    qlinq_repair_policy_init(&mpol);
    mpol.present = QLINQ_REPAIR_CONFIDENCE | QLINQ_REPAIR_REACTIVE |
                   QLINQ_REPAIR_MAX_INITIAL_EXTRA | QLINQ_REPAIR_MAX_EXTRA |
                   QLINQ_REPAIR_RACK;
    mpol.proactive_confidence = (double)conf;
    mpol.reactive_repair = true;
    mpol.max_initial_extra_percent = init_pct;
    mpol.max_extra_percent = max_pct;
    mpol.rack_repair = true;
    if (!transport_set_track_repair_policy(rt->transport, &rt->lanes[2].track,
                                           &mpol)) {
      if (err_buf && err_cap)
        snprintf(err_buf, err_cap,
                 "failed to configure auto/media repair policy");
      update_state(rt, QLINQ_VPN_STATE_FAILED, "media policy init failed");
      goto cleanup;
    }
  }

  if (cfg->role == QLINQ_VPN_ROLE_SERVER)
    update_state(rt, QLINQ_VPN_STATE_CONNECTED, "listening");

  if (cfg->role == QLINQ_VPN_ROLE_CLIENT && !test_only) {
    if (cfg->multipath)
      discover_multipath_interfaces(rt);
    else if (!rt->default_ifname[0])
      refresh_primary_egress_label(rt);
  }

  uint64_t loop_start_ns = mono_ns();
  uint64_t last_stats_ns = loop_start_ns;
  uint64_t last_cb_ns = loop_start_ns;
  uint64_t last_ifscan_ns = loop_start_ns;

  while (1) {
    if ((ext_stop && *ext_stop) ||
        (session &&
         atomic_load_explicit(&session->stop_flag, memory_order_relaxed)) ||
        rt->fatal_failed) {
      if (rt->fatal_failed && err_buf && err_cap && !err_buf[0])
        snprintf(err_buf, err_cap, "%s",
                 rt->fatal_reason[0] ? rt->fatal_reason
                                     : "peer authentication failed");
      rc = rt->fatal_failed ? -1 : 0;
      break;
    }

    uint64_t now = mono_ns();
    if (test_only) {
      if (rt->peer_ready) {
        rc = 0;
        break;
      }
      if ((now - start_ns) / 1000000ULL >= test_timeout_ms) {
        if (err_buf && err_cap)
          snprintf(err_buf, err_cap, "handshake timed out after %u ms",
                   test_timeout_ms);
        rc = -1;
        break;
      }
    }

    (void)transport_drive_tick(rt->transport, now);
    check_client_closing_error(rt);
    if (rt->fatal_failed)
      continue;

    /* move injected packets into fq-codel so flows stay isolated per lane */
    bool inject_pending = false;
    if (session && rt->fq.pool) {
      pthread_mutex_lock(&session->mu);
      while (session->inject_count > 0 && rt->fq.free_top > 0) {
        qlinq_vpn_pkt_slot_t *slot =
            &session->inject_ring[session->inject_head];
        fq_enqueue(rt, slot->data, slot->len, slot->ts_ns);
        session->inject_head = (session->inject_head + 1U) % INJECT_RING_CAP;
        session->inject_count--;
      }
      inject_pending = (session->inject_count > 0);
      pthread_mutex_unlock(&session->mu);
    }

    /* drain queued fq-codel packets as QUIC stream BQL window opens */
    if (rt->fq.pool && rt->fq.total_queued > 0)
      (void)fq_drain_to_transport(rt);

    if (rt->tun_tx_count > 0)
      flush_tun_tx_ring(rt);

    if (now - last_stats_ns >= 250000000ULL) {
      sync_session_stats(rt);
      last_stats_ns = now;
    }
    if (cfg->stats_cb && cfg->stats_interval_ms > 0 &&
        (now - last_cb_ns) >= (uint64_t)cfg->stats_interval_ms * 1000000ULL) {
      qlinq_vpn_stats_t snap;
      collect_stats_snapshot(rt, &snap);
      cfg->stats_cb(&snap, cfg->stats_user_data);
      last_cb_ns = now;
    }
    if (cfg->role == QLINQ_VPN_ROLE_CLIENT && !test_only &&
        now - last_ifscan_ns >= 5000000000ULL) {
      if (cfg->multipath)
        discover_multipath_interfaces(rt);
      else if (cfg->uplink_count > 0 && !rt->is_loopback_peer)
        refresh_primary_egress_label(rt);
      last_ifscan_ns = now;
    }

    struct pollfd pfds[TRANSPORT_MAX_PATHS + 2];
    uint64_t polled_ids[TRANSPORT_MAX_PATHS];
    size_t polled_socket_count = rt->socket_count;
    size_t nfds = 0;
    for (size_t i = 0; i < rt->socket_count; i++) {
      polled_ids[i] = rt->sockets[i].id;
      pfds[nfds++] = (struct pollfd){.fd = rt->sockets[i].fd, .events = POLLIN};
    }
    int tun_pfd_idx = -1;
    if (rt->tun_fd >= 0) {
      short tun_ev = 0;
      if (rt->fq.pool && rt->peer_ready)
        tun_ev |= POLLIN;
      if (rt->tun_tx_count > 0)
        tun_ev |= POLLOUT;
      tun_pfd_idx = (int)nfds;
      pfds[nfds++] = (struct pollfd){.fd = rt->tun_fd, .events = tun_ev};
    }
    int wake_pfd_idx = -1;
    if (session && session->wake_fds[0] >= 0) {
      wake_pfd_idx = (int)nfds;
      pfds[nfds++] =
          (struct pollfd){.fd = session->wake_fds[0], .events = POLLIN};
    }

    int timeout_ms = 25;
    int64_t next_deadline = transport_get_first_timeout(rt->transport);
    int64_t cur_ms = (int64_t)(mono_ns() / 1000000ULL);
    if (next_deadline <= cur_ms) {
      timeout_ms = 0;
    } else if (next_deadline - cur_ms < 50) {
      timeout_ms = (int)(next_deadline - cur_ms);
    } else {
      timeout_ms = 50;
    }
    if ((rt->fq.total_queued > 0 || inject_pending) && timeout_ms > 1)
      timeout_ms = 1;
    for (size_t i = 0; i < rt->socket_count; i++) {
      if (rt->sockets[i].gro && transport_udp_gro_pending(rt->sockets[i].gro)) {
        timeout_ms = 0;
        break;
      }
    }

    int prc = poll(pfds, (nfds_t)nfds, timeout_ms);
    bool drained_udp = false;
    for (size_t i = 0; i < polled_socket_count; i++) {
      bool readable = prc > 0 && (pfds[i].revents & POLLIN);
      for (size_t j = 0; j < rt->socket_count; j++) {
        if (rt->sockets[j].id == polled_ids[i]) {
          if (readable || (rt->sockets[j].gro &&
                           transport_udp_gro_pending(rt->sockets[j].gro))) {
            drain_udp_socket(rt, j);
            drained_udp = true;
          }
          break;
        }
      }
    }
    if (drained_udp)
      (void)transport_drive_tick(rt->transport, mono_ns());
    if (prc > 0) {
      if (wake_pfd_idx >= 0 && (pfds[wake_pfd_idx].revents & POLLIN)) {
        uint8_t tmp[64];
        while (read(session->wake_fds[0], tmp, sizeof(tmp)) > 0) {
        }
      }
      check_client_closing_error(rt);
      if (rt->fatal_failed)
        continue;
      if (tun_pfd_idx >= 0) {
        short trev = pfds[tun_pfd_idx].revents;
        if (trev & POLLOUT)
          flush_tun_tx_ring(rt);
        if ((trev & POLLIN) && !rt->tun_failed) {
          uint8_t pkt[QLINQ_VPN_MAX_PACKET_SIZE];
          uint64_t rnow = mono_ns();
          for (unsigned b = 0; b < 512U; b++) {
            ssize_t n = qlinq_vpn_os_tun_read(rt->tun_fd, pkt, sizeof(pkt));
            if (n == 0) {
              rt->tun_failed = true;
              break;
            }
            if (n < 0) {
              if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                rt->tun_failed = true;
              break;
            }
            fq_enqueue(rt, pkt, (size_t)n, rnow);
          }
          (void)fq_drain_to_transport(rt);
        }
        if (trev & (POLLHUP | POLLERR | POLLNVAL))
          rt->tun_failed = true;
      }
      if (rt->tun_failed) {
        if (owns_tun && rt->tun_fd >= 0) {
          close(rt->tun_fd);
          owns_tun = false;
        }
        rt->tun_fd = -1;
        if (err_buf && err_cap && !err_buf[0])
          snprintf(err_buf, err_cap, "TUN device detached");
        update_state(rt, QLINQ_VPN_STATE_FAILED, "TUN device detached");
        rc = -1;
        break;
      }
    } else if (prc < 0 && errno != EINTR) {
      if (err_buf && err_cap)
        snprintf(err_buf, err_cap, "poll failed: %s", strerror(errno));
      rc = -1;
      break;
    }
  }

  if (rt->transport) {
    (void)transport_publish_flush(rt->transport);
    transport_shutdown(rt->transport, "session-stop");
    for (int i = 0; i < 4 && !transport_is_drained(rt->transport); i++) {
      (void)transport_drive_tick(rt->transport,
                                 mono_ns() + (uint64_t)i * 1000000ULL);
    }
    sync_session_stats(rt);
  }

cleanup:
  rt->peer_ready = false;
  sync_session_stats(rt);
  if (rt->transport) {
    transport_destroy(rt->transport);
    rt->transport = NULL;
  }
  for (size_t i = 0; i < rt->socket_count; i++)
    close(rt->sockets[i].fd);
  if (os_net_configured || net_state.applied) {
    for (int attempt = 0; attempt < 3; attempt++) {
      if (qlinq_vpn_os_teardown_network(cfg, rt->tun_ifname, remote_ip,
                                        &net_state))
        break;
      struct timespec nap = {.tv_sec = 0, .tv_nsec = 25000000L};
      nanosleep(&nap, NULL);
    }
    if (net_state.applied != 0) {
      emit_log(rt, 2, "residual OS routing or firewall state remains (0x%x)",
               net_state.applied);
      if (err_buf && err_cap && !err_buf[0])
        snprintf(err_buf, err_cap,
                 "failed to clean up all OS routing or firewall rules");
      rc = -1;
    }
  }
  if (owns_tun && rt->tun_fd >= 0)
    close(rt->tun_fd);
  if (rc == 0)
    update_state(rt, QLINQ_VPN_STATE_STOPPED, "stopped");
  else
    update_state(rt, QLINQ_VPN_STATE_FAILED,
                 err_buf && err_cap && err_buf[0] ? err_buf : "session failed");
  qlinq_vpn_credentials_destroy(&rt->creds);
  free(rt->fq.pool);
  free(rt);
  return rc;
}

int qlinq_vpn_run(const qlinq_vpn_config_t *cfg,
                  volatile sig_atomic_t *stop_flag, char *err_buf,
                  size_t err_cap) {
  return run_internal(cfg, NULL, stop_flag, false, 0, err_buf, err_cap);
}

int qlinq_vpn_client_test(const qlinq_vpn_config_t *cfg, uint32_t timeout_ms,
                          char *err_buf, size_t err_cap) {
  if (!cfg || cfg->role != QLINQ_VPN_ROLE_CLIENT) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "test mode requires a client configuration");
    return -1;
  }
  return run_internal(cfg, NULL, NULL, true, timeout_ms ? timeout_ms : 5000U,
                      err_buf, err_cap);
}

static void *session_worker(void *arg) {
  qlinq_vpn_session_t *s = arg;
  char err[256] = {0};
  int rc = run_internal(&s->cfg, s, NULL, false, 0, err, sizeof(err));
  if (s->cfg.close_borrowed_tun && s->cfg.borrowed_tun_fd >= 0)
    close(s->cfg.borrowed_tun_fd);
  if (rc != 0) {
    pthread_mutex_lock(&s->mu);
    bool notify = s->state != QLINQ_VPN_STATE_FAILED;
    if (!s->last_error[0])
      snprintf(s->last_error, sizeof(s->last_error), "%s",
               err[0] ? err : "session failed");
    s->state = QLINQ_VPN_STATE_FAILED;
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
    if (notify && s->cfg.state_cb)
      s->cfg.state_cb(QLINQ_VPN_STATE_FAILED, s->last_error,
                      s->cfg.state_user_data);
  }
  return NULL;
}

qlinq_vpn_session_t *qlinq_vpn_session_start(const qlinq_vpn_config_t *cfg,
                                             char *err_buf, size_t err_cap) {
  if (err_buf && err_cap)
    err_buf[0] = '\0';
  if (!config_valid(cfg, err_buf, err_cap))
    return NULL;
  qlinq_vpn_session_t *s = calloc(1, sizeof(*s));
  if (!s) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "cannot allocate VPN session");
    return NULL;
  }
  s->cfg = *cfg;
  atomic_init(&s->stop_flag, false);
  s->wake_fds[0] = -1;
  s->wake_fds[1] = -1;
  if (pthread_mutex_init(&s->mu, NULL) != 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "pthread_mutex_init failed");
    OPENSSL_cleanse(s, sizeof(*s));
    free(s);
    return NULL;
  }
  if (pthread_cond_init(&s->cv, NULL) != 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "pthread_cond_init failed");
    pthread_mutex_destroy(&s->mu);
    OPENSSL_cleanse(s, sizeof(*s));
    free(s);
    return NULL;
  }
  if (pipe(s->wake_fds) != 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "pipe failed: %s", strerror(errno));
    goto fail;
  }
  for (size_t i = 0; i < 2; i++) {
    if (!qlinq_vpn_os_set_nonblocking(s->wake_fds[i]) ||
        fcntl(s->wake_fds[i], F_SETFD, FD_CLOEXEC) != 0) {
      if (err_buf && err_cap)
        snprintf(err_buf, err_cap, "cannot configure session wake pipe");
      goto fail;
    }
  }
  s->state = QLINQ_VPN_STATE_STARTING;

  if (pthread_create(&s->thread, NULL, session_worker, s) != 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "pthread_create failed");
    goto fail;
  }
  s->thread_started = true;
  return s;

fail:
  if (s->wake_fds[0] >= 0)
    close(s->wake_fds[0]);
  if (s->wake_fds[1] >= 0)
    close(s->wake_fds[1]);
  pthread_cond_destroy(&s->cv);
  pthread_mutex_destroy(&s->mu);
  OPENSSL_cleanse(s, sizeof(*s));
  free(s);
  return NULL;
}

bool qlinq_vpn_session_wait_connected(qlinq_vpn_session_t *s,
                                      uint32_t timeout_ms, char *err_buf,
                                      size_t err_cap) {
  if (!s)
    return false;
  struct timespec dl;
  clock_gettime(CLOCK_REALTIME, &dl);
  dl.tv_sec += timeout_ms / 1000U;
  dl.tv_nsec += (long)(timeout_ms % 1000U) * 1000000L;
  if (dl.tv_nsec >= 1000000000L) {
    dl.tv_sec++;
    dl.tv_nsec -= 1000000000L;
  }

  pthread_mutex_lock(&s->mu);
  while (s->state == QLINQ_VPN_STATE_STARTING ||
         s->state == QLINQ_VPN_STATE_RECONNECTING) {
    if (atomic_load_explicit(&s->stop_flag, memory_order_relaxed) ||
        pthread_cond_timedwait(&s->cv, &s->mu, &dl) != 0)
      break;
  }
  bool ok = s->state == QLINQ_VPN_STATE_CONNECTED &&
            !atomic_load_explicit(&s->stop_flag, memory_order_relaxed);
  if (!ok && err_buf && err_cap) {
    snprintf(err_buf, err_cap, "%s",
             s->last_error[0] ? s->last_error : "connection timed out");
  }
  pthread_mutex_unlock(&s->mu);
  return ok;
}

bool qlinq_vpn_session_inject_packet(qlinq_vpn_session_t *s, const uint8_t *pkt,
                                     size_t len) {
  if (!s || !pkt || len == 0 || len > QLINQ_VPN_MAX_PACKET_SIZE)
    return false;
  uint64_t inj_now = mono_ns();

  pthread_mutex_lock(&s->mu);
  if (atomic_load_explicit(&s->stop_flag, memory_order_relaxed) ||
      s->state == QLINQ_VPN_STATE_FAILED ||
      s->state == QLINQ_VPN_STATE_STOPPED ||
      s->inject_count >= INJECT_RING_CAP) {
    pthread_mutex_unlock(&s->mu);
    return false;
  }
  qlinq_vpn_pkt_slot_t *slot = &s->inject_ring[s->inject_tail];
  memcpy(slot->data, pkt, len);
  slot->len = len;
  slot->ts_ns = inj_now;
  slot->expires_at_ns = 0ULL;
  slot->deadline_mode = QLINQ_DEADLINE_INHERIT;
  s->inject_tail = (s->inject_tail + 1U) % INJECT_RING_CAP;
  bool need_wake = (s->inject_count == 0);
  s->inject_count++;
  pthread_mutex_unlock(&s->mu);

  if (need_wake && s->wake_fds[1] >= 0) {
    uint8_t byte = 1;
    (void)write(s->wake_fds[1], &byte, 1);
  }
  return true;
}

void qlinq_vpn_session_get_stats(qlinq_vpn_session_t *s,
                                 qlinq_vpn_stats_t *stats) {
  if (!s || !stats)
    return;
  pthread_mutex_lock(&s->mu);
  *stats = s->stats;
  pthread_mutex_unlock(&s->mu);
}

const char *qlinq_vpn_session_resolved_ip(const qlinq_vpn_session_t *s) {
  if (!s)
    return "";
  pthread_mutex_t *mu = (pthread_mutex_t *)&s->mu;
  pthread_mutex_lock(mu);
  const char *ip = s->resolved_ip_ready ? s->resolved_ip : "";
  pthread_mutex_unlock(mu);
  return ip;
}

uint16_t qlinq_vpn_session_local_port(qlinq_vpn_session_t *s) {
  if (!s)
    return 0;
  pthread_mutex_lock(&s->mu);
  uint16_t p = s->bound_port;
  pthread_mutex_unlock(&s->mu);
  return p;
}

const char *qlinq_vpn_session_tun_name(const qlinq_vpn_session_t *s) {
  if (!s)
    return "";
  pthread_mutex_t *mu = (pthread_mutex_t *)&s->mu;
  pthread_mutex_lock(mu);
  const char *name = s->active_tun_name_ready ? s->active_tun_name : "";
  pthread_mutex_unlock(mu);
  return name;
}

void qlinq_vpn_session_stop(qlinq_vpn_session_t *s) {
  if (!s)
    return;
  pthread_mutex_lock(&s->mu);
  atomic_store_explicit(&s->stop_flag, true, memory_order_relaxed);
  pthread_cond_broadcast(&s->cv);
  pthread_mutex_unlock(&s->mu);
  if (s->wake_fds[1] >= 0) {
    uint8_t byte = 1;
    (void)write(s->wake_fds[1], &byte, 1);
  }
}

void qlinq_vpn_session_destroy(qlinq_vpn_session_t *s) {
  if (!s)
    return;
  qlinq_vpn_session_stop(s);
  if (s->thread_started)
    (void)pthread_join(s->thread, NULL);
  if (s->wake_fds[0] >= 0)
    close(s->wake_fds[0]);
  if (s->wake_fds[1] >= 0)
    close(s->wake_fds[1]);
  pthread_cond_destroy(&s->cv);
  pthread_mutex_destroy(&s->mu);
  OPENSSL_cleanse(s, sizeof(*s));
  free(s);
}
