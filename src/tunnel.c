#include "qlinq_vpn.h"

#include "crypto.h"
#include "os.h"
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
#include <net/if.h>
#include <netdb.h>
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
#define QLINQ_VPN_MAX_LANES 2U
#define QLINQ_VPN_PROBE_TRACK_NAME "qlinq-vpn/probe"
#define QLINQ_VPN_AUTO_PROBE_TRACK_NAME "qlinq-vpn/auto/probe"
#define QLINQ_VPN_AUTO_STREAM_TRACK_NAME "qlinq-vpn/auto/stream"
#define QLINQ_VPN_AUTO_DGRAM_TRACK_NAME "qlinq-vpn/auto/dgram"
#define QLINQ_VPN_DGRAM_PENDING_MAX_NS 5000000ULL
#define QLINQ_VPN_APP_ERROR_CODE_REPLACED 0x104U
#define QLINQ_VPN_APP_ERROR_REPLACED                                           \
  QUICLY_ERROR_FROM_APPLICATION_ERROR_CODE(QLINQ_VPN_APP_ERROR_CODE_REPLACED)

typedef struct {
  uint8_t data[QLINQ_VPN_MAX_PACKET_SIZE];
  size_t len;
} qlinq_vpn_pkt_slot_t;

typedef struct {
  struct sockaddr_storage addr;
  uint32_t ifindex;
  char ifname[IFNAMSIZ];
} qlinq_vpn_discovered_iface_t;

typedef struct {
  uint64_t id;
  int fd;
  struct sockaddr_storage local;
  socklen_t local_len;
  uint32_t ifindex;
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
  if (strcmp(s, "fixedrate") == 0 || strcmp(s, "fec") == 0) {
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
      "\"fec_recovered\":%llu,\"fec_decoded\":%llu,\"fec_lost\":%llu,"
      "\"reconnects\":%llu,\"rtt_ms\":%u,\"active_paths\":%u,\"paths\":[",
      st->connected ? "true" : "false", (unsigned long long)st->tx_packets,
      (unsigned long long)st->tx_bytes, (unsigned long long)st->rx_packets,
      (unsigned long long)st->rx_bytes, (unsigned long long)st->dropped_packets,
      (unsigned long long)st->fec_recovered,
      (unsigned long long)st->fec_decoded, (unsigned long long)st->fec_lost,
      (unsigned long long)st->reconnects, st->rtt_ms, st->active_paths);

  for (size_t i = 0; i < st->path_count && i < QLINQ_VPN_MAX_UPLINKS; i++) {
    const qlinq_vpn_path_stats_t *p = &st->paths[i];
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
        "\"packets_acked\":%llu,\"packets_lost\":%llu,\"rtt_ms\":%u,"
        "\"cwnd_bytes\":%u,\"bytes_in_flight\":%u}",
        (unsigned long long)p->tx_bytes, (unsigned long long)p->rx_bytes,
        (unsigned long long)p->packets_sent,
        (unsigned long long)p->packets_acked,
        (unsigned long long)p->packets_lost, p->rtt_ms, p->cwnd_bytes,
        p->bytes_in_flight);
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
  uint64_t next_group;
  bool client_sub_ok;
  bool server_sub_ok;
} qlinq_vpn_lane_t;

/* runtime state owned exclusively by the session worker thread */
typedef struct {
  const qlinq_vpn_config_t *cfg;
  qlinq_vpn_session_t *session;
  volatile sig_atomic_t *ext_stop;
  qlinq_vpn_credentials_t creds;

  transport_t *transport;
  transport_conn_t *active_conn;
  transport_conn_t *authed_conns[TRANSPORT_DEFAULT_MAX_CONNECTIONS];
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
  uint8_t tun_pending[QLINQ_VPN_MAX_PACKET_SIZE];
  size_t tun_pending_len;
  uint64_t tun_pending_since_ns;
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

  int buf_sz = 4 * 1024 * 1024;
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
  (void)transport_udp_enable_recv_ecn(fd, family);
  (void)transport_udp_enable_recv_pktinfo(fd, family);

  if ((path->interface_index || path->interface_name[0]) &&
      !bind_socket_to_if(rt, fd, family, path->interface_index,
                         path->interface_name)) {
    emit_log(rt, 2, "cannot bind VPN path to interface %s",
             path->interface_name);
    close(fd);
    return false;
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

  transport_udp_gro_t *gro = transport_udp_gro_create(fd);

  rt->sockets[rt->socket_count++] = (qlinq_vpn_udp_slot_t){
      .id = path->id,
      .fd = fd,
      .local = path->local,
      .local_len = path->local_len,
      .ifindex = path->interface_index,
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

static ssize_t host_send(void *ctx, const transport_drive_path_t *path,
                         const struct sockaddr *source,
                         const struct sockaddr *destination,
                         socklen_t destination_len, uint32_t interface_index,
                         uint8_t ecn, size_t max_gso_segments,
                         const struct iovec *datagrams, size_t count) {
  qlinq_vpn_runtime_t *rt = ctx;
  int fd = -1;
  for (size_t i = 0; i < rt->socket_count; i++) {
    if (rt->sockets[i].id == path->id) {
      fd = rt->sockets[i].fd;
      break;
    }
  }
  if (fd < 0)
    return -1;

  if (transport_address_is_wildcard((const struct sockaddr *)&path->local)) {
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
          fd, destination, destination_len, pkt_src, interface_index, datagrams,
          count, max_gso_segments, ecn);
    }
  }
  return transport_udp_send_batch_ecn(fd, destination, destination_len,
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

/* query kernel FIB for the wildcard socket's live source IP and interface */
static bool probe_primary_egress(qlinq_vpn_runtime_t *rt,
                                 const struct ifaddrs *ifa,
                                 struct sockaddr_storage *addr_out,
                                 char ifname_out[IFNAMSIZ]) {
  if (ifname_out)
    ifname_out[0] = '\0';
  if (!rt || rt->cfg->role != QLINQ_VPN_ROLE_CLIENT || rt->is_loopback_peer ||
      rt->remote_addr_len == 0 ||
      (rt->cfg->bind_ip[0] && strcmp(rt->cfg->bind_ip, "auto") != 0))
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

static void refresh_primary_egress_label(qlinq_vpn_runtime_t *rt) {
  struct ifaddrs *ifa = NULL;
  if (getifaddrs(&ifa) != 0 || !ifa)
    return;
  (void)probe_primary_egress(rt, ifa, NULL, NULL);
  freeifaddrs(ifa);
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

    struct sockaddr_storage primary_addr;
    memset(&primary_addr, 0, sizeof(primary_addr));
    char primary_ifname[IFNAMSIZ];
    bool has_primary =
        probe_primary_egress(rt, ifa, &primary_addr, primary_ifname);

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

static void flush_tun_tx_ring(qlinq_vpn_runtime_t *rt) {
  while (rt->tun_fd >= 0 && rt->tun_tx_count > 0 && !rt->tun_failed) {
    qlinq_vpn_pkt_slot_t *slot = &rt->tun_tx_ring[rt->tun_tx_head];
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
                        ? 2U
                        : 0U;
  if (sym > overhead + 128U) {
    size_t fit = sym - overhead;
    if (fit < mtu)
      mtu = (uint16_t)fit;
  }
  return mtu;
}

static void deliver_inner_packet(qlinq_vpn_runtime_t *rt, const uint8_t *raw,
                                 size_t raw_len) {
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
  qlinq_vpn_clamp_tcp_mss(pkt, ip_len, effective_tcp_mss_mtu(rt));

  if (rt->tun_fd >= 0) {
    flush_tun_tx_ring(rt);
    if (rt->tun_failed) {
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
    rt->tun_tx_tail = (rt->tun_tx_tail + 1U) % TUN_TX_RING_CAP;
    rt->tun_tx_count++;
  } else if (rt->cfg->tun_output) {
    rt->rx_packets++;
    rt->rx_bytes += ip_len;
    rt->cfg->tun_output(pkt, ip_len, rt->cfg->tun_output_user_data);
  }
}

static bool authed_conn_has(const qlinq_vpn_runtime_t *rt,
                            const transport_conn_t *conn) {
  if (!conn)
    return false;
  for (size_t i = 0; i < TRANSPORT_DEFAULT_MAX_CONNECTIONS; i++) {
    if (rt->authed_conns[i] == conn)
      return true;
  }
  return false;
}

static bool authed_conn_add(qlinq_vpn_runtime_t *rt, transport_conn_t *conn) {
  if (!conn)
    return false;
  if (authed_conn_has(rt, conn))
    return true;
  for (size_t i = 0; i < TRANSPORT_DEFAULT_MAX_CONNECTIONS; i++) {
    if (!rt->authed_conns[i]) {
      rt->authed_conns[i] = conn;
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
    if (rt->authed_conns[i] == conn)
      rt->authed_conns[i] = NULL;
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

static qlinq_vpn_lane_t *find_lane_by_name(qlinq_vpn_runtime_t *rt,
                                           const moq_track_id_t *tid) {
  if (!rt || !tid)
    return NULL;
  for (size_t i = 0; i < rt->lane_count; i++) {
    if (rt->lanes[i].track.type == tid->type &&
        strcmp(rt->lanes[i].track.name, tid->name) == 0)
      return &rt->lanes[i];
  }
  return NULL;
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
      if (!authed_conn_has(rt, ev->conn))
        break;
      bool is_probe = ev->track_id.type == rt->probe_track.type &&
                      strcmp(ev->track_id.name, rt->probe_track.name) == 0;
      qlinq_vpn_lane_t *lane =
          is_probe ? NULL : find_lane_by_name(rt, &ev->track_id);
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
      /* single-client VPN: promote before acknowledging so early data is kept
       */
      if (rt->active_conn != ev->conn) {
        if (rt->active_conn) {
          authed_conn_remove(rt, rt->active_conn);
          transport_close_conn_with_error(rt->transport, rt->active_conn,
                                          QLINQ_VPN_APP_ERROR_REPLACED,
                                          "replaced by newer client");
        }
        rt->active_conn = ev->conn;
        rt->peer_ready = false;
        reset_lane_subscriptions(rt, false, true);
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
    bool grouped = transport_track_profile(&ev->track_id).grouped_records;
    if (!grouped) {
      deliver_inner_packet(rt, ev->object.data, ev->object.size);
    } else {
      qlinq_wire_cursor_t cur = {ev->object.data, ev->object.size};
      while (cur.remaining != 0) {
        const uint8_t *rec = NULL;
        size_t rec_len = 0;
        if (!qlinq_wire_next_record(&cur, &rec, &rec_len) || rec_len == 0) {
          rt->dropped_packets++;
          break;
        }
        deliver_inner_packet(rt, rec, rec_len);
      }
    }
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
                                            const uint8_t *pkt, size_t ip_len) {
  if (rt->cfg->mode != QLINQ_VPN_MODE_AUTO || rt->lane_count < 2U)
    return &rt->lanes[0];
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

static bool send_inner_packet(qlinq_vpn_runtime_t *rt, uint8_t *pkt,
                              size_t len) {
  size_t ip_len = qlinq_vpn_ip_packet_len(pkt, len);
  if (ip_len == 0 || ip_len > (size_t)rt->cfg->mtu + 40U) {
    rt->dropped_packets++;
    return true;
  }
  qlinq_vpn_clamp_tcp_mss(pkt, ip_len, effective_tcp_mss_mtu(rt));

  qlinq_vpn_lane_t *lane = select_packet_lane(rt, pkt, ip_len);
  moq_object_t obj = {
      .track_id = lane->track,
      .group_id = lane->next_group,
      .object_id = lane->next_seq,
      .data = pkt,
      .size = ip_len,
      .is_keyframe = true,
      .priority = 1,
  };
  qlinq_send_result_t res = transport_publish_ex(rt->transport, &obj);
  if (res == QLINQ_SEND_WOULD_BLOCK)
    return false;
  lane->next_group++;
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
    for (unsigned batch = 0; batch < 4U; batch++) {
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
  for (unsigned batch = 0; batch < 4U; batch++) {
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
        if (!rt->is_loopback_peer && rt->primary_ip[0] &&
            (strcmp(ps.local_address, "0.0.0.0") == 0 ||
             strcmp(ps.local_address, "::") == 0)) {
          snprintf(dst->local_address, sizeof(dst->local_address), "%s",
                   rt->primary_ip);
        }
      } else if (strcmp(ps.local_address, "127.0.0.1") == 0 ||
                 strcmp(ps.local_address, "::1") == 0) {
        snprintf(dst->interface_name, sizeof(dst->interface_name), "lo");
      } else {
        snprintf(dst->interface_name, sizeof(dst->interface_name), "%s",
                 ps.interface_name);
      }

      dst->tx_bytes = ps.bytes_sent;
      dst->rx_bytes = ps.bytes_received;
      dst->packets_sent = ps.packets_sent;
      dst->packets_acked = ps.packets_acked;
      dst->packets_lost = ps.packets_lost;
      dst->rtt_ms = ps.smoothed_rtt_ms;
      dst->cwnd_bytes = ps.congestion_window_bytes;
      dst->bytes_in_flight = ps.bytes_in_flight;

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
  out->fec_recovered = ts.ep.fec_objects_recovered;
  out->fec_decoded = ts.ep.fec_objects_decoded;
  out->fec_lost = ts.ep.fec_objects_lost;
  out->reconnects = ts.ep.reconnect_attempts;
  out->rtt_ms = min_rtt;
  out->active_paths = active_paths;
  out->path_count = path_count;
  out->connected = rt->peer_ready;
  transport_conn_stats_t cstats;
  memset(&cstats, 0, sizeof(cstats));
  out->multipath_negotiated =
      rt->transport && rt->active_conn &&
      transport_get_conn_stats(rt->transport, rt->active_conn, &cstats) &&
      cstats.multipath_negotiated;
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
      cfg->uplink_count <= QLINQ_VPN_MAX_UPLINKS && cfg->borrowed_tun_fd >= -1;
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
    rt->lane_count = 2U;
    rt->lanes[0].track.type = MOQ_TRACK_DATA;
    rt->lanes[0].track.flags = MOQ_TRACK_FLAG_RELIABLE;
    snprintf(rt->lanes[0].track.name, sizeof(rt->lanes[0].track.name), "%s",
             QLINQ_VPN_AUTO_STREAM_TRACK_NAME);
    rt->lanes[1].track.type = MOQ_TRACK_DATA;
    rt->lanes[1].track.flags = 0;
    snprintf(rt->lanes[1].track.name, sizeof(rt->lanes[1].track.name), "%s",
             QLINQ_VPN_AUTO_DGRAM_TRACK_NAME);
    rt->probe_track = rt->lanes[0].track;
    snprintf(rt->probe_track.name, sizeof(rt->probe_track.name), "%s",
             QLINQ_VPN_AUTO_PROBE_TRACK_NAME);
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
      .open = host_open,
      .close = host_close,
      .send = host_send,
      .monotonic_ns = host_mono_ns,
      .wall_time_ms = host_wall_ms,
      .random_bytes = host_rand,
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
              .receive_object_timeout_ms = 250,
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
  tcfg.ep.limits.max_udp_payload_bytes = 1472;
  tcfg.ep.limits.max_egress_packets_per_socket = 2048U;
  tcfg.ep.limits.max_egress_bytes_per_socket = 4U * 1024U * 1024U;
  if (enable_mp) {
    for (size_t i = 0; i < uplink_n; i++)
      tcfg.ep.path_interface_names[i] = uplink_ptrs[i];
    tcfg.ep.path_interface_count = uplink_n;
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

  if (cfg->role == QLINQ_VPN_ROLE_SERVER)
    update_state(rt, QLINQ_VPN_STATE_CONNECTED, "listening");

  (void)qlinq_vpn_os_default_ext_if(rt->default_ifname);

  if (cfg->role == QLINQ_VPN_ROLE_CLIENT && !test_only) {
    if (cfg->multipath)
      discover_multipath_interfaces(rt);
    else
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

    /* drain injected packets from callback clients */
    bool inject_pending = false;
    if (session && rt->peer_ready && any_lane_ready(rt)) {
      bool sent_any = false;
      pthread_mutex_lock(&session->mu);
      while (session->inject_count > 0) {
        qlinq_vpn_pkt_slot_t *slot =
            &session->inject_ring[session->inject_head];
        uint8_t local_pkt[QLINQ_VPN_MAX_PACKET_SIZE];
        size_t local_len = slot->len;
        memcpy(local_pkt, slot->data, local_len);
        pthread_mutex_unlock(&session->mu);

        if (!send_inner_packet(rt, local_pkt, local_len)) {
          pthread_mutex_lock(&session->mu);
          inject_pending = (session->inject_count > 0);
          break;
        }
        sent_any = true;
        pthread_mutex_lock(&session->mu);
        session->inject_head = (session->inject_head + 1U) % INJECT_RING_CAP;
        session->inject_count--;
      }
      pthread_mutex_unlock(&session->mu);
      if (sent_any || inject_pending) {
        (void)transport_publish_flush(rt->transport);
        (void)transport_drive_tick(rt->transport, mono_ns());
      }
    }

    /* retry retained TUN packet before reading another from the device */
    if (rt->tun_pending_len > 0 && rt->peer_ready) {
      if (any_lane_ready(rt) &&
          send_inner_packet(rt, rt->tun_pending, rt->tun_pending_len)) {
        rt->tun_pending_len = 0;
        (void)transport_publish_flush(rt->transport);
        (void)transport_drive_tick(rt->transport, mono_ns());
      } else if (cfg->mode == QLINQ_VPN_MODE_AUTO &&
                 qlinq_vpn_classify_packet(rt->tun_pending,
                                           rt->tun_pending_len) ==
                     QLINQ_VPN_PKT_DATAGRAM &&
                 mono_ns() - rt->tun_pending_since_ns >=
                     QLINQ_VPN_DGRAM_PENDING_MAX_NS) {
        /* drop aged best-effort datagram so TUN TCP reads are not starved */
        rt->tun_pending_len = 0;
        rt->dropped_packets++;
      }
    }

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
    if (cfg->role == QLINQ_VPN_ROLE_CLIENT && cfg->multipath && !test_only &&
        now - last_ifscan_ns >= 5000000000ULL) {
      discover_multipath_interfaces(rt);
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
      if (rt->tun_pending_len == 0 && rt->peer_ready && any_lane_ready(rt))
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
    if ((rt->tun_pending_len > 0 || inject_pending) && timeout_ms > 1)
      timeout_ms = 1;
    for (size_t i = 0; i < rt->socket_count; i++) {
      if (rt->sockets[i].gro && transport_udp_gro_pending(rt->sockets[i].gro)) {
        timeout_ms = 0;
        break;
      }
    }

    int prc = poll(pfds, (nfds_t)nfds, timeout_ms);
    for (size_t i = 0; i < polled_socket_count; i++) {
      bool readable = prc > 0 && (pfds[i].revents & POLLIN);
      for (size_t j = 0; j < rt->socket_count; j++) {
        if (rt->sockets[j].id == polled_ids[i]) {
          if (readable || (rt->sockets[j].gro &&
                           transport_udp_gro_pending(rt->sockets[j].gro)))
            drain_udp_socket(rt, j);
          break;
        }
      }
    }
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
          bool sent_tun = false;
          uint8_t pkt[QLINQ_VPN_MAX_PACKET_SIZE];
          for (unsigned b = 0; b < 64U && rt->tun_pending_len == 0; b++) {
            if (!any_lane_ready(rt))
              break;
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
            if (!send_inner_packet(rt, pkt, (size_t)n)) {
              memcpy(rt->tun_pending, pkt, (size_t)n);
              rt->tun_pending_len = (size_t)n;
              rt->tun_pending_since_ns = mono_ns();
              break;
            }
            sent_tun = true;
          }
          if (sent_tun) {
            (void)transport_publish_flush(rt->transport);
            (void)transport_drive_tick(rt->transport, mono_ns());
          }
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
