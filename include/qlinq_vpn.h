#ifndef QLINQ_VPN_H
#define QLINQ_VPN_H

#include <stdbool.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QLINQ_VPN_KEY_BYTES 32U
#define QLINQ_VPN_FINGERPRINT_HEX_LEN 65U
#define QLINQ_VPN_DEFAULT_PORT 4433U
#define QLINQ_VPN_DEFAULT_MTU 1380U
#define QLINQ_VPN_MIN_MTU 1280U
#define QLINQ_VPN_MAX_MTU 1500U
#define QLINQ_VPN_DEFAULT_SERVER_IP "192.168.192.254"
#define QLINQ_VPN_DEFAULT_CLIENT_IP "192.168.192.1"
#define QLINQ_VPN_DEFAULT_FWMARK 42069U
#define QLINQ_VPN_MAX_PACKET_SIZE 2048U
#define QLINQ_VPN_MAX_UPLINKS 4U
#define QLINQ_VPN_MEDIA_BUDGET_UNLIMITED UINT32_MAX
#define QLINQ_VPN_TRACK_NAME "qlinq-vpn/ip"

typedef enum {
  QLINQ_VPN_ROLE_CLIENT = 0,
  QLINQ_VPN_ROLE_SERVER = 1
} qlinq_vpn_role_t;

typedef enum {
  QLINQ_VPN_MODE_FIXEDRATE = 0,
  QLINQ_VPN_MODE_DATAGRAM = 1,
  QLINQ_VPN_MODE_RATELESS = 2,
  QLINQ_VPN_MODE_RELIABLE = 3,
  QLINQ_VPN_MODE_AUTO = 4
} qlinq_vpn_mode_t;

typedef enum {
  QLINQ_VPN_PKT_STREAM = 0,
  QLINQ_VPN_PKT_DATAGRAM = 1
} qlinq_vpn_pkt_class_t;

typedef enum {
  QLINQ_VPN_CC_BBR = 0,
  QLINQ_VPN_CC_CUBIC = 1,
  QLINQ_VPN_CC_RENO = 2,
  QLINQ_VPN_CC_PICO = 3
} qlinq_vpn_cc_t;

typedef enum {
  QLINQ_VPN_PQ_CLASSICAL = 0,
  QLINQ_VPN_PQ_PREFER_HYBRID = 1,
  QLINQ_VPN_PQ_REQUIRE_HYBRID = 2
} qlinq_vpn_pq_t;

typedef enum {
  QLINQ_VPN_STATE_STOPPED = 0,
  QLINQ_VPN_STATE_STARTING = 1,
  QLINQ_VPN_STATE_CONNECTED = 2,
  QLINQ_VPN_STATE_RECONNECTING = 3,
  QLINQ_VPN_STATE_FAILED = 4
} qlinq_vpn_state_t;

typedef enum {
  QLINQ_VPN_PATH_NONE = 0,
  QLINQ_VPN_PATH_DISCOVERED = 1,
  QLINQ_VPN_PATH_OPENING = 2,
  QLINQ_VPN_PATH_VALIDATING = 3,
  QLINQ_VPN_PATH_ACTIVE = 4,
  QLINQ_VPN_PATH_DRAINING = 5,
  QLINQ_VPN_PATH_FAILED = 6
} qlinq_vpn_path_state_t;

typedef struct {
  qlinq_vpn_path_state_t state;
  char interface_name[64];
  char local_address[64];
  uint64_t tx_bytes;
  uint64_t rx_bytes;
  uint64_t packets_sent;
  uint64_t packets_acked;
  uint64_t packets_lost;
  uint64_t bytes_acked;
  uint32_t rtt_ms;
  uint32_t cwnd_bytes;
  uint32_t bytes_in_flight;
  double relative_one_way_delay_ms;
  double ewma_latency_ms;
  uint8_t uplink_id;
  bool egress_confined;
} qlinq_vpn_path_stats_t;

typedef struct {
  uint64_t tx_packets;
  uint64_t tx_bytes;
  uint64_t rx_packets;
  uint64_t rx_bytes;
  uint64_t dropped_packets;
  uint64_t tx_expired_before_publish;
  uint64_t tx_dgram_aged_drops;
  uint64_t tx_aqm_drops;
  uint64_t rx_expired_in_tun_ring;
  uint64_t fec_recovered;
  uint64_t fec_decoded;
  uint64_t fec_lost;
  uint64_t fec_pending_objects;
  uint64_t fec_oldest_pending_age_ms;
  uint64_t fec_assembly_ms_total;
  uint64_t fec_assembly_ms_max;
  uint64_t datagram_admission_waits;
  uint64_t datagram_admission_wait_max_ns;
  uint64_t publish_backpressure;
  uint64_t stream_egress_bytes;
  uint64_t stream_egress_blocked;
  uint64_t repair_requests_sent;
  uint64_t repair_requests_deferred;
  uint64_t repair_requests_received;
  uint64_t repair_queue_failures;
  uint64_t repair_cache_misses;
  uint64_t repair_build_failures;
  uint64_t recovery_cache_backpressure;
  uint64_t recovery_checkpoints_pending;
  uint64_t recovery_oldest_checkpoint_age_ms;
  uint64_t udp_packets_sent;
  uint64_t udp_bytes_sent;
  uint64_t udp_would_block;
  uint64_t udp_send_errors;
  uint64_t proactive_source_symbols_sent;
  uint64_t proactive_source_bytes_sent;
  uint64_t proactive_parity_symbols_sent;
  uint64_t proactive_parity_bytes_sent;
  uint64_t reactive_repair_bytes_sent;
  uint64_t publish_expired_before_wire;
  uint64_t records_expired_at_playout;
  uint64_t nacks_suppressed_by_deadline;
  uint64_t repairs_suppressed_by_deadline;
  uint64_t media_flows_detected;
  uint64_t media_packets_promoted;
  uint64_t reconnects;
  uint32_t rtt_ms;
  uint32_t active_paths;
  size_t path_count;
  qlinq_vpn_path_stats_t paths[QLINQ_VPN_MAX_UPLINKS];
  bool connected;
  bool multipath_negotiated;
  bool tls_hybrid;
  char tls_group[32];
} qlinq_vpn_stats_t;

typedef int (*qlinq_vpn_protect_fd_fn)(int fd, void *user_data);
typedef int (*qlinq_vpn_bind_iface_fn)(int fd, const char *ifname,
                                       void *user_data);
typedef void (*qlinq_vpn_tun_output_fn)(const uint8_t *packet, size_t len,
                                        void *user_data);
typedef void (*qlinq_vpn_state_fn)(qlinq_vpn_state_t state, const char *detail,
                                   void *user_data);
typedef void (*qlinq_vpn_stats_fn)(const qlinq_vpn_stats_t *stats,
                                   void *user_data);
typedef void (*qlinq_vpn_log_fn)(int level, const char *message,
                                 void *user_data);

typedef struct {
  qlinq_vpn_role_t role;
  uint8_t key[QLINQ_VPN_KEY_BYTES];
  char bind_ip[128];
  char server_host[256];
  uint16_t port;
  char tun_name[32];
  char local_tun_ip[64];
  char remote_tun_ip[64];
  char local_tun_ip6[64];
  char remote_tun_ip6[64];
  char ext_if_or_gw[64];
  uint16_t mtu;
  qlinq_vpn_mode_t mode;
  qlinq_vpn_cc_t cc;
  qlinq_vpn_pq_t pq;
  bool multipath;
  char uplinks[QLINQ_VPN_MAX_UPLINKS][32];
  uint32_t uplink_priorities[QLINQ_VPN_MAX_UPLINKS];
  uint64_t uplink_max_bytes_per_sec[QLINQ_VPN_MAX_UPLINKS];
  size_t uplink_count;
  bool auto_media_lane;
  uint32_t media_audio_budget_ms;
  uint32_t media_video_budget_ms;
  uint32_t media_max_initial_extra_pct;
  uint32_t media_max_extra_pct;
  uint8_t media_proactive_confidence;
  bool configure_os_network;
  bool block_ipv6_leak;
  uint32_t fwmark;
  int borrowed_tun_fd;
  /* session_start takes ownership on success; run closes on exit */
  bool close_borrowed_tun;
  qlinq_vpn_protect_fd_fn protect_fd;
  void *protect_user_data;
  qlinq_vpn_bind_iface_fn bind_iface;
  void *bind_iface_user_data;
  qlinq_vpn_tun_output_fn tun_output;
  void *tun_output_user_data;
  qlinq_vpn_state_fn state_cb;
  void *state_user_data;
  uint32_t stats_interval_ms;
  qlinq_vpn_stats_fn stats_cb;
  void *stats_user_data;
  qlinq_vpn_log_fn log_cb;
  void *log_user_data;
} qlinq_vpn_config_t;

typedef struct qlinq_vpn_session qlinq_vpn_session_t;

void qlinq_vpn_config_init(qlinq_vpn_config_t *cfg, qlinq_vpn_role_t role);

bool qlinq_vpn_genkey(uint8_t key[QLINQ_VPN_KEY_BYTES]);
/* create new 0600 key file; fail if path exists */
bool qlinq_vpn_genkey_file(const char *path,
                           uint8_t key_out[QLINQ_VPN_KEY_BYTES]);
bool qlinq_vpn_parse_key_text(const char *text,
                              uint8_t key_out[QLINQ_VPN_KEY_BYTES]);
bool qlinq_vpn_load_key(const char *file_or_text,
                        uint8_t key_out[QLINQ_VPN_KEY_BYTES]);
void qlinq_vpn_encode_base64(const uint8_t key[QLINQ_VPN_KEY_BYTES],
                             char out[45]);
void qlinq_vpn_encode_hex(const uint8_t *buf, size_t len, char *out);
bool qlinq_vpn_key_fingerprint(const uint8_t key[QLINQ_VPN_KEY_BYTES],
                               char hex_out[QLINQ_VPN_FINGERPRINT_HEX_LEN]);

const char *qlinq_vpn_mode_name(qlinq_vpn_mode_t mode);
bool qlinq_vpn_mode_parse(const char *s, qlinq_vpn_mode_t *out);
const char *qlinq_vpn_cc_name(qlinq_vpn_cc_t cc);
bool qlinq_vpn_cc_parse(const char *s, qlinq_vpn_cc_t *out);
const char *qlinq_vpn_pq_name(qlinq_vpn_pq_t pq);
bool qlinq_vpn_pq_parse(const char *s, qlinq_vpn_pq_t *out);
const char *qlinq_vpn_path_state_name(qlinq_vpn_path_state_t st);
size_t qlinq_vpn_format_stats_json(const qlinq_vpn_stats_t *st, char *buf,
                                   size_t cap);
bool qlinq_vpn_iface_allowed(const qlinq_vpn_config_t *cfg,
                             const char *active_tun_name, const char *ifname,
                             const char *local_ip, unsigned int ifa_flags);

typedef struct {
  uint16_t src_port;
  uint16_t dst_port;
  uint8_t dscp;
  uint32_t five_tuple_hash;
  uint32_t bi_tuple_hash;
  uint32_t bi_even_tuple_hash;
  uint32_t bi_ip_hash;
  const uint8_t *payload;
  size_t payload_len;
} qlinq_vpn_udp_info_t;

bool qlinq_vpn_derive_ipv6_from_ipv4(const char *ipv4_str, char ipv6_out[64]);
int qlinq_vpn_ip_packet_version(const uint8_t *pkt, size_t len);
size_t qlinq_vpn_ip_packet_len(const uint8_t *pkt, size_t len);
qlinq_vpn_pkt_class_t qlinq_vpn_classify_packet(const uint8_t *pkt, size_t len);
bool qlinq_vpn_inspect_udp(const uint8_t *pkt, size_t len,
                           qlinq_vpn_udp_info_t *out);
bool qlinq_vpn_udp_ports(const uint8_t *pkt, size_t len, uint16_t *src_port,
                         uint16_t *dst_port);
void qlinq_vpn_clamp_tcp_mss(uint8_t *pkt, size_t len, uint16_t mtu);
bool qlinq_vpn_mark_ip_ecn_ce(uint8_t *pkt, size_t len);

/* run session synchronously on caller thread until stopped or fatal error */
int qlinq_vpn_run(const qlinq_vpn_config_t *cfg,
                  volatile sig_atomic_t *stop_flag, char *err_buf,
                  size_t err_cap);

/* start background session thread; callbacks must not block or destroy it */
qlinq_vpn_session_t *qlinq_vpn_session_start(const qlinq_vpn_config_t *cfg,
                                             char *err_buf, size_t err_cap);
bool qlinq_vpn_session_wait_connected(qlinq_vpn_session_t *s,
                                      uint32_t timeout_ms, char *err_buf,
                                      size_t err_cap);
bool qlinq_vpn_session_inject_packet(qlinq_vpn_session_t *s, const uint8_t *pkt,
                                     size_t len);
void qlinq_vpn_session_get_stats(qlinq_vpn_session_t *s,
                                 qlinq_vpn_stats_t *stats);
const char *qlinq_vpn_session_resolved_ip(const qlinq_vpn_session_t *s);
uint16_t qlinq_vpn_session_local_port(qlinq_vpn_session_t *s);
const char *qlinq_vpn_session_tun_name(const qlinq_vpn_session_t *s);
void qlinq_vpn_session_stop(qlinq_vpn_session_t *s);
void qlinq_vpn_session_destroy(qlinq_vpn_session_t *s);

/* verify QUIC + mTLS + token handshake against server without opening TUN */
int qlinq_vpn_client_test(const qlinq_vpn_config_t *cfg, uint32_t timeout_ms,
                          char *err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* QLINQ_VPN_H */
