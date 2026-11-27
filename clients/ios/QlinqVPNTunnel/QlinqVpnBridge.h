#ifndef QLINQ_VPN_IOS_BRIDGE_H
#define QLINQ_VPN_IOS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct qlinq_vpn_ios_handle qlinq_vpn_ios_handle_t;

typedef void (*qlinq_vpn_ios_packet_cb)(const uint8_t *bytes, size_t len,
                                        int af_family, void *ctx);
typedef void (*qlinq_vpn_ios_state_cb)(int state, const char *detail,
                                       void *ctx);

/* start native qlinq-vpn client session for iOS packet tunnel */
qlinq_vpn_ios_handle_t *
qlinq_vpn_ios_start(const char *server_host, uint16_t port,
                    const uint8_t *key32, const char *mode_name, bool multipath,
                    uint16_t mtu, const char *temp_dir,
                    qlinq_vpn_ios_packet_cb cb, qlinq_vpn_ios_state_cb state_cb,
                    void *cb_ctx, char *err_buf, size_t err_cap);

int qlinq_vpn_ios_get_state(qlinq_vpn_ios_handle_t *h);

bool qlinq_vpn_ios_wait_ready(qlinq_vpn_ios_handle_t *h, uint32_t timeout_ms,
                              char *resolved_ip_out, size_t ip_cap,
                              char *err_buf, size_t err_cap);

bool qlinq_vpn_ios_send_packet(qlinq_vpn_ios_handle_t *h, const uint8_t *bytes,
                               size_t len);

bool qlinq_vpn_ios_is_connected(qlinq_vpn_ios_handle_t *h);

size_t qlinq_vpn_ios_stats_json(qlinq_vpn_ios_handle_t *h, char *buf,
                                size_t cap);

void qlinq_vpn_ios_cancel(qlinq_vpn_ios_handle_t *h);

void qlinq_vpn_ios_stop(qlinq_vpn_ios_handle_t *h);

#ifdef __cplusplus
}
#endif

#endif /* QLINQ_VPN_IOS_BRIDGE_H */
