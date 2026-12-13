#ifndef QLINQ_VPN_OS_H
#define QLINQ_VPN_OS_H

#include "qlinq_vpn.h"

#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifndef IFNAMSIZ
#define IFNAMSIZ 16
#endif

#define QLINQ_VPN_DEFAULT_TUN_TXQLEN 4000U

int qlinq_vpn_os_tun_create(char if_name[IFNAMSIZ], const char *wanted_name);
bool qlinq_vpn_os_tun_query_name(int fd, char if_name[IFNAMSIZ]);
int qlinq_vpn_os_tun_set_mtu(const char *if_name, uint16_t mtu);
int qlinq_vpn_os_tun_set_txqlen(const char *if_name, uint32_t qlen);
bool qlinq_vpn_os_get_if_mtu(const char *if_name, uint16_t *mtu_out);
ssize_t qlinq_vpn_os_tun_read(int fd, uint8_t *buf, size_t cap);
ssize_t qlinq_vpn_os_tun_write(int fd, const uint8_t *buf, size_t len);
bool qlinq_vpn_os_set_nonblocking(int fd);

bool qlinq_vpn_os_resolve_host(const char *host, uint16_t port,
                               char numeric_ip[128],
                               struct sockaddr_storage *addr_out,
                               socklen_t *len_out);

bool qlinq_vpn_os_default_gw(char gw_out[64]);
bool qlinq_vpn_os_default_ext_if(char if_out[IFNAMSIZ]);

/* tracks network changes applied by this session */
typedef struct {
  unsigned int applied;
  char ext_if[64];
  char server_route_dst[136];
  char server_gw[64];
  char server_dev[IFNAMSIZ];
  bool server_is_ipv6;
} qlinq_vpn_os_network_state_t;

bool qlinq_vpn_os_setup_network(const qlinq_vpn_config_t *cfg,
                                const char *if_name,
                                const char *resolved_server_ip,
                                qlinq_vpn_os_network_state_t *state,
                                char *err_buf, size_t err_cap);
bool qlinq_vpn_os_teardown_network(const qlinq_vpn_config_t *cfg,
                                   const char *if_name,
                                   const char *resolved_server_ip,
                                   qlinq_vpn_os_network_state_t *state);

/* synthetic multipath interface list hook for deterministic unit tests */
typedef struct {
  struct sockaddr_storage addr;
  uint32_t ifindex;
  char ifname[IFNAMSIZ];
} qlinq_vpn_test_iface_t;

void qlinq_vpn_test_set_ifaces(const qlinq_vpn_test_iface_t *ifaces,
                               size_t count, bool enabled);
void qlinq_vpn_test_set_resolve_delay_ms(uint32_t delay_ms);

#endif /* QLINQ_VPN_OS_H */
