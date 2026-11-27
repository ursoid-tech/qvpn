#include "os.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

/* stub socket/ioctl so tests never touch host network devices */
int __wrap_socket(int domain, int type, int protocol) {
  assert(domain == AF_INET && type == SOCK_DGRAM && protocol == 0);
  return open("/dev/null", O_RDONLY | O_CLOEXEC);
}

int __wrap_ioctl(int fd, unsigned long request, ...) {
  assert(fd >= 0 && request == SIOCSIFMTU);
  va_list args;
  va_start(args, request);
  const struct ifreq *ifr = va_arg(args, struct ifreq *);
  assert(strcmp(ifr->ifr_name, "qvtest0") == 0);
  assert(ifr->ifr_mtu == QLINQ_VPN_DEFAULT_MTU);
  va_end(args);
  return 0;
}

static char test_dir[] = "/tmp/qlinq-vpn-test-os-XXXXXX";
static char log_path[256];

static void path_for(char out[256], const char *name) {
  int len = snprintf(out, 256, "%s/%s", test_dir, name);
  assert(len > 0 && len < 256);
}

static void clear_log(void) {
  FILE *file = fopen(log_path, "w");
  assert(file);
  assert(fclose(file) == 0);
}

static void expect_log(const char *expected) {
  char actual[16384];
  FILE *file = fopen(log_path, "r");
  assert(file);
  size_t count = fread(actual, 1, sizeof(actual) - 1, file);
  assert(!ferror(file) && feof(file));
  assert(fclose(file) == 0);
  actual[count] = '\0';
  if (strcmp(actual, expected) != 0) {
    fprintf(stderr, "expected network command log:\n%sactual:\n%s", expected,
            actual);
    abort();
  }
}

static qlinq_vpn_config_t config_for(qlinq_vpn_role_t role) {
  qlinq_vpn_config_t cfg = {0};
  cfg.role = role;
  cfg.mtu = QLINQ_VPN_DEFAULT_MTU;
  cfg.fwmark = QLINQ_VPN_DEFAULT_FWMARK;
  cfg.block_ipv6_leak = true;
  snprintf(cfg.local_tun_ip, sizeof(cfg.local_tun_ip), "%s",
           role == QLINQ_VPN_ROLE_SERVER ? QLINQ_VPN_DEFAULT_SERVER_IP
                                         : QLINQ_VPN_DEFAULT_CLIENT_IP);
  snprintf(cfg.remote_tun_ip, sizeof(cfg.remote_tun_ip), "%s",
           role == QLINQ_VPN_ROLE_SERVER ? QLINQ_VPN_DEFAULT_CLIENT_IP
                                         : QLINQ_VPN_DEFAULT_SERVER_IP);
  assert(qlinq_vpn_derive_ipv6_from_ipv4(cfg.local_tun_ip, cfg.local_tun_ip6));
  assert(
      qlinq_vpn_derive_ipv6_from_ipv4(cfg.remote_tun_ip, cfg.remote_tun_ip6));
  snprintf(cfg.ext_if_or_gw, sizeof(cfg.ext_if_or_gw), "wan0");
  return cfg;
}

#define CLIENT_ADDR_ADD                                                        \
  "ip addr add 192.168.192.1 peer 192.168.192.254 dev qvtest0\n"               \
  "ip -6 addr add 64:ff9b::c0a8:c001 peer 64:ff9b::c0a8:c0fe/96 dev qvtest0\n"
#define CLIENT_ROUTE_ADD                                                       \
  "ip route add default dev qvtest0 table 42069\n"                             \
  "ip rule add priority 14138 table main suppress_prefixlength 0\n"            \
  "ip rule add priority 14139 not fwmark 42069 table 42069\n"                  \
  "ip -6 route add default dev qvtest0 table 42069\n"                          \
  "ip -6 rule add priority 14138 table main suppress_prefixlength 0\n"
#define CLIENT_LAST_ADD                                                        \
  "ip -6 rule add priority 14139 not fwmark 42069 table 42069\n"
#define CLIENT_ADDR_DELETE                                                     \
  "ip -6 addr delete 64:ff9b::c0a8:c001 peer 64:ff9b::c0a8:c0fe/96 dev "       \
  "qvtest0\n"                                                                  \
  "ip addr delete 192.168.192.1 peer 192.168.192.254 dev qvtest0\n"
#define CLIENT_ROUTE_DELETE                                                    \
  "ip -6 rule delete priority 14138 table main suppress_prefixlength 0\n"      \
  "ip -6 route delete default dev qvtest0 table 42069\n"                       \
  "ip rule delete priority 14139 not fwmark 42069 table 42069\n"               \
  "ip rule delete priority 14138 table main suppress_prefixlength 0\n"         \
  "ip route delete default dev qvtest0 table 42069\n"
#define CLIENT_LAST_DELETE                                                     \
  "ip -6 rule delete priority 14139 not fwmark 42069 table 42069\n"
#define CLIENT_UP "ip link set dev qvtest0 up\n"

static void test_exact_and_idempotent_cleanup(void) {
  qlinq_vpn_config_t cfg = config_for(QLINQ_VPN_ROLE_CLIENT);
  qlinq_vpn_os_network_state_t state = {0};
  char err[256] = {0};
  clear_log();
  assert(qlinq_vpn_os_setup_network(&cfg, "qvtest0", "198.51.100.1", &state,
                                    err, sizeof(err)));
  assert(state.applied != 0);
  expect_log(CLIENT_ADDR_ADD CLIENT_ROUTE_ADD CLIENT_LAST_ADD CLIENT_UP);
  /* reusing an active state ledger must be rejected */
  assert(!qlinq_vpn_os_setup_network(&cfg, "qvtest0", "198.51.100.1", &state,
                                     err, sizeof(err)));
  expect_log(CLIENT_ADDR_ADD CLIENT_ROUTE_ADD CLIENT_LAST_ADD CLIENT_UP);
  clear_log();
  qlinq_vpn_os_teardown_network(&cfg, "qvtest0", "198.51.100.1", &state);
  assert(state.applied == 0);
  expect_log(CLIENT_LAST_DELETE CLIENT_ROUTE_DELETE CLIENT_ADDR_DELETE);
  clear_log();
  qlinq_vpn_os_teardown_network(&cfg, "qvtest0", "198.51.100.1", &state);
  expect_log("");
  puts("ok 1 - exact owned-route cleanup is idempotent");
}

static void test_ipv6_failure_rollback(void) {
  qlinq_vpn_config_t cfg = config_for(QLINQ_VPN_ROLE_CLIENT);
  qlinq_vpn_os_network_state_t state = {0};
  char err[256] = {0};
  clear_log();
  assert(setenv("QVPN_FAIL_COMMAND",
                "ip -6 rule add priority 14139 not fwmark 42069 table 42069",
                1) == 0);
  assert(!qlinq_vpn_os_setup_network(&cfg, "qvtest0", "198.51.100.1", &state,
                                     err, sizeof(err)));
  assert(err[0] && state.applied == 0);
  /* unapplied IPv6 rule must not be deleted on rollback */
  expect_log(CLIENT_ADDR_ADD CLIENT_ROUTE_ADD CLIENT_LAST_ADD
                 CLIENT_ROUTE_DELETE CLIENT_ADDR_DELETE);
  assert(unsetenv("QVPN_FAIL_COMMAND") == 0);
  puts("ok 2 - IPv6 setup failure rolls back IPv4 and successful IPv6 changes");
}

static void test_existing_route_preserved(void) {
  qlinq_vpn_config_t cfg = config_for(QLINQ_VPN_ROLE_CLIENT);
  qlinq_vpn_os_network_state_t state = {0};
  char err[256] = {0};
  clear_log();
  /* simulate existing default route in table */
  assert(setenv("QVPN_FAIL_COMMAND",
                "ip route add default dev qvtest0 table 42069", 1) == 0);
  assert(!qlinq_vpn_os_setup_network(&cfg, "qvtest0", "198.51.100.1", &state,
                                     err, sizeof(err)));
  assert(state.applied == 0);
  /* preserve pre-existing default route when add fails */
  expect_log(
      CLIENT_ADDR_ADD
      "ip route add default dev qvtest0 table 42069\n" CLIENT_ADDR_DELETE);
  assert(unsetenv("QVPN_FAIL_COMMAND") == 0);
  puts("ok 3 - an existing default route is preserved when add fails");
}

static void test_partial_server_nat_rollback(void) {
  qlinq_vpn_config_t cfg = config_for(QLINQ_VPN_ROLE_SERVER);
  qlinq_vpn_os_network_state_t state = {0};
  char err[256] = {0};
  clear_log();
  assert(setenv("QVPN_FAIL_COMMAND",
                "iptables -t filter -A FORWARD -i qvtest0 -o wan0 -j ACCEPT",
                1) == 0);
  assert(!qlinq_vpn_os_setup_network(&cfg, "qvtest0", "", &state, err,
                                     sizeof(err)));
  assert(state.applied == 0 && strcmp(state.ext_if, "wan0") == 0);
  expect_log(
      "sysctl -w net.ipv4.ip_forward=1\n"
      "ip addr add 192.168.192.254 peer 192.168.192.1 dev qvtest0\n"
      "ip -6 addr add 64:ff9b::c0a8:c0fe peer 64:ff9b::c0a8:c001/96 dev "
      "qvtest0\n"
      "iptables -t nat -A POSTROUTING -o wan0 -s 192.168.192.1 -j MASQUERADE\n"
      "iptables -t filter -A FORWARD -i qvtest0 -o wan0 -j ACCEPT\n"
      "iptables -t nat -D POSTROUTING -o wan0 -s 192.168.192.1 -j MASQUERADE\n"
      "ip -6 addr delete 64:ff9b::c0a8:c0fe peer 64:ff9b::c0a8:c001/96 dev "
      "qvtest0\n"
      "ip addr delete 192.168.192.254 peer 192.168.192.1 dev qvtest0\n");
  clear_log();
  qlinq_vpn_os_teardown_network(&cfg, "qvtest0", "", &state);
  expect_log("");
  assert(unsetenv("QVPN_FAIL_COMMAND") == 0);
  puts("ok 4 - partial server setup removes only its successful NAT rule");
}

static void test_failed_cleanup_retry(void) {
  qlinq_vpn_config_t cfg = config_for(QLINQ_VPN_ROLE_CLIENT);
  qlinq_vpn_os_network_state_t state = {0};
  char err[256] = {0};
  clear_log();
  assert(qlinq_vpn_os_setup_network(&cfg, "qvtest0", "198.51.100.1", &state,
                                    err, sizeof(err)));
  clear_log();
  assert(setenv("QVPN_FAIL_COMMAND",
                "ip -6 rule delete priority 14139 not fwmark 42069 table 42069",
                1) == 0);
  qlinq_vpn_os_teardown_network(&cfg, "qvtest0", "198.51.100.1", &state);
  assert(state.applied != 0);
  expect_log(CLIENT_LAST_DELETE CLIENT_ROUTE_DELETE CLIENT_ADDR_DELETE);
  assert(unsetenv("QVPN_FAIL_COMMAND") == 0);
  clear_log();
  qlinq_vpn_os_teardown_network(&cfg, "qvtest0", "198.51.100.1", &state);
  assert(state.applied == 0);
  expect_log(CLIENT_LAST_DELETE);
  clear_log();
  qlinq_vpn_os_teardown_network(&cfg, "qvtest0", "198.51.100.1", &state);
  expect_log("");
  puts("ok 5 - failed cleanup retains ownership for a precise retry");
}

int main(void) {
  char rejected_name[IFNAMSIZ];
  assert(qlinq_vpn_os_tun_create(rejected_name,
                                 "interface-name-exceeds-limit") == -1);
  assert(errno == EINVAL);
  assert(qlinq_vpn_os_tun_create(rejected_name, "../invalid") == -1);
  assert(errno == EINVAL);
  assert(mkdtemp(test_dir));
  path_for(log_path, "commands.log");
  char script_path[256];
  path_for(script_path, "fake-command");
  FILE *script = fopen(script_path, "w");
  assert(script);
  assert(fputs("#!/bin/sh\n"
               "command=${0##*/}\n"
               "for arg do command=\"$command $arg\"; done\n"
               "printf '%s\\n' \"$command\" >> \"$QVPN_COMMAND_LOG\"\n"
               "[ \"$command\" != \"${QVPN_FAIL_COMMAND-}\" ]\n",
               script) >= 0);
  assert(fclose(script) == 0 && chmod(script_path, 0700) == 0);
  static const char *const names[] = {"ip", "iptables", "sysctl"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    char path[256];
    path_for(path, names[i]);
    assert(symlink(script_path, path) == 0);
  }
  /* restrict PATH to test stubs */
  assert(setenv("PATH", test_dir, 1) == 0);
  assert(setenv("QVPN_COMMAND_LOG", log_path, 1) == 0);
  assert(unsetenv("QVPN_FAIL_COMMAND") == 0);
  test_exact_and_idempotent_cleanup();
  test_ipv6_failure_rollback();
  test_existing_route_preserved();
  test_partial_server_nat_rollback();
  test_failed_cleanup_retry();
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    char path[256];
    path_for(path, names[i]);
    assert(unlink(path) == 0);
  }
  assert(unlink(script_path) == 0);
  assert(unlink(log_path) == 0);
  assert(rmdir(test_dir) == 0);
  return 0;
}
