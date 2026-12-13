#include "os.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/if_tun.h>
#elif defined(__APPLE__)
#include <net/if_utun.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#endif

bool qlinq_vpn_os_set_nonblocking(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static bool valid_tun_name(const char *name) {
  return !name || !*name ||
         (strlen(name) < IFNAMSIZ && !strchr(name, '/') &&
          strcmp(name, ".") != 0 && strcmp(name, "..") != 0);
}

#ifdef __linux__
int qlinq_vpn_os_tun_create(char if_name[IFNAMSIZ], const char *wanted_name) {
  if (!if_name || !valid_tun_name(wanted_name)) {
    errno = EINVAL;
    return -1;
  }
  int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
  if (fd < 0)
    return -1;

  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  if (wanted_name && *wanted_name && strcmp(wanted_name, "auto") != 0)
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", wanted_name);

  if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
    int err = errno;
    close(fd);
    errno = err;
    return -1;
  }
  snprintf(if_name, IFNAMSIZ, "%s", ifr.ifr_name);
  /* avoid linux 500-pkt TUN ptr_ring tail-drops under softirq TCP bursts */
  (void)qlinq_vpn_os_tun_set_txqlen(if_name, QLINQ_VPN_DEFAULT_TUN_TXQLEN);
  return fd;
}
#elif defined(__APPLE__)
static int utun_open_unit(char if_name[IFNAMSIZ], unsigned int unit) {
  int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
  if (fd < 0)
    return -1;

  struct ctl_info ci;
  memset(&ci, 0, sizeof(ci));
  snprintf(ci.ctl_name, sizeof(ci.ctl_name), "%s", UTUN_CONTROL_NAME);
  if (ioctl(fd, CTLIOCGINFO, &ci) != 0) {
    int err = errno;
    close(fd);
    errno = err;
    return -1;
  }

  struct sockaddr_ctl sc;
  memset(&sc, 0, sizeof(sc));
  sc.sc_id = ci.ctl_id;
  sc.sc_len = sizeof(sc);
  sc.sc_family = AF_SYSTEM;
  sc.ss_sysaddr = AF_SYS_CONTROL;
  sc.sc_unit = unit + 1U;
  if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) != 0) {
    int err = errno;
    close(fd);
    errno = err;
    return -1;
  }
  snprintf(if_name, IFNAMSIZ, "utun%u", unit);
  return fd;
}

int qlinq_vpn_os_tun_create(char if_name[IFNAMSIZ], const char *wanted_name) {
  if (!if_name || !valid_tun_name(wanted_name)) {
    errno = EINVAL;
    return -1;
  }
  unsigned int unit = 0;
  if (!wanted_name || !*wanted_name || strcmp(wanted_name, "auto") == 0) {
    for (unit = 0; unit < 32U; unit++) {
      int fd = utun_open_unit(if_name, unit);
      if (fd >= 0)
        return fd;
    }
    return -1;
  }
  if (strncmp(wanted_name, "utun", 4) != 0 || !wanted_name[4] ||
      strspn(wanted_name + 4, "0123456789") != strlen(wanted_name + 4)) {
    errno = EINVAL;
    return -1;
  }
  errno = 0;
  unsigned long parsed_unit = strtoul(wanted_name + 4, NULL, 10);
  if (errno || parsed_unit >= UINT_MAX) {
    errno = EINVAL;
    return -1;
  }
  return utun_open_unit(if_name, (unsigned int)parsed_unit);
}
#else
int qlinq_vpn_os_tun_create(char if_name[IFNAMSIZ], const char *wanted_name) {
  if (!if_name || !valid_tun_name(wanted_name)) {
    errno = EINVAL;
    return -1;
  }
  char path[64];
  if (!wanted_name || !*wanted_name || strcmp(wanted_name, "auto") == 0) {
    for (unsigned int i = 0; i < 32U; i++) {
      snprintf(if_name, IFNAMSIZ, "tun%u", i);
      snprintf(path, sizeof(path), "/dev/%s", if_name);
      int fd = open(path, O_RDWR | O_CLOEXEC);
      if (fd >= 0)
        return fd;
    }
    return -1;
  }
  snprintf(if_name, IFNAMSIZ, "%s", wanted_name);
  snprintf(path, sizeof(path), "/dev/%s", wanted_name);
  return open(path, O_RDWR | O_CLOEXEC);
}
#endif

bool qlinq_vpn_os_tun_query_name(int fd, char if_name[IFNAMSIZ]) {
  if (fd < 0 || !if_name)
    return false;
#if defined(__linux__) && defined(TUNGETIFF)
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  if (ioctl(fd, TUNGETIFF, &ifr) == 0 && ifr.ifr_name[0]) {
    snprintf(if_name, IFNAMSIZ, "%s", ifr.ifr_name);
    return true;
  }
#elif defined(__APPLE__) && defined(UTUN_OPT_IFNAME)
  socklen_t len = IFNAMSIZ;
  if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, if_name, &len) == 0 &&
      if_name[0]) {
    if_name[IFNAMSIZ - 1] = '\0';
    return true;
  }
#endif
  return false;
}

int qlinq_vpn_os_tun_set_mtu(const char *if_name, uint16_t mtu) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    return -1;
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  ifr.ifr_mtu = (int)mtu;
  snprintf(ifr.ifr_name, IFNAMSIZ, "%s", if_name);
  int rc = ioctl(fd, SIOCSIFMTU, &ifr);
  int err = errno;
  close(fd);
  errno = err;
  return rc;
}

int qlinq_vpn_os_tun_set_txqlen(const char *if_name, uint32_t qlen) {
#if defined(__linux__) && defined(SIOCSIFTXQLEN)
  if (!if_name || !*if_name || qlen == 0 || qlen > INT_MAX) {
    errno = EINVAL;
    return -1;
  }
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    return -1;
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  ifr.ifr_qlen = (int)qlen;
  snprintf(ifr.ifr_name, IFNAMSIZ, "%.*s", (int)(IFNAMSIZ - 1), if_name);
  int rc = ioctl(fd, SIOCSIFTXQLEN, &ifr);
  int err = errno;
  close(fd);
  errno = err;
  return rc;
#else
  (void)if_name;
  (void)qlen;
  return 0;
#endif
}

bool qlinq_vpn_os_get_if_mtu(const char *if_name, uint16_t *mtu_out) {
#ifdef SIOCGIFMTU
  if (!if_name || !*if_name || !mtu_out)
    return false;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    return false;
  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  snprintf(ifr.ifr_name, IFNAMSIZ, "%.*s", (int)(IFNAMSIZ - 1), if_name);
  int rc = ioctl(fd, SIOCGIFMTU, &ifr);
  close(fd);
  if (rc != 0 || ifr.ifr_mtu <= 0 || ifr.ifr_mtu > UINT16_MAX)
    return false;
  *mtu_out = (uint16_t)ifr.ifr_mtu;
  return true;
#else
  (void)if_name;
  (void)mtu_out;
  return false;
#endif
}

#if defined(__APPLE__) || defined(__OpenBSD__)
ssize_t qlinq_vpn_os_tun_read(int fd, uint8_t *buf, size_t cap) {
  uint32_t family = 0;
  struct iovec iov[2] = {
      {.iov_base = &family, .iov_len = sizeof(family)},
      {.iov_base = buf, .iov_len = cap},
  };
  ssize_t n = readv(fd, iov, 2);
  if (n < 0)
    return -1;
  if ((size_t)n <= sizeof(family))
    return 0;
  return n - (ssize_t)sizeof(family);
}

ssize_t qlinq_vpn_os_tun_write(int fd, const uint8_t *buf, size_t len) {
  if (len < 20)
    return 0;
  uint32_t family;
  switch (buf[0] >> 4) {
  case 4:
    family = htonl(AF_INET);
    break;
  case 6:
    family = htonl(AF_INET6);
    break;
  default:
    errno = EINVAL;
    return -1;
  }
  struct iovec iov[2] = {
      {.iov_base = &family, .iov_len = sizeof(family)},
      {.iov_base = (void *)buf, .iov_len = len},
  };
  ssize_t n = writev(fd, iov, 2);
  if (n <= (ssize_t)sizeof(family))
    return n < 0 ? -1 : 0;
  return n - (ssize_t)sizeof(family);
}
#else
ssize_t qlinq_vpn_os_tun_read(int fd, uint8_t *buf, size_t cap) {
  ssize_t n;
  do {
    n = read(fd, buf, cap);
  } while (n < 0 && errno == EINTR);
  return n;
}

ssize_t qlinq_vpn_os_tun_write(int fd, const uint8_t *buf, size_t len) {
  ssize_t n;
  do {
    n = write(fd, buf, len);
  } while (n < 0 && errno == EINTR);
  return n;
}
#endif

static atomic_uint g_test_resolve_delay_ms;

void qlinq_vpn_test_set_resolve_delay_ms(uint32_t delay_ms) {
  atomic_store_explicit(&g_test_resolve_delay_ms, delay_ms,
                        memory_order_relaxed);
}

static bool addrinfo_route_usable(const struct addrinfo *ai,
                                  char numeric_ip[128]) {
  if (!ai || !ai->ai_addr ||
      (ai->ai_family != AF_INET && ai->ai_family != AF_INET6))
    return false;
  if (getnameinfo(ai->ai_addr, ai->ai_addrlen, numeric_ip, 128, NULL, 0,
                  NI_NUMERICHOST) != 0 ||
      strchr(numeric_ip, '%') != NULL)
    return false;

  int fd = socket(ai->ai_family, SOCK_DGRAM, 0);
  if (fd < 0)
    return false;
  struct sockaddr_storage target;
  memset(&target, 0, sizeof(target));
  memcpy(&target, ai->ai_addr, ai->ai_addrlen);
  if (ai->ai_family == AF_INET &&
      ((struct sockaddr_in *)&target)->sin_port == 0)
    ((struct sockaddr_in *)&target)->sin_port = htons(QLINQ_VPN_DEFAULT_PORT);
  else if (ai->ai_family == AF_INET6 &&
           ((struct sockaddr_in6 *)&target)->sin6_port == 0)
    ((struct sockaddr_in6 *)&target)->sin6_port = htons(QLINQ_VPN_DEFAULT_PORT);

  /* UDP connect checks kernel route availability without sending packets */
  bool ok = connect(fd, (const struct sockaddr *)&target, ai->ai_addrlen) == 0;
  close(fd);
  return ok;
}

bool qlinq_vpn_os_resolve_host(const char *host, uint16_t port,
                               char numeric_ip[128],
                               struct sockaddr_storage *addr_out,
                               socklen_t *len_out) {
  if (!host || !*host || !numeric_ip)
    return false;

  uint32_t delay_ms =
      atomic_load_explicit(&g_test_resolve_delay_ms, memory_order_relaxed);
  if (delay_ms > 0) {
    struct timespec ts = {
        .tv_sec = (time_t)(delay_ms / 1000U),
        .tv_nsec = (long)(delay_ms % 1000U) * 1000000L,
    };
    nanosleep(&ts, NULL);
  }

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

  char port_str[16];
  snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;

  struct addrinfo *res = NULL;
  if (getaddrinfo(clean, port_str, &hints, &res) != 0 || !res)
    return false;

  /* preserve getaddrinfo preference order among route-usable candidates */
  const struct addrinfo *chosen = NULL;
  char candidate_ip[128] = {0};
  for (const struct addrinfo *it = res; it; it = it->ai_next) {
    if (addrinfo_route_usable(it, candidate_ip)) {
      chosen = it;
      break;
    }
  }
  if (!chosen) {
    for (const struct addrinfo *it = res; it; it = it->ai_next) {
      if ((it->ai_family == AF_INET || it->ai_family == AF_INET6) &&
          getnameinfo(it->ai_addr, it->ai_addrlen, candidate_ip,
                      sizeof(candidate_ip), NULL, 0, NI_NUMERICHOST) == 0 &&
          strchr(candidate_ip, '%') == NULL) {
        chosen = it;
        break;
      }
    }
  }

  bool ok = chosen != NULL;
  if (ok) {
    snprintf(numeric_ip, 128, "%s", candidate_ip);
    if (addr_out) {
      memset(addr_out, 0, sizeof(*addr_out));
      memcpy(addr_out, chosen->ai_addr, chosen->ai_addrlen);
    }
    if (len_out)
      *len_out = chosen->ai_addrlen;
  }
  freeaddrinfo(res);
  return ok;
}

#ifdef __linux__
static bool linux_default_route_attr(const char *attr, char *out, size_t cap) {
  int pfd[2];
  if (pipe(pfd) != 0)
    return false;
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return false;
  }
  if (pid == 0) {
    close(pfd[0]);
    (void)dup2(pfd[1], STDOUT_FILENO);
    if (pfd[1] > 2)
      close(pfd[1]);
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      (void)dup2(devnull, STDERR_FILENO);
      if (devnull > 2)
        close(devnull);
    }
    char *const argv[] = {"ip", "route", "show", "default", NULL};
    execvp(argv[0], argv);
    _exit(127);
  }
  close(pfd[1]);
  char buf[4096];
  size_t used = 0;
  while (used + 1 < sizeof(buf)) {
    ssize_t n = read(pfd[0], buf + used, sizeof(buf) - 1 - used);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    used += (size_t)n;
  }
  close(pfd[0]);
  buf[used] = '\0';

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);
  if (waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    return false;

  bool in_default = false;
  char *save = NULL;
  for (char *tok = strtok_r(buf, " \t\r\n", &save); tok;
       tok = strtok_r(NULL, " \t\r\n", &save)) {
    if (strcmp(tok, "default") == 0 || strcmp(tok, "0.0.0.0/0") == 0) {
      in_default = true;
      continue;
    }
    if (in_default && strcmp(tok, attr) == 0) {
      char *val = strtok_r(NULL, " \t\r\n", &save);
      if (!val || !val[0] || strlen(val) >= cap)
        return false;
      strcpy(out, val);
      return true;
    }
  }
  return false;
}
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
static bool read_shell_first_token(const char *cmd, char *out, size_t cap) {
  FILE *fp = popen(cmd, "r");
  if (!fp)
    return false;
  char line[128];
  bool ok = fgets(line, sizeof(line), fp) != NULL;
  pclose(fp);
  if (!ok)
    return false;
  char *nl = strpbrk(line, "\r\n \t");
  if (nl)
    *nl = '\0';
  if (!line[0] || strlen(line) >= cap)
    return false;
  strcpy(out, line);
  return true;
}
#endif

bool qlinq_vpn_os_default_gw(char gw_out[64]) {
#ifdef __linux__
  return linux_default_route_attr("via", gw_out, 64);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
  return read_shell_first_token(
      "route -n get default 2>/dev/null | awk '/gateway:/{print $2; exit}'",
      gw_out, 64);
#else
  (void)gw_out;
  return false;
#endif
}

bool qlinq_vpn_os_default_ext_if(char if_out[IFNAMSIZ]) {
#ifdef __linux__
  return linux_default_route_attr("dev", if_out, IFNAMSIZ);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
  return read_shell_first_token(
      "route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}'",
      if_out, IFNAMSIZ);
#else
  (void)if_out;
  return false;
#endif
}

static int run_argv(char *const argv[], bool silent) {
  pid_t pid = fork();
  if (pid < 0)
    return -1;
  if (pid == 0) {
    if (silent) {
      int devnull = open("/dev/null", O_WRONLY);
      if (devnull >= 0) {
        (void)dup2(devnull, STDOUT_FILENO);
        (void)dup2(devnull, STDERR_FILENO);
        if (devnull > 2)
          close(devnull);
      }
    }
    execvp(argv[0], argv);
    _exit(127);
  }
  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);
  if (waited < 0)
    return -1;
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

enum {
  NET_ADDR4 = 1U << 0,
  NET_ADDR6 = 1U << 1,
  NET_NAT = 1U << 2,
  NET_FORWARD_OUT = 1U << 3,
  NET_FORWARD_IN = 1U << 4,
  NET_SERVER_ROUTE = 1U << 5,
  NET_ROUTE4 = 1U << 6,
  NET_RULE4 = 1U << 7,
  NET_SUPPRESS4 = 1U << 8,
  NET_ROUTE6 = 1U << 9,
  NET_RULE6 = 1U << 10,
  NET_SUPPRESS6 = 1U << 11,
  NET_LINK = 1U << 12
};

#ifdef __linux__
static bool linux_query_route_cmd(char *const argv[], char *gw_out,
                                  size_t gw_cap, char *dev_out, size_t dev_cap,
                                  bool *non_empty_out) {
  if (gw_out && gw_cap)
    gw_out[0] = '\0';
  if (dev_out && dev_cap)
    dev_out[0] = '\0';
  if (non_empty_out)
    *non_empty_out = false;
  int pfd[2];
  if (pipe(pfd) != 0)
    return false;
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return false;
  }
  if (pid == 0) {
    close(pfd[0]);
    (void)dup2(pfd[1], STDOUT_FILENO);
    if (pfd[1] > 2)
      close(pfd[1]);
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      (void)dup2(devnull, STDERR_FILENO);
      if (devnull > 2)
        close(devnull);
    }
    execvp(argv[0], argv);
    _exit(127);
  }
  close(pfd[1]);
  char buf[2048];
  size_t used = 0;
  while (used + 1 < sizeof(buf)) {
    ssize_t n = read(pfd[0], buf + used, sizeof(buf) - 1 - used);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    used += (size_t)n;
  }
  close(pfd[0]);
  buf[used] = '\0';

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);
  if (waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    return false;

  char *save = NULL;
  bool any_token = false;
  for (char *tok = strtok_r(buf, " \t\r\n", &save); tok;
       tok = strtok_r(NULL, " \t\r\n", &save)) {
    any_token = true;
    if (strcmp(tok, "via") == 0) {
      char *val = strtok_r(NULL, " \t\r\n", &save);
      if (val && val[0] && gw_out && strlen(val) < gw_cap)
        strcpy(gw_out, val);
    } else if (strcmp(tok, "dev") == 0) {
      char *val = strtok_r(NULL, " \t\r\n", &save);
      if (val && val[0] && dev_out && strlen(val) < dev_cap)
        strcpy(dev_out, val);
    }
  }
  if (non_empty_out)
    *non_empty_out = any_token;
  return (gw_out && gw_out[0]) || (dev_out && dev_out[0]);
}

static bool linux_route_get(const char *target_ip, bool ipv6, char *gw_out,
                            size_t gw_cap, char *dev_out, size_t dev_cap) {
  if (ipv6) {
    char *const argv[] = {"ip", "-6", "route", "get", (char *)target_ip, NULL};
    return linux_query_route_cmd(argv, gw_out, gw_cap, dev_out, dev_cap, NULL);
  }
  char *const argv[] = {"ip", "route", "get", (char *)target_ip, NULL};
  return linux_query_route_cmd(argv, gw_out, gw_cap, dev_out, dev_cap, NULL);
}

static bool linux_exact_route_get(const char *route_dst, bool ipv6,
                                  char *gw_out, size_t gw_cap, char *dev_out,
                                  size_t dev_cap) {
  bool non_empty = false;
  if (ipv6) {
    char *const argv[] = {
        "ip", "-6", "route", "show", "exact", (char *)route_dst, NULL};
    (void)linux_query_route_cmd(argv, gw_out, gw_cap, dev_out, dev_cap,
                                &non_empty);
  } else {
    char *const argv[] = {"ip",    "route",           "show",
                          "exact", (char *)route_dst, NULL};
    (void)linux_query_route_cmd(argv, gw_out, gw_cap, dev_out, dev_cap,
                                &non_empty);
  }
  return non_empty;
}

static bool prepare_client_server_route(const qlinq_vpn_config_t *cfg,
                                        const char *if_name,
                                        const char *resolved_server_ip,
                                        qlinq_vpn_os_network_state_t *state,
                                        char *err_buf, size_t err_cap) {
  state->server_route_dst[0] = '\0';
  state->server_gw[0] = '\0';
  state->server_dev[0] = '\0';
  state->server_is_ipv6 = false;
  if (!resolved_server_ip || !resolved_server_ip[0])
    return true;

  struct in_addr srv4;
  struct in6_addr srv6;
  if (inet_pton(AF_INET, resolved_server_ip, &srv4) == 1) {
    if ((ntohl(srv4.s_addr) >> 24) == 127U)
      return true;
    snprintf(state->server_route_dst, sizeof(state->server_route_dst), "%s/32",
             resolved_server_ip);
    state->server_is_ipv6 = false;
  } else if (inet_pton(AF_INET6, resolved_server_ip, &srv6) == 1) {
    if (IN6_IS_ADDR_LOOPBACK(&srv6) || IN6_IS_ADDR_LINKLOCAL(&srv6))
      return true;
    snprintf(state->server_route_dst, sizeof(state->server_route_dst), "%s/128",
             resolved_server_ip);
    state->server_is_ipv6 = true;
  } else {
    return true;
  }

  char existing_gw[64] = {0};
  char existing_dev[IFNAMSIZ] = {0};
  bool have_exact = linux_exact_route_get(
      state->server_route_dst, state->server_is_ipv6, existing_gw,
      sizeof(existing_gw), existing_dev, sizeof(existing_dev));
  bool exact_is_physical =
      have_exact && (!if_name || strcmp(existing_dev, if_name) != 0);

  if (cfg->ext_if_or_gw[0] && strcmp(cfg->ext_if_or_gw, "auto") != 0) {
    struct in_addr gw4;
    struct in6_addr gw6;
    if (inet_pton(AF_INET, cfg->ext_if_or_gw, &gw4) == 1) {
      if (state->server_is_ipv6) {
        if (err_buf && err_cap)
          snprintf(err_buf, err_cap,
                   "IPv4 gateway '%s' cannot route IPv6 server '%s'",
                   cfg->ext_if_or_gw, resolved_server_ip);
        return false;
      }
      if (exact_is_physical && strcmp(existing_gw, cfg->ext_if_or_gw) == 0) {
        state->server_route_dst[0] = '\0';
        return true;
      }
      snprintf(state->server_gw, sizeof(state->server_gw), "%s",
               cfg->ext_if_or_gw);
      return true;
    }
    if (inet_pton(AF_INET6, cfg->ext_if_or_gw, &gw6) == 1) {
      if (!state->server_is_ipv6) {
        if (err_buf && err_cap)
          snprintf(err_buf, err_cap,
                   "IPv6 gateway '%s' cannot route IPv4 server '%s'",
                   cfg->ext_if_or_gw, resolved_server_ip);
        return false;
      }
      if (exact_is_physical && strcmp(existing_gw, cfg->ext_if_or_gw) == 0) {
        state->server_route_dst[0] = '\0';
        return true;
      }
      snprintf(state->server_gw, sizeof(state->server_gw), "%s",
               cfg->ext_if_or_gw);
      return true;
    }
    if (strlen(cfg->ext_if_or_gw) >= sizeof(state->server_dev)) {
      if (err_buf && err_cap)
        snprintf(err_buf, err_cap, "invalid gateway or interface '%s'",
                 cfg->ext_if_or_gw);
      return false;
    }
    if (exact_is_physical && strcmp(existing_dev, cfg->ext_if_or_gw) == 0) {
      state->server_route_dst[0] = '\0';
      return true;
    }
    snprintf(state->server_dev, sizeof(state->server_dev), "%s",
             cfg->ext_if_or_gw);
    return true;
  }

  /* reuse pre-existing physical host route in main without taking ownership */
  if (exact_is_physical) {
    state->server_route_dst[0] = '\0';
    return true;
  }

  (void)linux_route_get(resolved_server_ip, state->server_is_ipv6,
                        state->server_gw, sizeof(state->server_gw),
                        state->server_dev, sizeof(state->server_dev));
  if (strcmp(state->server_dev, "lo") == 0) {
    state->server_route_dst[0] = '\0';
    state->server_gw[0] = '\0';
    state->server_dev[0] = '\0';
    return true;
  }
  if (if_name && strcmp(state->server_dev, if_name) == 0) {
    state->server_gw[0] = '\0';
    state->server_dev[0] = '\0';
  }
  if (!state->server_gw[0] && !state->server_dev[0] && !state->server_is_ipv6) {
    (void)qlinq_vpn_os_default_gw(state->server_gw);
    (void)qlinq_vpn_os_default_ext_if(state->server_dev);
  }
  if (!state->server_gw[0] && !state->server_dev[0]) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap,
               "cannot determine physical route to server '%s'; specify gw_ip "
               "explicitly",
               resolved_server_ip);
    return false;
  }
  return true;
}

/* apply and revert exact per-session network changes */
static bool change_network(const qlinq_vpn_config_t *cfg, const char *if_name,
                           qlinq_vpn_os_network_state_t *state, bool add) {
  char local6[64], remote6[80], mark[32], priority[32], suppress_priority[32];
  snprintf(local6, sizeof(local6), "%s", cfg->local_tun_ip6);
  if (!local6[0] && !qlinq_vpn_derive_ipv6_from_ipv4(cfg->local_tun_ip, local6))
    return false;
  char peer6[64];
  snprintf(peer6, sizeof(peer6), "%s", cfg->remote_tun_ip6);
  if (!peer6[0] && !qlinq_vpn_derive_ipv6_from_ipv4(cfg->remote_tun_ip, peer6))
    return false;
  snprintf(remote6, sizeof(remote6), "%s/128", peer6);
  uint32_t table = cfg->fwmark ? cfg->fwmark : QLINQ_VPN_DEFAULT_FWMARK;
  snprintf(mark, sizeof(mark), "%u", table);
  /* keep rule priority ahead of main table (32766) */
  snprintf(suppress_priority, sizeof(suppress_priority), "%u",
           10000U + table % 10000U * 2U);
  snprintf(priority, sizeof(priority), "%u", 10001U + table % 10000U * 2U);
  char *op = add ? "add" : "delete";
  char *fwop = add ? "-A" : "-D";
  char *link[] = {
      "ip", "link", "set", "dev", (char *)if_name, add ? "up" : "down", NULL};
  char *addr4[] = {"ip",   "addr",
                   op,     (char *)cfg->local_tun_ip,
                   "peer", (char *)cfg->remote_tun_ip,
                   "dev",  (char *)if_name,
                   NULL};
  char *addr6[] = {"ip",    "-6",  "addr",          op,  local6, "peer",
                   remote6, "dev", (char *)if_name, NULL};
  char *nat[] = {"iptables", "-w",
                 "-t",       "nat",
                 fwop,       "POSTROUTING",
                 "-o",       state->ext_if,
                 "-s",       (char *)cfg->remote_tun_ip,
                 "-j",       "MASQUERADE",
                 NULL};
  char *fwd_out[] = {
      "iptables", "-w",          "-t", "filter",
      fwop,       "FORWARD",     "-i", (char *)if_name,
      "-o",       state->ext_if, "-s", (char *)cfg->remote_tun_ip,
      "-j",       "ACCEPT",      NULL};
  char *fwd_in[] = {"iptables", "-w",
                    "-t",       "filter",
                    fwop,       "FORWARD",
                    "-i",       state->ext_if,
                    "-o",       (char *)if_name,
                    "-d",       (char *)cfg->remote_tun_ip,
                    "-m",       "state",
                    "--state",  "RELATED,ESTABLISHED",
                    "-j",       "ACCEPT",
                    NULL};
  char *srv_rt[11];
  size_t srv_idx = 0;
  srv_rt[srv_idx++] = "ip";
  if (state->server_is_ipv6)
    srv_rt[srv_idx++] = "-6";
  srv_rt[srv_idx++] = "route";
  srv_rt[srv_idx++] = op;
  srv_rt[srv_idx++] = state->server_route_dst;
  if (state->server_gw[0]) {
    srv_rt[srv_idx++] = "via";
    srv_rt[srv_idx++] = state->server_gw;
  }
  if (state->server_dev[0]) {
    srv_rt[srv_idx++] = "dev";
    srv_rt[srv_idx++] = state->server_dev;
  }
  srv_rt[srv_idx] = NULL;

  char *rt4[] = {"ip",    "route", op,  "default", "dev", (char *)if_name,
                 "table", mark,    NULL};
  char *rl4[] = {"ip",     "rule", op,      "priority", priority, "not",
                 "fwmark", mark,   "table", mark,       NULL};
  char *sup4[] = {"ip",
                  "rule",
                  op,
                  "priority",
                  suppress_priority,
                  "table",
                  "main",
                  "suppress_prefixlength",
                  "0",
                  NULL};
  char *rt6[] = {"ip",    "-6", "route", op, "default", "dev", (char *)if_name,
                 "table", mark, NULL};
  char *rl6[] = {"ip",  "-6",     "rule", op,      "priority", priority,
                 "not", "fwmark", mark,   "table", mark,       NULL};
  char *sup6[] = {"ip",    "-6",       "rule",
                  op,      "priority", suppress_priority,
                  "table", "main",     "suppress_prefixlength",
                  "0",     NULL};
  struct {
    unsigned int bit;
    char **argv;
    bool needed;
  } commands[] = {
      /* bring TUN up first so reverse teardown deletes IPv6 before link down */
      {NET_LINK, link, true},
      {NET_ADDR4, addr4, true},
      {NET_ADDR6, addr6, cfg->block_ipv6_leak},
      {NET_NAT, nat, cfg->role == QLINQ_VPN_ROLE_SERVER},
      {NET_FORWARD_OUT, fwd_out, cfg->role == QLINQ_VPN_ROLE_SERVER},
      {NET_FORWARD_IN, fwd_in, cfg->role == QLINQ_VPN_ROLE_SERVER},
      /* pin physical host route to server so strict rp_filter passes */
      {NET_SERVER_ROUTE, srv_rt,
       cfg->role == QLINQ_VPN_ROLE_CLIENT &&
           state->server_route_dst[0] != '\0'},
      {NET_ROUTE4, rt4, cfg->role == QLINQ_VPN_ROLE_CLIENT},
      /* install main-table exceptions before routing traffic to TUN */
      {NET_SUPPRESS4, sup4, cfg->role == QLINQ_VPN_ROLE_CLIENT},
      {NET_RULE4, rl4, cfg->role == QLINQ_VPN_ROLE_CLIENT},
      {NET_ROUTE6, rt6,
       cfg->role == QLINQ_VPN_ROLE_CLIENT && cfg->block_ipv6_leak},
      {NET_SUPPRESS6, sup6,
       cfg->role == QLINQ_VPN_ROLE_CLIENT && cfg->block_ipv6_leak},
      {NET_RULE6, rl6,
       cfg->role == QLINQ_VPN_ROLE_CLIENT && cfg->block_ipv6_leak},
  };
  size_t count = sizeof(commands) / sizeof(commands[0]);
  if (add) {
    for (size_t i = 0; i < count; i++) {
      if (!commands[i].needed)
        continue;
      if (run_argv(commands[i].argv, false) != 0)
        return false;
      state->applied |= commands[i].bit;
    }
  } else {
    for (size_t i = count; i > 0;) {
      --i;
      if ((state->applied & commands[i].bit) &&
          run_argv(commands[i].argv, true) == 0)
        state->applied &= ~commands[i].bit;
    }
  }
  return state->applied == 0 || add;
}
#endif

bool qlinq_vpn_os_setup_network(const qlinq_vpn_config_t *cfg,
                                const char *if_name,
                                const char *resolved_server_ip,
                                qlinq_vpn_os_network_state_t *state,
                                char *err_buf, size_t err_cap) {
  if (!cfg || !if_name || !*if_name || !state || state->applied)
    return false;
#ifdef __linux__
  if (cfg->role == QLINQ_VPN_ROLE_SERVER) {
    if (cfg->ext_if_or_gw[0] && strcmp(cfg->ext_if_or_gw, "auto") != 0)
      snprintf(state->ext_if, sizeof(state->ext_if), "%s", cfg->ext_if_or_gw);
    else if (!qlinq_vpn_os_default_ext_if(state->ext_if)) {
      if (err_buf && err_cap)
        snprintf(err_buf, err_cap,
                 "cannot determine external interface; specify it explicitly");
      return false;
    }
    char *forward[] = {"sysctl", "-w", "net.ipv4.ip_forward=1", NULL};
    if (run_argv(forward, false) != 0) {
      if (err_buf && err_cap)
        snprintf(err_buf, err_cap, "failed to enable IPv4 forwarding");
      return false;
    }
  } else if (!prepare_client_server_route(cfg, if_name, resolved_server_ip,
                                          state, err_buf, err_cap)) {
    return false;
  }
  if (qlinq_vpn_os_tun_set_mtu(if_name, cfg->mtu) != 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "failed to set MTU on %s", if_name);
    return false;
  }
  (void)qlinq_vpn_os_tun_set_txqlen(if_name, QLINQ_VPN_DEFAULT_TUN_TXQLEN);
  if (!change_network(cfg, if_name, state, true)) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap,
               "failed to configure tunnel addresses, link, firewall, or "
               "IPv4/IPv6 routes");
    (void)qlinq_vpn_os_teardown_network(cfg, if_name, resolved_server_ip,
                                        state);
    return false;
  }
  return true;
#else
  (void)resolved_server_ip;
  /* fail until dual-stack routing and exit NAT are supported on this OS */
  if (err_buf && err_cap)
    snprintf(err_buf, err_cap,
             "automatic networking is currently supported only on Linux; "
             "configure routing manually with --no-routes");
  return false;
#endif
}

bool qlinq_vpn_os_teardown_network(const qlinq_vpn_config_t *cfg,
                                   const char *if_name,
                                   const char *resolved_server_ip,
                                   qlinq_vpn_os_network_state_t *state) {
  (void)resolved_server_ip;
  if (!cfg || !if_name || !*if_name || !state)
    return false;
#ifdef __linux__
  return change_network(cfg, if_name, state, false);
#else
  return state->applied == 0;
#endif
}
