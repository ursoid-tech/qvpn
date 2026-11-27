#include "os.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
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

#ifdef __linux__
int qlinq_vpn_os_tun_create(char if_name[IFNAMSIZ], const char *wanted_name) {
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
  unsigned int unit = 0;
  if (!wanted_name || !*wanted_name || strcmp(wanted_name, "auto") == 0) {
    for (unit = 0; unit < 32U; unit++) {
      int fd = utun_open_unit(if_name, unit);
      if (fd >= 0)
        return fd;
    }
    return -1;
  }
  if (sscanf(wanted_name, "utun%u", &unit) != 1) {
    errno = EINVAL;
    return -1;
  }
  return utun_open_unit(if_name, unit);
}
#else
int qlinq_vpn_os_tun_create(char if_name[IFNAMSIZ], const char *wanted_name) {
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

bool qlinq_vpn_os_resolve_host(const char *host, uint16_t port,
                               char numeric_ip[128],
                               struct sockaddr_storage *addr_out,
                               socklen_t *len_out) {
  if (!host || !*host || !numeric_ip)
    return false;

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

  /* prefer IPv4 when dual-stack so default v4 bind paths match */
  const struct addrinfo *chosen = res;
  for (const struct addrinfo *it = res; it; it = it->ai_next) {
    if (it->ai_family == AF_INET) {
      chosen = it;
      break;
    }
  }

  bool ok = getnameinfo(chosen->ai_addr, chosen->ai_addrlen, numeric_ip, 128,
                        NULL, 0, NI_NUMERICHOST) == 0;
  if (ok) {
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

bool qlinq_vpn_os_default_gw(char gw_out[64]) {
#ifdef __linux__
  return read_shell_first_token(
      "ip route show default 2>/dev/null | awk '/default/{print $3; exit}'",
      gw_out, 64);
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
  return read_shell_first_token(
      "ip route show default 2>/dev/null | awk '/default/{print $5; exit}'",
      if_out, IFNAMSIZ);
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
  if (waitpid(pid, &status, 0) < 0)
    return -1;
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

bool qlinq_vpn_os_setup_network(const qlinq_vpn_config_t *cfg,
                                const char *if_name,
                                const char *resolved_server_ip, char *err_buf,
                                size_t err_cap) {
  if (!cfg || !if_name || !*if_name)
    return false;

  char local6[64], remote6[64];
  snprintf(local6, sizeof(local6), "%s", cfg->local_tun_ip6);
  snprintf(remote6, sizeof(remote6), "%s", cfg->remote_tun_ip6);
  if (!local6[0])
    (void)qlinq_vpn_derive_ipv6_from_ipv4(cfg->local_tun_ip, local6);
  if (!remote6[0])
    (void)qlinq_vpn_derive_ipv6_from_ipv4(cfg->remote_tun_ip, remote6);

#ifdef __linux__
  char peer6_cidr[80];
  snprintf(peer6_cidr, sizeof(peer6_cidr), "%s/96", remote6);

  if (qlinq_vpn_os_tun_set_mtu(if_name, cfg->mtu) != 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "failed to set MTU %u on %s", cfg->mtu,
               if_name);
    return false;
  }

  char *addr4[] = {"ip",   "addr",
                   "add",  (char *)cfg->local_tun_ip,
                   "peer", (char *)cfg->remote_tun_ip,
                   "dev",  (char *)if_name,
                   NULL};
  char *addr6[] = {"ip",   "-6",       "addr", "add",           local6,
                   "peer", peer6_cidr, "dev",  (char *)if_name, NULL};
  char *link_up[] = {"ip", "link", "set", "dev", (char *)if_name, "up", NULL};

  if (run_argv(addr4, false) != 0 || run_argv(link_up, false) != 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "failed to configure IPv4 tunnel on %s",
               if_name);
    return false;
  }
  (void)run_argv(addr6, true);

  if (cfg->role == QLINQ_VPN_ROLE_SERVER) {
    char ext_if[64] = {0};
    if (cfg->ext_if_or_gw[0] && strcmp(cfg->ext_if_or_gw, "auto") != 0)
      snprintf(ext_if, sizeof(ext_if), "%s", cfg->ext_if_or_gw);
    else
      (void)qlinq_vpn_os_default_ext_if(ext_if);

    char *fwd[] = {"sysctl", "-w", "net.ipv4.ip_forward=1", NULL};
    (void)run_argv(fwd, true);

    if (ext_if[0]) {
      char *masq[] = {"iptables", "-t",          "nat",
                      "-A",       "POSTROUTING", "-o",
                      ext_if,     "-s",          (char *)cfg->remote_tun_ip,
                      "-j",       "MASQUERADE",  NULL};
      char *fwd_out[] = {"iptables", "-t", "filter",        "-A",
                         "FORWARD",  "-i", (char *)if_name, "-o",
                         ext_if,     "-j", "ACCEPT",        NULL};
      char *fwd_in[] = {"iptables",
                        "-t",
                        "filter",
                        "-A",
                        "FORWARD",
                        "-i",
                        ext_if,
                        "-o",
                        (char *)if_name,
                        "-m",
                        "state",
                        "--state",
                        "RELATED,ESTABLISHED",
                        "-j",
                        "ACCEPT",
                        NULL};
      (void)run_argv(masq, true);
      (void)run_argv(fwd_out, true);
      (void)run_argv(fwd_in, true);
    }
  } else {
    uint32_t mark = cfg->fwmark ? cfg->fwmark : QLINQ_VPN_DEFAULT_FWMARK;
    char mark_str[32];
    snprintf(mark_str, sizeof(mark_str), "%u", mark);

    char *rt4[] = {"ip",      "route",  "replace",
                   "default", "dev",    (char *)if_name,
                   "table",   mark_str, NULL};
    char *rl4[] = {"ip",     "rule",  "add",    "not", "fwmark",
                   mark_str, "table", mark_str, NULL};
    char *sup4[] = {"ip",    "rule", "add",
                    "table", "main", "suppress_prefixlength",
                    "0",     NULL};
    if (run_argv(rt4, false) != 0 || run_argv(rl4, false) != 0) {
      if (err_buf && err_cap)
        snprintf(err_buf, err_cap, "failed to configure policy routing rules");
      return false;
    }
    (void)run_argv(sup4, true);

    if (cfg->block_ipv6_leak) {
      char *rt6[] = {"ip",      "-6",  "route",         "replace",
                     "default", "dev", (char *)if_name, "table",
                     mark_str,  NULL};
      char *rl6[] = {"ip",     "-6",     "rule",  "add",    "not",
                     "fwmark", mark_str, "table", mark_str, NULL};
      char *sup6[] = {
          "ip", "-6", "rule", "add", "table", "main", "suppress_prefixlength",
          "0",  NULL};
      (void)run_argv(rt6, true);
      (void)run_argv(rl6, true);
      (void)run_argv(sup6, true);
    }
  }
  (void)resolved_server_ip;
  return true;
#elif defined(__APPLE__)
  (void)qlinq_vpn_os_tun_set_mtu(if_name, cfg->mtu);
  char *ifc4[] = {"ifconfig",
                  (char *)if_name,
                  (char *)cfg->local_tun_ip,
                  (char *)cfg->remote_tun_ip,
                  "up",
                  NULL};
  if (run_argv(ifc4, false) != 0) {
    if (err_buf && err_cap)
      snprintf(err_buf, err_cap, "ifconfig failed on %s", if_name);
    return false;
  }
  if (cfg->role == QLINQ_VPN_ROLE_CLIENT && resolved_server_ip &&
      *resolved_server_ip) {
    char gw[64] = {0};
    if (cfg->ext_if_or_gw[0] && strcmp(cfg->ext_if_or_gw, "auto") != 0)
      snprintf(gw, sizeof(gw), "%s", cfg->ext_if_or_gw);
    else
      (void)qlinq_vpn_os_default_gw(gw);
    if (gw[0]) {
      char *r_srv[] = {"route", "add", (char *)resolved_server_ip, gw, NULL};
      (void)run_argv(r_srv, true);
    }
    char *r0[] = {"route", "add", "0/1", (char *)cfg->remote_tun_ip, NULL};
    char *r1[] = {"route", "add", "128/1", (char *)cfg->remote_tun_ip, NULL};
    (void)run_argv(r0, true);
    (void)run_argv(r1, true);
  }
  return true;
#else
  (void)resolved_server_ip;
  if (err_buf && err_cap)
    snprintf(err_buf, err_cap, "automatic routing unsupported on this OS");
  return false;
#endif
}

void qlinq_vpn_os_teardown_network(const qlinq_vpn_config_t *cfg,
                                   const char *if_name,
                                   const char *resolved_server_ip) {
  if (!cfg || !if_name || !*if_name)
    return;
#ifdef __linux__
  if (cfg->role == QLINQ_VPN_ROLE_SERVER) {
    char ext_if[64] = {0};
    if (cfg->ext_if_or_gw[0] && strcmp(cfg->ext_if_or_gw, "auto") != 0)
      snprintf(ext_if, sizeof(ext_if), "%s", cfg->ext_if_or_gw);
    else
      (void)qlinq_vpn_os_default_ext_if(ext_if);
    if (ext_if[0]) {
      char *masq[] = {"iptables", "-t",          "nat",
                      "-D",       "POSTROUTING", "-o",
                      ext_if,     "-s",          (char *)cfg->remote_tun_ip,
                      "-j",       "MASQUERADE",  NULL};
      char *fwd_out[] = {"iptables", "-t", "filter",        "-D",
                         "FORWARD",  "-i", (char *)if_name, "-o",
                         ext_if,     "-j", "ACCEPT",        NULL};
      char *fwd_in[] = {"iptables",
                        "-t",
                        "filter",
                        "-D",
                        "FORWARD",
                        "-i",
                        ext_if,
                        "-o",
                        (char *)if_name,
                        "-m",
                        "state",
                        "--state",
                        "RELATED,ESTABLISHED",
                        "-j",
                        "ACCEPT",
                        NULL};
      (void)run_argv(masq, true);
      (void)run_argv(fwd_out, true);
      (void)run_argv(fwd_in, true);
    }
  } else {
    uint32_t mark = cfg->fwmark ? cfg->fwmark : QLINQ_VPN_DEFAULT_FWMARK;
    char mark_str[32];
    snprintf(mark_str, sizeof(mark_str), "%u", mark);
    char *rl4[] = {"ip", "rule", "delete", "table", mark_str, NULL};
    char *sup4[] = {"ip",    "rule", "delete",
                    "table", "main", "suppress_prefixlength",
                    "0",     NULL};
    char *rl6[] = {"ip", "-6", "rule", "delete", "table", mark_str, NULL};
    char *sup6[] = {
        "ip", "-6", "rule", "delete", "table", "main", "suppress_prefixlength",
        "0",  NULL};
    (void)run_argv(rl4, true);
    (void)run_argv(sup4, true);
    (void)run_argv(rl6, true);
    (void)run_argv(sup6, true);
  }
  (void)resolved_server_ip;
#elif defined(__APPLE__)
  if (cfg->role == QLINQ_VPN_ROLE_CLIENT) {
    if (resolved_server_ip && *resolved_server_ip) {
      char *r_srv[] = {"route", "delete", (char *)resolved_server_ip, NULL};
      (void)run_argv(r_srv, true);
    }
    char *r0[] = {"route", "delete", "0/1", NULL};
    char *r1[] = {"route", "delete", "128/1", NULL};
    (void)run_argv(r0, true);
    (void)run_argv(r1, true);
  }
#else
  (void)resolved_server_ip;
#endif
}
