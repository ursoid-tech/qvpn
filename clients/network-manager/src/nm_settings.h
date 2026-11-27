#ifndef QLINQ_VPN_NM_SETTINGS_H
#define QLINQ_VPN_NM_SETTINGS_H

#include "qlinq_vpn.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static inline bool nm_parse_u16(const char *text, uint16_t min, uint16_t max,
                                uint16_t *out) {
  if (!text || !isdigit((unsigned char)*text))
    return false;
  char *end = NULL;
  errno = 0;
  unsigned long value = strtoul(text, &end, 10);
  if (errno || *end || value < min || value > max)
    return false;
  *out = (uint16_t)value;
  return true;
}

static inline bool nm_valid_host(const char *host) {
  if (!host || !*host ||
      strlen(host) >= sizeof(((qlinq_vpn_config_t *)0)->server_host))
    return false;
  for (const unsigned char *p = (const unsigned char *)host; *p; p++) {
    if (isspace(*p) || iscntrl(*p))
      return false;
  }
  return true;
}

static inline bool nm_valid_dns(const char *dns) {
  if (!dns || !*dns || strlen(dns) >= 128)
    return false;
  char copy[128];
  strcpy(copy, dns);
  char *save = NULL;
  size_t count = 0;
  for (char *tok = strtok_r(copy, ", ", &save); tok;
       tok = strtok_r(NULL, ", ", &save)) {
    struct in6_addr addr;
    if (inet_pton(AF_INET, tok, &addr) != 1 &&
        inet_pton(AF_INET6, tok, &addr) != 1)
      return false;
    count++;
  }
  return count > 0;
}

static inline bool nm_parse_uplinks(const char *uplinks,
                                    qlinq_vpn_config_t *cfg) {
  cfg->uplink_count = 0;
  if (!uplinks || !*uplinks)
    return true;
  if (strlen(uplinks) >= 128)
    return false;
  char copy[128];
  strcpy(copy, uplinks);
  char *save = NULL;
  for (char *tok = strtok_r(copy, ", ", &save); tok;
       tok = strtok_r(NULL, ", ", &save)) {
    if (cfg->uplink_count >= QLINQ_VPN_MAX_UPLINKS || strlen(tok) >= IFNAMSIZ)
      return false;
    for (const unsigned char *p = (const unsigned char *)tok; *p; p++) {
      if (!isalnum(*p) && *p != '_' && *p != '-' && *p != '.' && *p != ':')
        return false;
    }
    strcpy(cfg->uplinks[cfg->uplink_count++], tok);
  }
  return cfg->uplink_count > 0;
}

#endif
