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

static inline bool nm_parse_u32(const char *text, uint32_t min, uint32_t max,
                                uint32_t *out) {
  if (!text || !isdigit((unsigned char)*text))
    return false;
  char *end = NULL;
  errno = 0;
  unsigned long value = strtoul(text, &end, 10);
  if (errno || *end || value < min || value > max)
    return false;
  *out = (uint32_t)value;
  return true;
}

static inline bool nm_parse_u16(const char *text, uint16_t min, uint16_t max,
                                uint16_t *out) {
  uint32_t value = 0;
  if (!nm_parse_u32(text, min, max, &value))
    return false;
  *out = (uint16_t)value;
  return true;
}

static inline bool nm_parse_rate_bps_to_bytes_per_sec(const char *s,
                                                      uint64_t *out) {
  if (!s || !*s || !isdigit((unsigned char)*s))
    return false;
  char *end = NULL;
  errno = 0;
  unsigned long long val = strtoull(s, &end, 10);
  if (errno || end == s)
    return false;
  uint64_t mult = 1ULL;
  if (*end == '\0') {
    mult = 1ULL;
  } else if (strcmp(end, "K") == 0 || strcmp(end, "k") == 0) {
    mult = 1000ULL;
  } else if (strcmp(end, "M") == 0 || strcmp(end, "m") == 0) {
    mult = 1000000ULL;
  } else if (strcmp(end, "G") == 0 || strcmp(end, "g") == 0) {
    mult = 1000000000ULL;
  } else {
    return false;
  }
  if (val > UINT64_MAX / mult)
    return false;
  uint64_t bits = (uint64_t)val * mult;
  *out = bits == 0ULL ? 0ULL : (bits < 8ULL ? 1ULL : bits / 8ULL);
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
  memset(cfg->uplink_priorities, 0, sizeof(cfg->uplink_priorities));
  memset(cfg->uplink_max_bytes_per_sec, 0,
         sizeof(cfg->uplink_max_bytes_per_sec));
  if (!uplinks || !*uplinks)
    return true;
  if (strlen(uplinks) >= 256)
    return false;
  char copy[256];
  strcpy(copy, uplinks);
  char *save = NULL;
  for (char *tok = strtok_r(copy, ", ", &save); tok;
       tok = strtok_r(NULL, ", ", &save)) {
    if (cfg->uplink_count >= QLINQ_VPN_MAX_UPLINKS)
      return false;
    char *colon = strchr(tok, ':');
    size_t if_len = colon ? (size_t)(colon - tok) : strlen(tok);
    if (if_len == 0 || if_len >= IFNAMSIZ)
      return false;
    for (size_t i = 0; i < if_len; i++) {
      unsigned char c = (unsigned char)tok[i];
      if (!isalnum(c) && c != '_' && c != '-' && c != '.')
        return false;
    }
    uint32_t prio = 0;
    uint64_t cap = 0;
    bool has_prio = false;
    bool has_cap = false;
    const char *p = colon ? colon + 1 : NULL;
    while (p && *p) {
      const char *next = strchr(p, ':');
      size_t klen = next ? (size_t)(next - p) : strlen(p);
      if (klen == 0 || klen >= 64U)
        return false;
      char kv[64];
      memcpy(kv, p, klen);
      kv[klen] = '\0';
      char *eq = strchr(kv, '=');
      if (!eq || eq == kv || !eq[1])
        return false;
      *eq = '\0';
      if (strcmp(kv, "prio") == 0) {
        if (has_prio || !nm_parse_u32(eq + 1, 0, 1000, &prio))
          return false;
        has_prio = true;
      } else if (strcmp(kv, "cap") == 0) {
        if (has_cap || !nm_parse_rate_bps_to_bytes_per_sec(eq + 1, &cap))
          return false;
        has_cap = true;
      } else {
        return false;
      }
      p = next ? next + 1 : NULL;
    }
    size_t idx = cfg->uplink_count++;
    memcpy(cfg->uplinks[idx], tok, if_len);
    cfg->uplinks[idx][if_len] = '\0';
    cfg->uplink_priorities[idx] = prio;
    cfg->uplink_max_bytes_per_sec[idx] = cap;
  }
  return cfg->uplink_count > 0;
}

#endif
