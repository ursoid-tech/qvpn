#include "qlinq_vpn.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

bool qlinq_vpn_derive_ipv6_from_ipv4(const char *ipv4_str, char ipv6_out[64]) {
  if (!ipv4_str || !ipv6_out)
    return false;
  struct in_addr addr;
  if (inet_pton(AF_INET, ipv4_str, &addr) != 1)
    return false;
  const uint8_t *b = (const uint8_t *)&addr.s_addr;
  snprintf(ipv6_out, 64, "64:ff9b::%02x%02x:%02x%02x", b[0], b[1], b[2], b[3]);
  return true;
}

int qlinq_vpn_ip_packet_version(const uint8_t *pkt, size_t len) {
  if (!pkt || len < 20)
    return 0;
  uint8_t v = pkt[0] >> 4;
  if (v == 4) {
    uint8_t ihl = (uint8_t)((pkt[0] & 0x0fU) * 4U);
    if (ihl < 20 || len < ihl)
      return 0;
    uint16_t tot = (uint16_t)((pkt[2] << 8) | pkt[3]);
    if (tot < ihl || tot > len)
      return 0;
    return 4;
  }
  if (v == 6) {
    if (len < 40)
      return 0;
    uint16_t plen = (uint16_t)((pkt[4] << 8) | pkt[5]);
    if ((size_t)40U + plen > len)
      return 0;
    return 6;
  }
  return 0;
}

size_t qlinq_vpn_ip_packet_len(const uint8_t *pkt, size_t len) {
  int v = qlinq_vpn_ip_packet_version(pkt, len);
  if (v == 4)
    return (size_t)((pkt[2] << 8) | pkt[3]);
  if (v == 6)
    return 40U + (size_t)((pkt[4] << 8) | pkt[5]);
  return 0;
}

/* locate upper-layer header in unfragmented IPv6 packet */
static bool ipv6_unfrag_upper_layer(const uint8_t *pkt, size_t ip_len,
                                    uint8_t *out_proto, size_t *out_l4_off) {
  if (!pkt || ip_len < 40U)
    return false;
  uint8_t next_hdr = pkt[6];
  size_t off = 40U;
  for (unsigned hops = 0; hops < 8U; hops++) {
    if (next_hdr == 0U || next_hdr == 43U || next_hdr == 60U ||
        next_hdr == 135U || next_hdr == 139U || next_hdr == 140U) {
      if (off + 2U > ip_len)
        return false;
      size_t ext_len = ((size_t)pkt[off + 1U] + 1U) * 8U;
      if (ext_len > ip_len - off)
        return false;
      next_hdr = pkt[off];
      off += ext_len;
    } else if (next_hdr == 51U) {
      if (off + 2U > ip_len)
        return false;
      size_t ext_len = ((size_t)pkt[off + 1U] + 2U) * 4U;
      if (ext_len < 8U || ext_len > ip_len - off)
        return false;
      next_hdr = pkt[off];
      off += ext_len;
    } else if (next_hdr == 44U) {
      if (8U > ip_len - off)
        return false;
      uint16_t frag_field = (uint16_t)((pkt[off + 2U] << 8) | pkt[off + 3U]);
      /* reject non-atomic IPv6 fragments (non-zero offset or M flag) */
      if ((frag_field & 0xfff9U) != 0U)
        return false;
      next_hdr = pkt[off];
      off += 8U;
    } else {
      if (out_proto)
        *out_proto = next_hdr;
      if (out_l4_off)
        *out_l4_off = off;
      return true;
    }
  }
  return false;
}

/* classify unfragmented UDP and ICMP packets onto the datagram lane */
qlinq_vpn_pkt_class_t qlinq_vpn_classify_packet(const uint8_t *pkt,
                                                size_t len) {
  int v = qlinq_vpn_ip_packet_version(pkt, len);
  size_t ip_len = qlinq_vpn_ip_packet_len(pkt, len);
  if (ip_len == 0)
    return QLINQ_VPN_PKT_STREAM;
  if (v == 4) {
    uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
    if ((frag & 0x3fffU) != 0)
      return QLINQ_VPN_PKT_STREAM;
    uint8_t proto = pkt[9];
    if (proto == 17U || proto == 1U)
      return QLINQ_VPN_PKT_DATAGRAM;
    return QLINQ_VPN_PKT_STREAM;
  }
  if (v == 6) {
    uint8_t proto = 0;
    if (ipv6_unfrag_upper_layer(pkt, ip_len, &proto, NULL) &&
        (proto == 17U || proto == 58U))
      return QLINQ_VPN_PKT_DATAGRAM;
    return QLINQ_VPN_PKT_STREAM;
  }
  return QLINQ_VPN_PKT_STREAM;
}

static uint32_t fnv1a_bytes(uint32_t h, const uint8_t *buf, size_t len) {
  for (size_t i = 0; i < len; i++) {
    h ^= buf[i];
    h *= 16777619U;
  }
  return h;
}

static uint32_t fnv1a_u16(uint32_t h, uint16_t v) {
  h ^= (uint8_t)(v >> 8);
  h *= 16777619U;
  h ^= (uint8_t)(v & 0xffU);
  h *= 16777619U;
  return h;
}

static uint32_t hash_canonical_endpoints(uint16_t ver, const uint8_t *ip_a,
                                         uint16_t port_a, const uint8_t *ip_b,
                                         uint16_t port_b, size_t addr_len) {
  int cmp = memcmp(ip_a, ip_b, addr_len);
  bool a_first = cmp < 0 || (cmp == 0 && port_a <= port_b);
  uint32_t h = fnv1a_u16(2166136261U, ver);
  h = fnv1a_bytes(h, a_first ? ip_a : ip_b, addr_len);
  h = fnv1a_bytes(h, a_first ? ip_b : ip_a, addr_len);
  h = fnv1a_u16(h, a_first ? port_a : port_b);
  h = fnv1a_u16(h, a_first ? port_b : port_a);
  return h;
}

static bool locate_udp_header(const uint8_t *pkt, size_t len, uint16_t *out_ver,
                              const uint8_t **out_src_ip,
                              const uint8_t **out_dst_ip, size_t *out_addr_len,
                              size_t *out_ip_len, size_t *out_l4_off,
                              uint8_t *out_dscp) {
  int v = qlinq_vpn_ip_packet_version(pkt, len);
  size_t ip_len = qlinq_vpn_ip_packet_len(pkt, len);
  if (ip_len == 0)
    return false;
  size_t l4_off = 0;
  uint8_t dscp = 0;
  if (v == 4) {
    uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
    if ((frag & 0x3fffU) != 0 || pkt[9] != 17U)
      return false;
    l4_off = (size_t)((pkt[0] & 0x0fU) * 4U);
    dscp = (uint8_t)(pkt[1] >> 2);
    *out_ver = 4U;
    *out_src_ip = pkt + 12U;
    *out_dst_ip = pkt + 16U;
    *out_addr_len = 4U;
  } else if (v == 6) {
    uint8_t proto = 0;
    if (!ipv6_unfrag_upper_layer(pkt, ip_len, &proto, &l4_off) || proto != 17U)
      return false;
    dscp = (uint8_t)(((pkt[0] & 0x0fU) << 2) | (pkt[1] >> 6));
    *out_ver = 6U;
    *out_src_ip = pkt + 8U;
    *out_dst_ip = pkt + 24U;
    *out_addr_len = 16U;
  } else {
    return false;
  }
  if (ip_len < l4_off + 8U)
    return false;
  *out_ip_len = ip_len;
  *out_l4_off = l4_off;
  *out_dscp = dscp;
  return true;
}

/* extract UDP ports, DSCP, directional/bidirectional hashes, and payload slice
 */
bool qlinq_vpn_inspect_udp(const uint8_t *pkt, size_t len,
                           qlinq_vpn_udp_info_t *out) {
  uint16_t ver = 0;
  const uint8_t *src_ip = NULL;
  const uint8_t *dst_ip = NULL;
  size_t addr_len = 0, ip_len = 0, l4_off = 0;
  uint8_t dscp = 0;
  if (!locate_udp_header(pkt, len, &ver, &src_ip, &dst_ip, &addr_len, &ip_len,
                         &l4_off, &dscp))
    return false;
  uint16_t udp_len = (uint16_t)((pkt[l4_off + 4U] << 8) | pkt[l4_off + 5U]);
  if (udp_len < 8U || (size_t)udp_len > ip_len - l4_off)
    return false;
  uint16_t sp = (uint16_t)((pkt[l4_off] << 8) | pkt[l4_off + 1U]);
  uint16_t dp = (uint16_t)((pkt[l4_off + 2U] << 8) | pkt[l4_off + 3U]);
  if (out) {
    uint32_t dir_h = fnv1a_u16(2166136261U, ver);
    dir_h = fnv1a_bytes(dir_h, src_ip, addr_len);
    dir_h = fnv1a_bytes(dir_h, dst_ip, addr_len);
    out->src_port = sp;
    out->dst_port = dp;
    out->dscp = dscp;
    out->five_tuple_hash = fnv1a_u16(fnv1a_u16(dir_h, sp), dp);
    out->bi_tuple_hash =
        hash_canonical_endpoints(ver, src_ip, sp, dst_ip, dp, addr_len);
    out->bi_even_tuple_hash =
        hash_canonical_endpoints(ver, src_ip, (uint16_t)(sp & ~1U), dst_ip,
                                 (uint16_t)(dp & ~1U), addr_len);
    out->bi_ip_hash =
        hash_canonical_endpoints(ver, src_ip, 0U, dst_ip, 0U, addr_len);
    out->payload = pkt + l4_off + 8U;
    out->payload_len = (size_t)udp_len - 8U;
  }
  return true;
}

/* extract UDP ports from unfragmented IPv4/IPv6 packet */
bool qlinq_vpn_udp_ports(const uint8_t *pkt, size_t len, uint16_t *src_port,
                         uint16_t *dst_port) {
  uint16_t ver = 0;
  const uint8_t *src_ip = NULL;
  const uint8_t *dst_ip = NULL;
  size_t addr_len = 0, ip_len = 0, l4_off = 0;
  uint8_t dscp = 0;
  if (!locate_udp_header(pkt, len, &ver, &src_ip, &dst_ip, &addr_len, &ip_len,
                         &l4_off, &dscp))
    return false;
  if (src_port)
    *src_port = (uint16_t)((pkt[l4_off] << 8) | pkt[l4_off + 1U]);
  if (dst_port)
    *dst_port = (uint16_t)((pkt[l4_off + 2U] << 8) | pkt[l4_off + 3U]);
  return true;
}

static void update_csum_16(uint8_t csum[2], uint16_t old_val,
                           uint16_t new_val) {
  uint32_t sum = (uint32_t)((csum[0] << 8) | csum[1]);
  sum = (~sum) & 0xffffU;
  sum += (~old_val) & 0xffffU;
  sum += new_val;
  while (sum >> 16)
    sum = (sum & 0xffffU) + (sum >> 16);
  sum = (~sum) & 0xffffU;
  csum[0] = (uint8_t)(sum >> 8);
  csum[1] = (uint8_t)(sum & 0xffU);
}

/* mark ECN-capable IPv4/IPv6 packet with CE; return false when non-ECT */
bool qlinq_vpn_mark_ip_ecn_ce(uint8_t *pkt, size_t len) {
  int ver = qlinq_vpn_ip_packet_version(pkt, len);
  if (ver == 4) {
    uint8_t ecn = pkt[1] & 0x03U;
    if (ecn == 0U)
      return false;
    if (ecn != 0x03U) {
      uint16_t old_word = (uint16_t)((pkt[0] << 8) | pkt[1]);
      pkt[1] |= 0x03U;
      uint16_t new_word = (uint16_t)((pkt[0] << 8) | pkt[1]);
      update_csum_16(pkt + 10, old_word, new_word);
    }
    return true;
  }
  if (ver == 6) {
    uint8_t ecn = pkt[1] & 0x30U;
    if (ecn == 0U)
      return false;
    pkt[1] |= 0x30U;
    return true;
  }
  return false;
}

/* clamp TCP SYN MSS option in-place to prevent inner packet fragmentation */
void qlinq_vpn_clamp_tcp_mss(uint8_t *pkt, size_t len, uint16_t mtu) {
  int ver = qlinq_vpn_ip_packet_version(pkt, len);
  size_t ip_hdr_len = 0;
  uint16_t max_mss = 0;

  size_t ip_len = qlinq_vpn_ip_packet_len(pkt, len);
  if (ip_len == 0)
    return;

  if (ver == 4) {
    /* skip fragmented IPv4 datagrams */
    uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
    if ((frag & 0x3fffU) != 0)
      return;
    if (pkt[9] != 6)
      return;
    ip_hdr_len = (size_t)((pkt[0] & 0x0fU) * 4U);
    if (mtu <= ip_hdr_len + 20U)
      return;
    max_mss = (uint16_t)(mtu - (uint16_t)(ip_hdr_len + 20U));
  } else if (ver == 6) {
    if (mtu <= 60U || pkt[6] != 6U)
      return;
    ip_hdr_len = 40U;
    max_mss = (uint16_t)(mtu - 60U);
  } else {
    return;
  }

  if (ip_len < ip_hdr_len + 20U)
    return;

  uint8_t *tcp = pkt + ip_hdr_len;
  size_t tcp_avail = ip_len - ip_hdr_len;
  /* check SYN flag (0x02) and absence of RST (0x04) */
  if ((tcp[13] & 0x02U) == 0 || (tcp[13] & 0x04U) != 0)
    return;

  size_t tcp_hdr_len = (size_t)((tcp[12] >> 4) * 4U);
  if (tcp_hdr_len < 20U || tcp_hdr_len > tcp_avail)
    return;

  size_t i = 20U;
  while (i < tcp_hdr_len) {
    uint8_t kind = tcp[i];
    if (kind == 0)
      break;
    if (kind == 1) {
      i++;
      continue;
    }
    if (i + 1 >= tcp_hdr_len)
      break;
    uint8_t opt_len = tcp[i + 1];
    if (opt_len < 2 || i + opt_len > tcp_hdr_len)
      break;
    if (kind == 2 && opt_len == 4) {
      uint16_t cur_mss = (uint16_t)((tcp[i + 2] << 8) | tcp[i + 3]);
      if (cur_mss > max_mss) {
        tcp[i + 2] = (uint8_t)(max_mss >> 8);
        tcp[i + 3] = (uint8_t)(max_mss & 0xffU);
        /* byte-swap when MSS sits on an odd 16-bit checksum boundary */
        uint16_t old_word = cur_mss, new_word = max_mss;
        if (i & 1U) {
          old_word = (uint16_t)((old_word << 8) | (old_word >> 8));
          new_word = (uint16_t)((new_word << 8) | (new_word >> 8));
        }
        update_csum_16(tcp + 16, old_word, new_word);
      }
      return;
    }
    i += opt_len;
  }
}
