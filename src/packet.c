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

/* classify unfragmented UDP and ICMP packets onto the datagram lane */
qlinq_vpn_pkt_class_t qlinq_vpn_classify_packet(const uint8_t *pkt,
                                                size_t len) {
  int v = qlinq_vpn_ip_packet_version(pkt, len);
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
    uint8_t next_hdr = pkt[6];
    if (next_hdr == 17U || next_hdr == 58U)
      return QLINQ_VPN_PKT_DATAGRAM;
    return QLINQ_VPN_PKT_STREAM;
  }
  return QLINQ_VPN_PKT_STREAM;
}

static void update_tcp_csum_16(uint8_t csum[2], uint16_t old_val,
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

/* clamp TCP SYN MSS option in-place to prevent inner packet fragmentation */
void qlinq_vpn_clamp_tcp_mss(uint8_t *pkt, size_t len, uint16_t mtu) {
  int ver = qlinq_vpn_ip_packet_version(pkt, len);
  size_t ip_hdr_len = 0;
  uint16_t max_mss = 0;

  if (ver == 4) {
    if (mtu <= 40)
      return;
    /* skip fragmented IPv4 datagrams */
    uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
    if ((frag & 0x3fffU) != 0)
      return;
    if (pkt[9] != 6)
      return;
    ip_hdr_len = (size_t)((pkt[0] & 0x0fU) * 4U);
    max_mss = (uint16_t)(mtu - 40U);
  } else if (ver == 6) {
    if (mtu <= 60)
      return;
    if (pkt[6] != 6)
      return;
    ip_hdr_len = 40U;
    max_mss = (uint16_t)(mtu - 60U);
  } else {
    return;
  }

  size_t ip_len = qlinq_vpn_ip_packet_len(pkt, len);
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
        update_tcp_csum_16(tcp + 16, old_word, new_word);
      }
      return;
    }
    i += opt_len;
  }
}
