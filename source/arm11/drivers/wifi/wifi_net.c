/*
 *   This file is part of libn3ds (open_agb_firm Wi-Fi transport work)
 *   Copyright (C) 2026 open_agb_firm contributors
 *
 *   This program is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <string.h>
#include "arm11/drivers/wifi/wifi_net.h"

#define ETH_TYPE_IPV4  0x0800u
#define ETH_TYPE_ARP   0x0806u
#define ARP_TTL_MS     120000u
#define ARP_REQ_MS     1000u
#define DHCP_RETRY_MS  2000u
#define DHCP_TRIES     5u

#define DHCP_STATE_IDLE       0u
#define DHCP_STATE_SELECTING  1u
#define DHCP_STATE_REQUESTING 2u
#define DHCP_STATE_BOUND      3u
#define DHCP_STATE_FAILED     4u

static const uint8_t g_bcastMac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static uint8_t s_tx[14u + 1500u];
static uint8_t s_udpSum[12u + 8u + 1472u];
static uint16_t s_ipId;

static uint16_t rd16(const uint8_t *const p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd32(const uint8_t *const p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void wr16(uint8_t *const p, const uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static void wr32(uint8_t *const p, const uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint16_t checksum(const uint8_t *const p, const uint32_t len)
{
	uint32_t sum = 0;
	for(uint32_t i = 0; i + 1u < len; i += 2u)
		sum += ((uint32_t)p[i] << 8) | p[i + 1u];
	if(len & 1u) sum += (uint32_t)p[len - 1u] << 8;
	while(sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
	return (uint16_t)~sum;
}

static bool macIsBroadcast(const uint8_t *const mac)
{
	return memcmp(mac, g_bcastMac, 6) == 0;
}

static bool macIsOurs(const WifiNet *const n, const uint8_t *const mac)
{
	return memcmp(mac, n->mac, 6) == 0;
}

static uint32_t subnetBroadcast(const WifiNet *const n)
{
	return n->ip | ~n->mask;
}

static bool isBroadcastIp(const WifiNet *const n, const uint32_t ip)
{
	if(ip == 0xFFFFFFFFu) return true;
	return n->configured && (ip == subnetBroadcast(n));
}

static bool ethSend(WifiNet *const n, const uint8_t *const dst, const uint16_t type,
                    const void *const payload, const uint32_t len)
{
	if(len > 1500u) { n->txDrops++; return false; }
	memcpy(s_tx, dst, 6);
	memcpy(s_tx + 6, n->mac, 6);
	wr16(s_tx + 12, type);
	if(len != 0) memcpy(s_tx + 14, payload, len);
	if(n->tx == NULL || !n->tx(n->txCtx, s_tx, 14u + len))
	{
		n->txDrops++;
		return false;
	}
	n->txFrames++;
	return true;
}

// ---------------------------------------------------------------------------
// ARP
// ---------------------------------------------------------------------------
static WifiNetArp *arpFind(WifiNet *const n, const uint32_t ip, const uint32_t nowMs)
{
	for(unsigned i = 0; i < WIFI_NET_MAX_ARP; i++)
	{
		WifiNetArp *const a = &n->arp[i];
		if(!a->used || a->ip != ip) continue;
		if((uint32_t)(nowMs - a->updatedMs) > ARP_TTL_MS)
		{
			a->used = false;
			return NULL;
		}
		return a;
	}
	return NULL;
}

static void arpLearn(WifiNet *const n, const uint32_t ip, const uint8_t *const mac,
                     const uint32_t nowMs)
{
	if(ip == 0 || ip == 0xFFFFFFFFu || macIsBroadcast(mac)) return;
	WifiNetArp *slot = arpFind(n, ip, nowMs);
	if(slot == NULL)
	{
		WifiNetArp *oldest = &n->arp[0];
		for(unsigned i = 0; i < WIFI_NET_MAX_ARP; i++)
		{
			WifiNetArp *const a = &n->arp[i];
			if(!a->used) { slot = a; break; }
			if((int32_t)(a->updatedMs - oldest->updatedMs) < 0) oldest = a;
		}
		if(slot == NULL) slot = oldest;
	}
	slot->used = true;
	slot->ip = ip;
	memcpy(slot->mac, mac, 6);
	slot->updatedMs = nowMs;
}

static void arpSend(WifiNet *const n, const uint16_t oper, const uint8_t *const dstMac,
                    const uint32_t targetIp)
{
	static const uint8_t zeroMac[6] = {0, 0, 0, 0, 0, 0};
	uint8_t arp[28];
	wr16(arp + 0, 1);       // htype Ethernet
	wr16(arp + 2, ETH_TYPE_IPV4);
	arp[4] = 6;
	arp[5] = 4;
	wr16(arp + 6, oper);
	memcpy(arp + 8, n->mac, 6);
	wr32(arp + 14, n->configured ? n->ip : 0);
	memcpy(arp + 18, oper == 1 ? zeroMac : dstMac, 6);
	wr32(arp + 24, targetIp);
	ethSend(n, dstMac, ETH_TYPE_ARP, arp, sizeof(arp));
}

static bool arpResolve(WifiNet *const n, const uint32_t ip, uint8_t macOut[6],
                       const uint32_t nowMs)
{
	WifiNetArp *const a = arpFind(n, ip, nowMs);
	if(a != NULL)
	{
		memcpy(macOut, a->mac, 6);
		return true;
	}
	if((int32_t)(nowMs - n->arpNextReqMs) >= 0)
	{
		arpSend(n, 1, g_bcastMac, ip);
		n->arpNextReqMs = nowMs + ARP_REQ_MS;
		n->arpReqCount++;
	}
	return false;
}

// ---------------------------------------------------------------------------
// IPv4 / UDP
// ---------------------------------------------------------------------------
static bool ipSend(WifiNet *const n, const uint8_t *const payload, const uint32_t len,
                   const uint8_t proto, const uint32_t dstIp, const uint32_t srcIp,
                   const uint32_t nowMs)
{
	uint8_t dstMac[6];
	uint8_t *const hdr = s_tx + 14;
	if(len > 1480u) { n->txDrops++; return false; }
	if(isBroadcastIp(n, dstIp))
		memcpy(dstMac, g_bcastMac, 6);
	else if(!arpResolve(n, dstIp, dstMac, nowMs))
		return false;

	hdr[0] = 0x45; hdr[1] = 0;
	wr16(hdr + 2, (uint16_t)(20u + len));
	wr16(hdr + 4, ++s_ipId);
	wr16(hdr + 6, 0);
	hdr[8] = 64;
	hdr[9] = proto;
	wr16(hdr + 10, 0);
	wr32(hdr + 12, srcIp);
	wr32(hdr + 16, dstIp);
	wr16(hdr + 10, checksum(hdr, 20));
	if(len != 0) memcpy(hdr + 20, payload, len);

	// Re-use ethSend but the frame payload lives at s_tx+14; copy to a local
	// region is avoided by building the Ethernet header in place.
	memcpy(s_tx, dstMac, 6);
	memcpy(s_tx + 6, n->mac, 6);
	wr16(s_tx + 12, ETH_TYPE_IPV4);
	// ethSend would copy payload over itself; send directly through the tx cb.
	if(n->tx == NULL || !n->tx(n->txCtx, s_tx, 14u + 20u + len))
	{
		n->txDrops++;
		return false;
	}
	n->txFrames++;
	return true;
}

static bool udpSend(WifiNet *const n, const uint32_t srcIp, const uint16_t srcPort,
                    const uint32_t dstIp, const uint16_t dstPort, const uint8_t *const data,
                    const uint32_t len, const uint32_t nowMs)
{
	if(len > WIFI_NET_MTU) { n->txDrops++; return false; }
	uint8_t *const udp = s_udpSum + 12;
	wr16(udp + 0, srcPort);
	wr16(udp + 2, dstPort);
	wr16(udp + 4, (uint16_t)(8u + len));
	wr16(udp + 6, 0);
	if(len != 0) memcpy(udp + 8, data, len);
	// Pseudo header for the checksum.
	wr32(s_udpSum + 0, srcIp);
	wr32(s_udpSum + 4, dstIp);
	s_udpSum[8] = 0;
	s_udpSum[9] = 17;
	wr16(s_udpSum + 10, (uint16_t)(8u + len));
	uint16_t c = checksum(s_udpSum, 12u + 8u + len);
	if(c == 0) c = 0xFFFFu;
	wr16(udp + 6, c);
	return ipSend(n, udp, 8u + len, 17, dstIp, srcIp, nowMs);
}

bool wifiNetUdpSend(WifiNet *const n, const uint32_t dstIp, const uint16_t dstPort,
                    const void *const data, const uint32_t len, const uint32_t nowMs)
{
	if(n == NULL || !n->configured) return false;
	return udpSend(n, n->ip, n->localPort, dstIp, dstPort, (const uint8_t*)data, len, nowMs);
}

bool wifiNetUdpBroadcast(WifiNet *const n, const uint16_t dstPort, const void *const data,
                         const uint32_t len)
{
	if(n == NULL) return false;
	const uint32_t dst = n->configured ? subnetBroadcast(n) : 0xFFFFFFFFu;
	return udpSend(n, n->configured ? n->ip : 0, n->localPort, dst, dstPort,
	               (const uint8_t*)data, len, 0);
}

// ---------------------------------------------------------------------------
// DHCP client
// ---------------------------------------------------------------------------
static void dhcpSend(WifiNet *const n, const uint8_t type, const uint32_t requestedIp,
                     const uint32_t serverId, const uint32_t nowMs)
{
	uint8_t msg[300];
	memset(msg, 0, sizeof(msg));
	msg[0] = 1; // BOOTREQUEST
	msg[1] = 1; // Ethernet
	msg[2] = 6; // hlen
	wr32(msg + 4, n->xid);
	wr16(msg + 10, 0x8000u); // broadcast flag
	memcpy(msg + 28, n->mac, 6);
	msg[236] = 63; msg[237] = 82; msg[238] = 83; msg[239] = 99; // magic cookie
	uint32_t o = 240;
	msg[o++] = 53; msg[o++] = 1; msg[o++] = type;
	msg[o++] = 61; msg[o++] = 7; msg[o++] = 1; memcpy(msg + o, n->mac, 6); o += 6;
	if(type == 3)
	{
		msg[o++] = 50; msg[o++] = 4; wr32(msg + o, requestedIp); o += 4;
		msg[o++] = 54; msg[o++] = 4; wr32(msg + o, serverId); o += 4;
	}
	msg[o++] = 55; msg[o++] = 3; msg[o++] = 1; msg[o++] = 3; msg[o++] = 6;
	msg[o++] = 255;
	udpSend(n, 0, 68, 0xFFFFFFFFu, 67, msg, sizeof(msg), nowMs);
}

bool wifiNetStartDhcp(WifiNet *const n, const uint32_t nowMs)
{
	if(n == NULL) return false;
	n->configured = false;
	n->ip = n->mask = n->gw = 0;
	n->dhcpState = DHCP_STATE_SELECTING;
	n->dhcpRetries = 0;
	n->dhcpNextMs = nowMs + DHCP_RETRY_MS;
	n->xid = (nowMs * 2654435761u) ^ ((uint32_t)n->mac[2] << 24) ^
	         ((uint32_t)n->mac[5] << 8) ^ 0x4F414644u;
	if(n->xid == 0) n->xid = 1;
	dhcpSend(n, 1, 0, 0, nowMs);
	return true;
}

void wifiNetTick(WifiNet *const n, const uint32_t nowMs)
{
	if(n == NULL) return;
	if((n->dhcpState == DHCP_STATE_SELECTING || n->dhcpState == DHCP_STATE_REQUESTING) &&
	   (int32_t)(nowMs - n->dhcpNextMs) >= 0)
	{
		if(n->dhcpRetries++ >= DHCP_TRIES)
		{
			n->dhcpState = DHCP_STATE_FAILED;
			return;
		}
		n->dhcpState = DHCP_STATE_SELECTING;
		dhcpSend(n, 1, 0, 0, nowMs);
		n->dhcpNextMs = nowMs + DHCP_RETRY_MS;
	}
}

bool wifiNetIsBound(const WifiNet *const n) { return n != NULL && n->dhcpState == DHCP_STATE_BOUND; }
bool wifiNetDhcpFailed(const WifiNet *const n) { return n != NULL && n->dhcpState == DHCP_STATE_FAILED; }
uint32_t wifiNetIp(const WifiNet *const n) { return n != NULL ? n->ip : 0; }
uint32_t wifiNetMask(const WifiNet *const n) { return n != NULL ? n->mask : 0; }
uint32_t wifiNetGateway(const WifiNet *const n) { return n != NULL ? n->gw : 0; }

static void dhcpInput(WifiNet *const n, const uint8_t *const p, const uint32_t len,
                      const uint32_t nowMs)
{
	if(len < 240 || p[0] != 2 || p[2] != 6 || rd32(p + 4) != n->xid) return;
	if(memcmp(p + 28, n->mac, 6) != 0) return;
	if(p[236] != 63 || p[237] != 82 || p[238] != 83 || p[239] != 99) return;

	const uint32_t yiaddr = rd32(p + 16);
	uint8_t type = 0;
	uint32_t serverId = 0, mask = 0, gw = 0;
	for(uint32_t o = 240; o + 2u <= len; )
	{
		const uint8_t opt = p[o];
		const uint8_t olen = p[o + 1u];
		if(opt == 255) break;
		if(opt == 0) { o++; continue; }
		if(o + 2u + olen > len) break;
		const uint8_t *const v = p + o + 2u;
		if(opt == 53 && olen >= 1) type = v[0];
		else if(opt == 54 && olen == 4) serverId = rd32(v);
		else if(opt == 1 && olen == 4) mask = rd32(v);
		else if(opt == 3 && olen >= 4) gw = rd32(v);
		o += 2u + olen;
	}
	n->rxDhcp++;

	if(type == 2 && n->dhcpState == DHCP_STATE_SELECTING && yiaddr != 0) // OFFER
	{
		n->offerIp = yiaddr;
		n->offerServer = serverId;
		n->offerMask = mask;
		n->offerGw = gw;
		n->dhcpState = DHCP_STATE_REQUESTING;
		dhcpSend(n, 3, yiaddr, serverId, nowMs);
		n->dhcpNextMs = nowMs + DHCP_RETRY_MS;
	}
	else if(type == 5 && n->dhcpState == DHCP_STATE_REQUESTING) // ACK
	{
		n->ip = yiaddr ? yiaddr : n->offerIp;
		n->mask = mask ? mask : (n->offerMask ? n->offerMask : 0xFFFFFF00u);
		n->gw = gw ? gw : (n->offerGw ? n->offerGw : serverId);
		n->configured = true;
		n->dhcpState = DHCP_STATE_BOUND;
	}
	else if(type == 6) // NAK
	{
		n->dhcpState = DHCP_STATE_SELECTING;
		n->dhcpNextMs = nowMs + DHCP_RETRY_MS;
	}
}

// ---------------------------------------------------------------------------
// Frame input
// ---------------------------------------------------------------------------
static void arpInput(WifiNet *const n, const uint8_t *const p, const uint32_t len,
                     const uint32_t nowMs)
{
	if(len < 28 || rd16(p) != 1 || rd16(p + 2) != ETH_TYPE_IPV4 || p[4] != 6 || p[5] != 4)
	{
		n->rxBad++;
		return;
	}
	const uint16_t oper = rd16(p + 6);
	const uint32_t spa = rd32(p + 14);
	const uint32_t tpa = rd32(p + 24);
	arpLearn(n, spa, p + 8, nowMs);
	n->rxArp++;
	if(oper == 1 && n->configured && tpa == n->ip)
		arpSend(n, 2, p + 8, spa);
}

static void ipInput(WifiNet *const n, const uint8_t *const p, const uint32_t len,
                    const uint32_t nowMs, const uint8_t *const srcMac)
{
	if(len < 20 || (p[0] >> 4) != 4 || (p[0] & 0x0Fu) != 5) { n->rxBad++; return; }
	const uint16_t total = rd16(p + 2);
	if(total < 20 || total > len) { n->rxBad++; return; }
	if(checksum(p, 20) != 0) { n->rxBad++; return; }
	const uint32_t src = rd32(p + 12), dst = rd32(p + 16);
	// Some DHCP servers ignore the broadcast flag and answer unicast to the
	// offered address before we have an IP; accept DHCP replies by port.
	bool dhcpReply = false;
	if(p[9] == 17 && total >= 20u + 8u &&
	   (n->dhcpState == DHCP_STATE_SELECTING || n->dhcpState == DHCP_STATE_REQUESTING))
	{
		const uint16_t sp = rd16(p + 20), dp = rd16(p + 22);
		if(sp == 67 && dp == 68) dhcpReply = true;
	}
	if(!dhcpReply && !isBroadcastIp(n, dst) && !(n->configured && dst == n->ip))
	{
		n->rxFiltered++;
		return;
	}
	n->rxIp++;
	arpLearn(n, src, srcMac, nowMs);
	if(p[9] != 17) return;
	const uint8_t *const udp = p + 20;
	const uint32_t ulen = total - 20u;
	if(ulen < 8) { n->rxBad++; return; }
	const uint16_t srcPort = rd16(udp), dstPort = rd16(udp + 2);
	const uint16_t uTotal = rd16(udp + 4);
	if(uTotal < 8 || uTotal > ulen) { n->rxBad++; return; }
	const uint16_t ucsum = rd16(udp + 6);
	if(ucsum != 0)
	{
		wr32(s_udpSum + 0, src);
		wr32(s_udpSum + 4, dst);
		s_udpSum[8] = 0; s_udpSum[9] = 17;
		wr16(s_udpSum + 10, uTotal);
		memcpy(s_udpSum + 12, udp, uTotal);
		if(checksum(s_udpSum, 12u + uTotal) != 0) { n->rxBad++; return; }
	}
	const uint8_t *const payload = udp + 8;
	const uint32_t plen = uTotal - 8u;
	n->rxUdp++;
	if(dstPort == 68 && (n->dhcpState == DHCP_STATE_SELECTING ||
	                     n->dhcpState == DHCP_STATE_REQUESTING))
	{
		dhcpInput(n, payload, plen, nowMs);
		return;
	}
	if(dstPort == n->localPort && n->udpRx != NULL)
		n->udpRx(n->udpRxCtx, src, srcPort, payload, plen);
}

bool wifiNetHandleFrame(WifiNet *const n, const uint8_t *const frame, const uint32_t len,
                        const uint32_t nowMs)
{
	if(n == NULL || frame == NULL || len < 14) return false;
	if(!macIsOurs(n, frame) && !macIsBroadcast(frame))
	{
		n->rxFiltered++;
		return false;
	}
	n->rxFrames++;
	const uint16_t type = rd16(frame + 12);
	if(type == ETH_TYPE_ARP)
	{
		arpInput(n, frame + 14, len - 14u, nowMs);
		return true;
	}
	if(type == ETH_TYPE_IPV4)
	{
		ipInput(n, frame + 14, len - 14u, nowMs, frame + 6);
		return true;
	}
	return false;
}

void wifiNetInit(WifiNet *const n, const uint8_t mac[6], const uint16_t localPort,
                 const WifiNetTxFn tx, void *const txCtx, const WifiNetUdpRxFn udpRx,
                 void *const udpRxCtx)
{
	memset(n, 0, sizeof(*n));
	memcpy(n->mac, mac, 6);
	n->localPort = localPort;
	n->tx = tx;
	n->txCtx = txCtx;
	n->udpRx = udpRx;
	n->udpRxCtx = udpRxCtx;
}
