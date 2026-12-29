#pragma once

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

// Minimal IPv4 stack for the GBA wireless relay over Wi-Fi: DHCP client,
// ARP (cache + replies), UDP send/receive over Ethernet II. No TCP/ICMP.
// IP addresses are host-order uint32 (192.168.1.10 = 0xC0A8010A). Portable C99
// and host-testable (all frame I/O goes through the tx callback).

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WIFI_NET_MAX_ARP   8u
#define WIFI_NET_MTU       1472u // UDP payload max without IP/UDP headers
#define WIFI_NET_UDP_MAX   1500u

typedef bool (*WifiNetTxFn)(void *ctx, const uint8_t *ethFrame, uint32_t len);
typedef void (*WifiNetUdpRxFn)(void *ctx, uint32_t srcIp, uint16_t srcPort,
                               const uint8_t *data, uint32_t len);

typedef struct
{
	bool used;
	uint32_t ip;
	uint8_t mac[6];
	uint32_t updatedMs;
} WifiNetArp;

typedef struct WifiNet
{
	uint8_t mac[6];
	uint16_t localPort;
	WifiNetTxFn tx;
	void *txCtx;
	WifiNetUdpRxFn udpRx;
	void *udpRxCtx;

	// DHCP client state.
	uint32_t xid;
	uint8_t dhcpState; // 0 idle, 1 selecting, 2 requesting, 3 bound, 4 failed
	uint32_t dhcpNextMs;
	uint32_t dhcpRetries;
	uint32_t offerIp, offerServer, offerMask, offerGw;
	uint32_t ip, mask, gw;
	bool configured;

	// ARP cache and request pacing.
	WifiNetArp arp[WIFI_NET_MAX_ARP];
	uint32_t arpNextReqMs;
	uint32_t arpReqCount;

	// Statistics.
	uint32_t txFrames, txDrops;
	uint32_t rxFrames, rxIp, rxArp, rxUdp, rxDhcp;
	uint32_t rxBad, rxFiltered;
} WifiNet;

void wifiNetInit(WifiNet *n, const uint8_t mac[6], uint16_t localPort,
                 WifiNetTxFn tx, void *txCtx, WifiNetUdpRxFn udpRx, void *udpRxCtx);

// Starts DHCP (broadcast DISCOVER). Tick() retransmits every 2 s (up to 5
// tries) and then marks the client failed.
bool wifiNetStartDhcp(WifiNet *n, uint32_t nowMs);
void wifiNetTick(WifiNet *n, uint32_t nowMs);
bool wifiNetIsBound(const WifiNet *n);
bool wifiNetDhcpFailed(const WifiNet *n);
uint32_t wifiNetIp(const WifiNet *n);
uint32_t wifiNetMask(const WifiNet *n);
uint32_t wifiNetGateway(const WifiNet *n);

// Feeds one received Ethernet II frame. Returns true when consumed.
bool wifiNetHandleFrame(WifiNet *n, const uint8_t *frame, uint32_t len, uint32_t nowMs);

// UDP send: unicast (needs ARP; triggers an ARP request when unknown and
// returns false) and broadcast (subnet/limited broadcast, no ARP).
bool wifiNetUdpSend(WifiNet *n, uint32_t dstIp, uint16_t dstPort,
                    const void *data, uint32_t len, uint32_t nowMs);
bool wifiNetUdpBroadcast(WifiNet *n, uint16_t dstPort, const void *data, uint32_t len);

#ifdef __cplusplus
}
#endif
