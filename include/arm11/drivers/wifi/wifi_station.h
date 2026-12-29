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

// AR6014 2.4 GHz station: WMI scan/connect (open or WPA2-PSK), EAPOL-Key
// handshake, key installation and DHCP. First version is blocking for boot
// bring-up; after ready, wifiStationService() pumps RX frames.

#include <stdbool.h>
#include <stdint.h>
#include "arm11/drivers/wifi/ar6014.h"
#include "arm11/drivers/wifi/wifi_net.h"
#include "arm11/drivers/wifi/wifi_wpa.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WIFI_STATION_MAX_BSS   16u
#define WIFI_STATION_SSID_MAX  32u
#define WIFI_STATION_PASS_MIN  8u
#define WIFI_STATION_PASS_MAX  63u

#define WIFI_STAGE_IDLE       0u
#define WIFI_STAGE_SCAN       1u
#define WIFI_STAGE_CONNECT    2u
#define WIFI_STAGE_WPA        3u
#define WIFI_STAGE_DHCP       4u
#define WIFI_STAGE_READY      5u
#define WIFI_STAGE_FAILED     6u

#define WIFI_SEC_OPEN         0u
#define WIFI_SEC_WPA2         1u
#define WIFI_SEC_UNSUPPORTED  2u

typedef struct
{
	bool valid;
	uint8_t bssid[6];
	uint16_t channel; // MHz
	int16_t rssi;
	uint16_t caps;
	uint8_t ssid[WIFI_STATION_SSID_MAX];
	uint8_t ssidLen;
	uint8_t sec;
	uint8_t groupRsn; // RSN group cipher suite byte (2 TKIP, 4 CCMP)
} WifiStationBss;

typedef struct WifiStation
{
	Ar6014 *chip;
	uint8_t mac[6];
	uint16_t localPort;
	WifiNet net;
	WifiNetUdpRxFn udpRx;
	void *udpRxCtx;

	char ssid[WIFI_STATION_SSID_MAX + 1];
	uint8_t ssidLen;
	char password[WIFI_STATION_PASS_MAX + 1];
	uint8_t passLen;

	uint32_t stage;
	uint32_t lastError;
	uint32_t nowMs;
	uint32_t scanTicks;
	bool scanDone;
	uint32_t scanStatus;
	uint8_t scanChannels; // 13 (all) or 11 (US fallback)
	uint32_t scanRetries;
	bool linkUp;
	uint32_t disconnectReason;
	uint32_t cmdErrors;
	uint16_t lastCmdError;
	uint32_t events;
	uint32_t wmiLast;

	WifiStationBss bss[WIFI_STATION_MAX_BSS];
	uint8_t bssCount;

	WifiWpa wpa;
	uint8_t pmk[32];
	bool useWpa;
	bool haveTarget;
	WifiStationBss target;
	uint32_t connectTries;
	uint32_t wpaVariant;

	// Diagnostics.
	uint32_t scanEvents;
	uint32_t dhcpDoneMs;
} WifiStation;

// Blocking connect: scan, join SSID/password (empty password = open network),
// WPA2 handshake/keys if needed, DHCP. Returns true when the station is ready
// (IP bound, net configured). localPort is the UDP port delivered to udpRx.
bool wifiStationConnect(WifiStation *s, Ar6014 *chip, const char *ssid, const char *password,
                        uint16_t localPort, WifiNetUdpRxFn udpRx, void *udpRxCtx);

// Non-blocking RX service after ready; call regularly (core 1 idle loop).
int wifiStationService(WifiStation *s, uint32_t nowMs);

// Sends UDP through the station's bound IPv4 interface (rfU UDP transport HAL).
bool wifiStationUdpSend(WifiStation *s, uint32_t dstIp, uint16_t dstPort,
                        const void *data, uint32_t len, uint32_t nowMs);
bool wifiStationUdpBroadcast(WifiStation *s, uint16_t dstPort, const void *data, uint32_t len);

bool wifiStationReady(const WifiStation *s);
uint32_t wifiStationIp(const WifiStation *s);

#ifdef __cplusplus
}
#endif
