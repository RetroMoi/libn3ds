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

// WPA2-PSK station side of the EAPOL-Key 4-way handshake (key descriptor
// version 2, CCMP pairwise). Frames are Ethernet II with EtherType 0x888E.

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WIFI_WPA_ETHERTYPE 0x888Eu

// RSN cipher suite selector bytes (last byte of 00-0F-AC xx).
#define WIFI_RSN_GROUP_CCMP 4u
#define WIFI_RSN_GROUP_TKIP 2u
#define WIFI_RSN_GROUP_NONE 0u

// WMI cipher enum values (AR6014 firmware).
#define WIFI_WMI_CIPHER_NONE 1u
#define WIFI_WMI_CIPHER_TKIP 3u
#define WIFI_WMI_CIPHER_AES  4u

typedef bool (*WifiWpaSendFn)(void *ctx, const uint8_t *ethFrame, uint32_t len);

typedef struct
{
	uint8_t pmk[32];
	uint8_t staMac[6];
	uint8_t apMac[6];
	uint8_t snonce[32];
	uint8_t anonce[32];
	uint8_t ptk[48];
	uint8_t gtk[32];
	uint32_t gtkLen;
	uint8_t gtkKeyId;
	uint8_t gtkCipher; // WMI cipher enum
	uint8_t groupRsn;  // RSN group cipher suite byte
	uint8_t rsnVariant;
	uint8_t replay[8];
	uint32_t state; // 0 idle, 1 waiting M1, 2 sent M2, 3 complete, 4 failed
	uint32_t m1Count, m3Count, micErrors, txCount;
	uint32_t lastRxMs;
	bool havePtk, haveGtk, complete, failed;
} WifiWpa;

// Builds the RSN information element placed in message 2. variant 0:
// capabilities 0x0000; variant 1: 0x000C; variant 2: no capabilities field.
uint32_t wifiWpaBuildRsnIe(uint8_t variant, uint8_t groupRsn, uint8_t *out);

void wifiWpaInit(WifiWpa *w, const uint8_t pmk[32], const uint8_t staMac[6],
                 const uint8_t apMac[6], const uint8_t snonce[32], uint8_t groupRsn);

// Processes one Ethernet II frame. Returns true when it was an EAPOL-Key frame
// for this station (handled or rejected); unrelated frames return false.
bool wifiWpaHandleFrame(WifiWpa *w, const uint8_t *ethFrame, uint32_t len, uint32_t nowMs,
                        WifiWpaSendFn tx, void *txCtx);

bool wifiWpaTimedOut(WifiWpa *w, uint32_t nowMs);

// Builds the 45-byte WMI_ADD_CIPHER_KEY payload for the pairwise key (group =
// false) or group key (group = true).
void wifiWpaBuildAddKey(const WifiWpa *w, bool group, uint8_t out[45]);

#ifdef __cplusplus
}
#endif
