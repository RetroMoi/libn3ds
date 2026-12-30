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

// Timeboxed AR6014 local-link spike (no external AP):
//   - IBSS / ad-hoc: standard WMI_CONNECT with networkType ADHOC_CREATOR.
//   - SoftAP: Type4 "Special AP Mode" WMI_AP_CONFIG_COMMIT (0x4E).
//   - P2P: networkType 0x20 probe (expected unsupported by the NWM firmware).
//
// The probe is intentionally self-contained: it sends one candidate command
// sequence, classifies the WMI response (connect event, CMDERROR, timeout or
// firmware assert) and returns. It never changes the station state machine and
// is disabled by default; the result is reported in boot_debug.txt when
// wifiLocalProbe is enabled in config.ini.
//
// Hardware truth: the NWM Type4 firmware is the only 3DS image documented with
// AP support (GBATEK "Special AP Mode"; NWM UDS uses its own WMI 0x60..0x72
// command family). This probe measures what the user's firmware actually
// accepts before any transport is built on top of it.

#include <stdbool.h>
#include <stdint.h>
#include "arm11/drivers/wifi/ar6014.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WIFI_LOCAL_PROBE_OFF    0u
#define WIFI_LOCAL_PROBE_IBSS   1u
#define WIFI_LOCAL_PROBE_SOFTAP 2u
#define WIFI_LOCAL_PROBE_P2P    3u
#define WIFI_LOCAL_PROBE_ALL    4u

// Result codes for each sub-probe.
#define WIFI_LOCAL_RC_NOT_RUN   0u
#define WIFI_LOCAL_RC_OK        1u // connect/start event observed
#define WIFI_LOCAL_RC_REFUSED   2u // WMI_CMDERROR for the command
#define WIFI_LOCAL_RC_TIMEOUT   3u // accepted without error, no event
#define WIFI_LOCAL_RC_FAILED    4u // bus error or firmware assert
#define WIFI_LOCAL_RC_NO_CREDIT 5u // no HTC credit / send failed

typedef struct WifiLocalProbeResult
{
	uint8_t mode;          // WIFI_LOCAL_PROBE_* requested
	uint8_t pad[3];
	uint32_t ibssRc;
	uint32_t ibssEvents;
	uint32_t ibssCmdErrors;
	uint32_t ibssLastCmdError;
	uint32_t ibssConnectEvents;
	uint32_t ibssDisconnectEvents;
	uint32_t apRc;
	uint32_t apEvents;
	uint32_t apCmdErrors;
	uint32_t apLastCmdError;
	uint32_t apConnectEvents;
	uint32_t apVariant;    // 4 = ADHOC_CREATOR, 0x10 = AP_NETWORK
	uint32_t p2pRc;
	uint32_t p2pEvents;
	uint32_t p2pCmdErrors;
	uint32_t p2pLastCmdError;
	uint32_t p2pConnectEvents;
	uint32_t fwAsserted;
	uint32_t busErrorsBefore;
	uint32_t busErrorsAfter;
} WifiLocalProbeResult;

// Builds the 52-byte WMI_AP_CONFIG_COMMIT payload (open AP). Exposed for
// tests; returns false when ssid length is invalid.
bool wifiLocalBuildApCommit(uint8_t out[52], const uint8_t *ssid, uint32_t ssidLen,
                            uint16_t channelMhz, uint8_t networkType);

// Runs the selected probe (or all of them) on an already booted WMI channel.
void wifiLocalRunProbe(Ar6014 *chip, uint8_t mode, WifiLocalProbeResult *out);

#ifdef __cplusplus
}
#endif
