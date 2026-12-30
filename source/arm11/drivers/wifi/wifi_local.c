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
#include "arm11/drivers/wifi/wifi_local.h"

#define PROBE_TIMEOUT_MS 3000u
#define PROBE_STEP_MS    10u

typedef struct
{
	uint32_t events;
	uint32_t cmdErrors;
	uint32_t lastCmdError;
	uint32_t connectEvents;
	uint32_t disconnectEvents;
	bool sawConnect;
	bool sawDisconnect;
} ProbeCtx;

static uint16_t rd16le(const uint8_t *const p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static void put16le(uint8_t *const p, const uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static void probeEvent(void *const ctx, const uint8_t *const ev, const uint32_t len)
{
	ProbeCtx *const p = (ProbeCtx*)ctx;
	if(len < 2u) return;
	const uint16_t id = rd16le(ev);
	p->events++;
	switch(id)
	{
		case AR6014_WMI_CONNECT_EVENT:
			p->connectEvents++;
			p->sawConnect = true;
			break;
		case AR6014_WMI_DISCONNECT_EVENT:
			p->disconnectEvents++;
			p->sawDisconnect = true;
			break;
		case AR6014_WMI_CMDERROR_EVENT:
			p->cmdErrors++;
			if(len >= 4u)
			{
				// First data field is the failing command id (same layout as
				// wifi_station.c's stationWmiEvent).
				p->lastCmdError = rd16le(ev + 2);
			}
			break;
		default:
			break;
	}
}

// Waits until at least one HTC credit is available (asks the target for a
// credit update through the normal HTC path when possible).
static bool probeEnsureCredit(Ar6014 *const chip, ProbeCtx *const ctx, uint32_t timeoutMs)
{
	const uint32_t ticks = timeoutMs / PROBE_STEP_MS;
	for(uint32_t i = 0; i < ticks; i++)
	{
		if(chip->fwAsserted) return false;
		if(chip->htcCredit != 0u) return true;
		// Target frames (including credit trailers) arrive asynchronously; pump
		// them until a credit returns or the short timeout expires.
		(void)ar6014WmiPoll(chip, PROBE_STEP_MS, probeEvent, ctx, NULL, NULL);
	}
	return chip->htcCredit != 0u;
}

static bool probeSend(Ar6014 *const chip, ProbeCtx *const ctx, const uint16_t cmd,
                      const void *const payload, const uint32_t len)
{
	if(!probeEnsureCredit(chip, ctx, 500u)) return false;
	return ar6014WmiSend(chip, cmd, payload, len);
}

static uint8_t probeWait(Ar6014 *const chip, ProbeCtx *const ctx, const bool wantConnect)
{
	const uint32_t ticks = PROBE_TIMEOUT_MS / PROBE_STEP_MS;
	const uint32_t cmdErrors0 = ctx->cmdErrors;
	for(uint32_t i = 0; i < ticks; i++)
	{
		if(chip->fwAsserted) return WIFI_LOCAL_RC_FAILED;
		if(ar6014WmiPoll(chip, PROBE_STEP_MS, probeEvent, ctx, NULL, NULL) != 0)
		{
			if(ctx->cmdErrors != cmdErrors0) return WIFI_LOCAL_RC_REFUSED;
			if(wantConnect && ctx->sawConnect) return WIFI_LOCAL_RC_OK;
		}
	}
	if(chip->fwAsserted) return WIFI_LOCAL_RC_FAILED;
	if(ctx->cmdErrors != cmdErrors0) return WIFI_LOCAL_RC_REFUSED;
	return ctx->sawConnect ? WIFI_LOCAL_RC_OK : WIFI_LOCAL_RC_TIMEOUT;
}

bool wifiLocalBuildApCommit(uint8_t out[52], const uint8_t *const ssid, const uint32_t ssidLen,
                            const uint16_t channelMhz, const uint8_t networkType)
{
	if(out == NULL || ssid == NULL || ssidLen == 0u || ssidLen > 32u) return false;
	memset(out, 0, 52);
	out[0] = networkType; // 4 = ADHOC_CREATOR (GBATEK), 0x10 = AP_NETWORK (ath6kl)
	out[1] = 0x01;        // OPEN_AUTH
	out[2] = 0x01;        // NONE_AUTH
	out[3] = 0x01;        // NONE_CRYPT pairwise
	out[4] = 0x00;
	out[5] = 0x01;        // NONE_CRYPT group
	out[6] = 0x00;
	out[7] = (uint8_t)ssidLen;
	memcpy(out + 8, ssid, ssidLen);
	put16le(out + 40, channelMhz);
	// 0x2a..0x2f BSSID left zero: firmware uses its own MAC.
	// 0x30..0x33 ctrl_flags = 0.
	return true;
}

static uint8_t runIbss(Ar6014 *const chip, WifiLocalProbeResult *const out)
{
	static const uint8_t ssid[] = "OAF-IBSS";
	ProbeCtx ctx;
	memset(&ctx, 0, sizeof(ctx));
	uint8_t c[64];
	uint8_t rc = WIFI_LOCAL_RC_FAILED;

	// Same pre-connect setup that makes WMI_CONNECT work on this firmware.
	memset(c, 0, sizeof(c));
	c[0] = 2; // MAX_PERF_POWER
	(void)probeSend(chip, &ctx, AR6014_WMI_SET_POWER_MODE, c, 1u);

	memset(c, 0, 35);
	c[0] = 0; c[1] = 1; c[2] = (uint8_t)(sizeof(ssid) - 1u);
	memcpy(c + 3, ssid, sizeof(ssid) - 1u);
	(void)probeSend(chip, &ctx, AR6014_WMI_SET_PROBED_SSID, c, 35u);

	memset(c, 0, 20);
	put16le(c + 0, 0xFFFFu); put16le(c + 2, 0xFFFFu); put16le(c + 4, 0xFFFFu);
	c[10] = 3; c[11] = 0x2F;
	put16le(c + 14, 3);
	(void)probeSend(chip, &ctx, AR6014_WMI_SET_SCAN_PARAMS, c, 20u);

	memset(c, 0, 16);
	c[0] = 0; c[1] = 0; c[2] = 2; c[3] = 1; // one 802.11g channel
	put16le(c + 4, 2437u);
	(void)probeSend(chip, &ctx, AR6014_WMI_SET_CHANNEL_PARAMS, c, 6u);

	memset(c, 0, 8);
	c[0] = 1; // ALL_BSS_FILTER
	(void)probeSend(chip, &ctx, AR6014_WMI_SET_BSS_FILTER, c, 8u);

	memset(c, 0, 52);
	c[0] = 4; // ADHOC_CREATOR
	c[1] = 0x01; // OPEN_AUTH
	c[2] = 0x01; // NONE_AUTH
	c[3] = 0x01; // NONE_CRYPT
	c[5] = 0x01;
	c[7] = (uint8_t)(sizeof(ssid) - 1u);
	memcpy(c + 8, ssid, sizeof(ssid) - 1u);
	put16le(c + 40, 2437u);
	const uint32_t cmdErrors0 = ctx.cmdErrors;
	const bool sent = probeSend(chip, &ctx, AR6014_WMI_CONNECT, c, 52u);
	if(!sent)
	{
		rc = chip->fwAsserted ? WIFI_LOCAL_RC_FAILED :
		     (chip->htcCredit == 0u ? WIFI_LOCAL_RC_NO_CREDIT : WIFI_LOCAL_RC_FAILED);
	}
	else
	{
		rc = probeWait(chip, &ctx, true);
		if(rc == WIFI_LOCAL_RC_TIMEOUT && ctx.cmdErrors != cmdErrors0) rc = WIFI_LOCAL_RC_REFUSED;
	}
	// Best-effort cleanup so the next probe starts from a clean link state.
	memset(c, 0, sizeof(c));
	(void)ar6014WmiSend(chip, AR6014_WMI_DISCONNECT, NULL, 0u);
	for(unsigned i = 0; i < 10u; i++) (void)ar6014WmiPoll(chip, 10u, probeEvent, &ctx, NULL, NULL);

	out->ibssRc = rc;
	out->ibssEvents = ctx.events;
	out->ibssCmdErrors = ctx.cmdErrors;
	out->ibssLastCmdError = ctx.lastCmdError;
	out->ibssConnectEvents = ctx.connectEvents;
	out->ibssDisconnectEvents = ctx.disconnectEvents;
	return rc;
}

static uint8_t runSoftAp(Ar6014 *const chip, WifiLocalProbeResult *const out)
{
	static const uint8_t ssid[] = "OAF-3DS-LINK";
	static const uint8_t variants[2] = {0x04u, 0x10u};
	uint8_t bestRc = WIFI_LOCAL_RC_FAILED;
	uint8_t bestVariant = 0;

	for(uint32_t v = 0; v < 2u; v++)
	{
		ProbeCtx ctx;
		memset(&ctx, 0, sizeof(ctx));
		uint8_t c[64];
		if(probeSend(chip, &ctx, AR6014_WMI_SET_POWER_MODE, (const uint8_t[]){2u}, 1u) == false)
		{
			bestRc = WIFI_LOCAL_RC_NO_CREDIT;
			continue;
		}
		memset(c, 0, 8);
		c[0] = 1; // ALL_BSS_FILTER (AP beacons/probe responses reported)
		(void)probeSend(chip, &ctx, AR6014_WMI_SET_BSS_FILTER, c, 8u);
		if(!wifiLocalBuildApCommit(c, ssid, (uint32_t)(sizeof(ssid) - 1u), 2437u, variants[v]))
			continue;
		const uint32_t errs0 = ctx.cmdErrors;
		const bool sent = probeSend(chip, &ctx, AR6014_WMI_AP_CONFIG_COMMIT, c, 52u);
		if(!sent)
		{
			bestRc = chip->fwAsserted ? WIFI_LOCAL_RC_FAILED : WIFI_LOCAL_RC_NO_CREDIT;
			bestVariant = variants[v];
			continue;
		}
		const uint8_t rc = probeWait(chip, &ctx, true);
		out->apEvents += ctx.events;
		out->apCmdErrors += ctx.cmdErrors;
		if(ctx.lastCmdError != 0u) out->apLastCmdError = ctx.lastCmdError;
		out->apConnectEvents += ctx.connectEvents;
		if(rc == WIFI_LOCAL_RC_OK || (rc == WIFI_LOCAL_RC_TIMEOUT && ctx.cmdErrors == errs0))
		{
			bestRc = rc;
			bestVariant = variants[v];
			break;
		}
		bestRc = rc;
		bestVariant = variants[v];
		// Stop if the firmware has already asserted; trying another variant
		// would only hit a dead chip.
		if(chip->fwAsserted) break;
		// Best-effort stop before the second variant.
		(void)ar6014WmiSend(chip, AR6014_WMI_DISCONNECT, NULL, 0u);
		for(unsigned i = 0; i < 10u; i++)
			(void)ar6014WmiPoll(chip, 10u, probeEvent, &ctx, NULL, NULL);
	}
	out->apRc = bestRc;
	out->apVariant = bestVariant;
	return bestRc;
}

static uint8_t runP2p(Ar6014 *const chip, WifiLocalProbeResult *const out)
{
	static const uint8_t ssid[] = "OAF-P2P";
	ProbeCtx ctx;
	memset(&ctx, 0, sizeof(ctx));
	uint8_t c[64];
	memset(c, 0, 52);
	c[0] = 0x20; // WMI_NETTYPE_P2P (ath6kl; likely rejected by AR6002-era firmware)
	c[1] = 0x01;
	c[2] = 0x01;
	c[3] = 0x01;
	c[5] = 0x01;
	c[7] = (uint8_t)(sizeof(ssid) - 1u);
	memcpy(c + 8, ssid, sizeof(ssid) - 1u);
	put16le(c + 40, 2437u);
	const uint32_t errs0 = ctx.cmdErrors;
	const bool sent = probeSend(chip, &ctx, AR6014_WMI_CONNECT, c, 52u);
	uint8_t rc;
	if(!sent) rc = chip->fwAsserted ? WIFI_LOCAL_RC_FAILED : WIFI_LOCAL_RC_NO_CREDIT;
	else
	{
		rc = probeWait(chip, &ctx, true);
		if(rc == WIFI_LOCAL_RC_TIMEOUT && ctx.cmdErrors != errs0) rc = WIFI_LOCAL_RC_REFUSED;
	}
	(void)ar6014WmiSend(chip, AR6014_WMI_DISCONNECT, NULL, 0u);
	for(unsigned i = 0; i < 5u; i++) (void)ar6014WmiPoll(chip, 10u, probeEvent, &ctx, NULL, NULL);
	out->p2pRc = rc;
	out->p2pEvents = ctx.events;
	out->p2pCmdErrors = ctx.cmdErrors;
	out->p2pLastCmdError = ctx.lastCmdError;
	out->p2pConnectEvents = ctx.connectEvents;
	return rc;
}

void wifiLocalRunProbe(Ar6014 *const chip, const uint8_t mode, WifiLocalProbeResult *const out)
{
	if(out == NULL) return;
	memset(out, 0, sizeof(*out));
	out->mode = mode;
	if(chip == NULL || mode == WIFI_LOCAL_PROBE_OFF) return;
	out->busErrorsBefore = chip->busErrors;
	if(mode == WIFI_LOCAL_PROBE_IBSS || mode == WIFI_LOCAL_PROBE_ALL)
		(void)runIbss(chip, out);
	// Once the firmware has asserted every further WMI command is pointless
	// (and would only cost time in the boot path): stop the remaining probes.
	if(chip->fwAsserted)
	{
		out->fwAsserted = 1u;
		out->busErrorsAfter = chip->busErrors;
		return;
	}
	if(mode == WIFI_LOCAL_PROBE_SOFTAP || mode == WIFI_LOCAL_PROBE_ALL)
		(void)runSoftAp(chip, out);
	if(chip->fwAsserted)
	{
		out->fwAsserted = 1u;
		out->busErrorsAfter = chip->busErrors;
		return;
	}
	if(mode == WIFI_LOCAL_PROBE_P2P || mode == WIFI_LOCAL_PROBE_ALL)
		(void)runP2p(chip, out);
	out->fwAsserted = chip->fwAsserted ? 1u : 0u;
	out->busErrorsAfter = chip->busErrors;
}
