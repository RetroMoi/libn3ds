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
#include "arm11/drivers/wifi/wifi_station.h"
#include "arm11/drivers/wifi/wifi_crypto.h"

#define SCAN_TIMEOUT_MS     8000u
#define CONNECT_TIMEOUT_MS  10000u
#define WPA_TIMEOUT_MS      12000u
#define DHCP_TIMEOUT_MS     12000u
#define CHANNEL_COUNT       13u

static uint16_t rd16le(const uint8_t *const p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *const p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static uint16_t rd16be(const uint8_t *const p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put16le(uint8_t *const p, const uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static void put32le(uint8_t *const p, const uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static void fillNonce(WifiStation *const s, uint8_t out[32])
{
	uint32_t x = 0x9E3779B9u ^ (uint32_t)s->nowMs ^ ((uint32_t)s->mac[3] << 24) ^
	             ((uint32_t)s->mac[5] << 16) ^ (uint32_t)(uintptr_t)s;
	if(x == 0) x = 1;
	for(unsigned i = 0; i < 32; i++)
	{
		x ^= x << 13; x ^= x >> 17; x ^= x << 5;
		out[i] = (uint8_t)(x >> 24);
	}
}

// Returns RSN group cipher suite byte (2 TKIP, 4 CCMP, 0 unknown) and sets
// *supported when the IE describes WPA2-PSK with CCMP pairwise.
static uint8_t parseRsn(const uint8_t *const v, const uint32_t len, bool *const supported)
{
	*supported = false;
	if(len < 2u || rd16le(v) != 1u) return 0;
	uint8_t group = 0;
	bool ccmp = false, psk = false;
	uint32_t o = 2;
	if(o + 4u <= len) { group = v[o + 3u]; o += 4u; }
	if(o + 2u <= len)
	{
		uint32_t n = rd16le(v + o);
		o += 2u;
		for(uint32_t i = 0; i < n && o + 4u <= len; i++, o += 4u)
			if(v[o] == 0x00 && v[o + 1] == 0x0F && v[o + 2] == 0xAC && v[o + 3] == 4)
				ccmp = true;
	}
	if(o + 2u <= len)
	{
		uint32_t n = rd16le(v + o);
		o += 2u;
		for(uint32_t i = 0; i < n && o + 4u <= len; i++, o += 4u)
			if(v[o] == 0x00 && v[o + 1] == 0x0F && v[o + 2] == 0xAC && v[o + 3] == 2)
				psk = true;
	}
	*supported = ccmp && psk && (group == 2u || group == 4u);
	return group;
}

static void stationBssInfo(WifiStation *const s, const uint8_t *const p, const uint32_t len)
{
	if(len < 16u + 12u) return;
	const uint16_t channel = rd16le(p + 0);
	const int16_t rssi = (int16_t)rd16le(p + 4);
	const uint8_t *const bssid = p + 6;
	const uint8_t *const body = p + 16;
	const uint32_t blen = len - 16u;
	const uint16_t caps = rd16le(body + 10);

	uint8_t ssid[32];
	uint8_t ssidLen = 0;
	bool secSet = false;
	uint8_t sec = (caps & 0x0010u) ? WIFI_SEC_UNSUPPORTED : WIFI_SEC_OPEN;
	uint8_t group = 0;
	for(uint32_t ie = 12; ie + 2u <= blen; )
	{
		const uint8_t id = body[ie];
		const uint8_t il = body[ie + 1u];
		if(ie + 2u + il > blen) break;
		const uint8_t *const v = body + ie + 2u;
		if(id == 0 && il <= 32u)
		{
			ssidLen = il;
			memcpy(ssid, v, il);
		}
		else if(id == 48)
		{
			bool supported = false;
			group = parseRsn(v, il, &supported);
			sec = supported ? WIFI_SEC_WPA2 : WIFI_SEC_UNSUPPORTED;
			secSet = true;
		}
		ie += 2u + il;
	}
	(void)secSet;

	// Update existing BSSID or append.
	WifiStationBss *b = NULL;
	for(unsigned i = 0; i < s->bssCount; i++)
		if(memcmp(s->bss[i].bssid, bssid, 6) == 0) { b = &s->bss[i]; break; }
	if(b == NULL)
	{
		if(s->bssCount < WIFI_STATION_MAX_BSS)
			b = &s->bss[s->bssCount++];
		else
		{
			// Replace the weakest entry when the new one is stronger.
			WifiStationBss *weak = &s->bss[0];
			for(unsigned i = 1; i < s->bssCount; i++)
				if(s->bss[i].rssi < weak->rssi) weak = &s->bss[i];
			if(rssi <= weak->rssi) return;
			b = weak;
		}
	}
	memset(b, 0, sizeof(*b));
	b->valid = true;
	memcpy(b->bssid, bssid, 6);
	b->channel = channel;
	b->rssi = rssi;
	b->caps = caps;
	b->ssidLen = ssidLen;
	if(ssidLen != 0) memcpy(b->ssid, ssid, ssidLen);
	b->sec = sec;
	b->groupRsn = group;
}

static void stationWmiEvent(void *const ctx, const uint8_t *const ev, const uint32_t len)
{
	WifiStation *const s = (WifiStation*)ctx;
	if(len < 2) return;
	const uint16_t id = rd16le(ev);
	s->events++;
	s->wmiLast = id;
	const uint8_t *const d = ev + 2;
	const uint32_t dl = len - 2u;
	switch(id)
	{
		case AR6014_WMI_BSSINFO_EVENT:
			s->scanEvents++;
			stationBssInfo(s, d, dl);
			break;
		case AR6014_WMI_SCAN_COMPLETE_EVENT:
			s->scanStatus = dl >= 4u ? rd32le(d) : 0;
			s->scanDone = true;
			break;
		case AR6014_WMI_CONNECT_EVENT:
			s->linkUp = true;
			break;
		case AR6014_WMI_DISCONNECT_EVENT:
			if(dl >= 9u && d[8] != 3u) // 3 = our own WMI_DISCONNECT
			{
				s->linkUp = false;
				s->disconnectReason = d[8] | ((uint32_t)rd16le(d) << 16);
			}
			break;
		case AR6014_WMI_CMDERROR_EVENT:
			if(dl >= 3u)
			{
				s->cmdErrors++;
				s->lastCmdError = rd16le(d);
			}
			break;
		default:
			break;
	}
}

static bool stationNetTx(void *const ctx, const uint8_t *const frame, const uint32_t len)
{
	WifiStation *const s = (WifiStation*)ctx;
	return ar6014DataSend(s->chip, frame, len);
}

static bool stationWpaTx(void *const ctx, const uint8_t *const frame, const uint32_t len)
{
	WifiStation *const s = (WifiStation*)ctx;
	return ar6014DataSend(s->chip, frame, len);
}

static void stationEth(void *const ctx, const uint8_t *const frame, const uint32_t len)
{
	WifiStation *const s = (WifiStation*)ctx;
	if(len >= 14u && rd16be(frame + 12) == WIFI_WPA_ETHERTYPE)
	{
		if(s->useWpa)
			wifiWpaHandleFrame(&s->wpa, frame, len, s->nowMs, stationWpaTx, s);
		return;
	}
	wifiNetHandleFrame(&s->net, frame, len, s->nowMs);
}

static int stationPumpFrame(WifiStation *const s, const uint32_t waitMs)
{
	const int r = ar6014WmiPoll(s->chip, waitMs, stationWmiEvent, s, stationEth, s);
	s->nowMs += r ? 1u : waitMs;
	return r;
}

static bool stationEnsureCredit(WifiStation *const s, uint32_t maxTicks)
{
	while(s->chip->htcCredit == 0 && maxTicks-- > 0)
	{
		if(s->chip->fwAsserted) return false;
		stationPumpFrame(s, 10);
	}
	return s->chip->htcCredit != 0;
}

static bool stationWmiSend(WifiStation *const s, const uint16_t cmd, const void *const payload,
                           const uint32_t len)
{
	if(!stationEnsureCredit(s, 100)) return false;
	return ar6014WmiSend(s->chip, cmd, payload, len);
}

static bool stationScan(WifiStation *const s, const uint32_t timeoutMs)
{
	uint8_t c[64];
	s->stage = WIFI_STAGE_SCAN;
	s->bssCount = 0;
	s->scanDone = false;
	s->scanStatus = 0xFFFFFFFFu;
	s->scanEvents = 0;

	c[0] = 2; // MAX_PERF_POWER (power save misses frames)
	if(!stationWmiSend(s, AR6014_WMI_SET_POWER_MODE, c, 1)) return false;

	memset(c, 0, 35);
	c[0] = 1; c[1] = 2; // slot 1: wildcard probe
	if(!stationWmiSend(s, AR6014_WMI_SET_PROBED_SSID, c, 35)) return false;
	if(s->ssidLen != 0)
	{
		memset(c, 0, 35);
		c[0] = 0; c[1] = 1; c[2] = s->ssidLen; // slot 0: our SSID
		memcpy(c + 3, s->ssid, s->ssidLen);
		if(!stationWmiSend(s, AR6014_WMI_SET_PROBED_SSID, c, 35)) return false;
	}

	memset(c, 0, 20);
	put16le(c + 0, 0xFFFF); put16le(c + 2, 0xFFFF); put16le(c + 4, 0xFFFF);
	put16le(c + 6, 0); put16le(c + 8, 0);
	c[10] = 3;    // short scans per long
	c[11] = 0x2F; // DEFAULT_SCAN_CTRL_FLAGS (active)
	put16le(c + 12, 0);
	put16le(c + 14, 3); // probes per SSID
	put32le(c + 16, 0);
	if(!stationWmiSend(s, AR6014_WMI_SET_SCAN_PARAMS, c, 20)) return false;

	c[0] = 0; c[1] = 0; c[2] = 2; c[3] = CHANNEL_COUNT; // 802.11g, 13 channels
	for(unsigned i = 0; i < CHANNEL_COUNT; i++) put16le(c + 4 + i * 2, (uint16_t)(2412 + 5 * i));
	if(!stationWmiSend(s, AR6014_WMI_SET_CHANNEL_PARAMS, c, 4 + CHANNEL_COUNT * 2)) return false;

	memset(c, 0, 8);
	c[0] = 1; // ALL_BSS_FILTER (report every beacon/probe response)
	if(!stationWmiSend(s, AR6014_WMI_SET_BSS_FILTER, c, 8)) return false;

	memset(c, 0, 44);
	put32le(c + 0, 0); put32le(c + 4, 0); put32le(c + 8, 0); put32le(c + 12, 0);
	c[16] = 0; // WMI_LONG_SCAN
	c[17] = CHANNEL_COUNT;
	for(unsigned i = 0; i < CHANNEL_COUNT; i++) put16le(c + 18 + i * 2, (uint16_t)(2412 + 5 * i));
	if(!stationWmiSend(s, AR6014_WMI_START_SCAN, c, 44)) return false;

	const uint32_t ticks = timeoutMs / 10u;
	for(uint32_t i = 0; i < ticks && !s->scanDone; i++)
	{
		if(s->chip->fwAsserted) return false;
		stationPumpFrame(s, 10);
	}
	return s->scanDone && s->scanStatus == 0;
}

static bool stationPickTarget(WifiStation *const s)
{
	s->haveTarget = false;
	int best = -1;
	for(unsigned i = 0; i < s->bssCount; i++)
	{
		const WifiStationBss *const b = &s->bss[i];
		if(!b->valid || b->ssidLen != s->ssidLen ||
		   memcmp(b->ssid, s->ssid, s->ssidLen) != 0) continue;
		if(best < 0 || b->rssi > s->bss[best].rssi) best = (int)i;
	}
	if(best < 0) return false;
	s->target = s->bss[best];
	s->haveTarget = true;
	if(s->target.sec == WIFI_SEC_OPEN && s->passLen != 0) return false;
	if(s->target.sec == WIFI_SEC_WPA2 && s->passLen == 0) return false;
	if(s->target.sec == WIFI_SEC_UNSUPPORTED) return false;
	s->useWpa = s->target.sec == WIFI_SEC_WPA2;
	return true;
}

static bool stationConnectWmi(WifiStation *const s, const uint32_t timeoutMs)
{
	uint8_t c[64];
	s->stage = WIFI_STAGE_CONNECT;
	s->linkUp = false;
	s->disconnectReason = 0;

	memset(c, 0, 35);
	c[0] = 0; c[1] = 1; c[2] = s->ssidLen;
	memcpy(c + 3, s->ssid, s->ssidLen);
	if(!stationWmiSend(s, AR6014_WMI_SET_PROBED_SSID, c, 35)) return false;

	memset(c, 0, 20);
	c[10] = 3; c[11] = 0x2F; put16le(c + 14, 3);
	if(!stationWmiSend(s, AR6014_WMI_SET_SCAN_PARAMS, c, 20)) return false;

	c[0] = 0; c[1] = 0; c[2] = 2; c[3] = 1; // single channel (network's)
	put16le(c + 4, s->target.channel);
	if(!stationWmiSend(s, AR6014_WMI_SET_CHANNEL_PARAMS, c, 6)) return false;

	memset(c, 0, 8); c[0] = 1;
	if(!stationWmiSend(s, AR6014_WMI_SET_BSS_FILTER, c, 8)) return false;

	memset(c, 0, 52);
	c[0] = 1; // INFRA_NETWORK
	c[1] = 1; // OPEN_AUTH (association auth algorithm)
	c[2] = s->useWpa ? 5u : 1u;   // auth mode: WPA2_PSK / NONE
	c[3] = s->useWpa ? 4u : 1u;   // pairwise cipher: AES / NONE
	c[5] = s->useWpa ? (s->target.groupRsn == WIFI_RSN_GROUP_TKIP ? 3u : 4u) : 1u; // group
	c[7] = s->ssidLen;
	memcpy(c + 8, s->ssid, s->ssidLen);
	put16le(c + 40, s->target.channel);
	memcpy(c + 42, s->target.bssid, 6);
	put32le(c + 48, 0x08u); // CONNECT_PROFILE_MATCH_DONE (pinned BSSID)
	if(!stationWmiSend(s, AR6014_WMI_CONNECT, c, 52)) return false;

	const uint32_t ticks = timeoutMs / 10u;
	for(uint32_t i = 0; i < ticks && !s->linkUp; i++)
	{
		if(s->chip->fwAsserted) return false;
		stationPumpFrame(s, 10);
		if(s->disconnectReason != 0) return false;
	}
	if(!s->linkUp) return false;

	// Stop beacon reports (BSSINFO flood) after association.
	memset(c, 0, 8); // NONE_BSS_FILTER
	(void)stationWmiSend(s, AR6014_WMI_SET_BSS_FILTER, c, 8);
	return true;
}

static bool stationDoWpa(WifiStation *const s)
{
	s->stage = WIFI_STAGE_WPA;
	uint8_t add[45];
	// 100 ms for message 4 to leave unencrypted before installing keys.
	if(s->chip->bus->delayMs != NULL) s->chip->bus->delayMs(s->chip->busCtx, 100);
	s->nowMs += 100;
	wifiWpaBuildAddKey(&s->wpa, false, add);
	if(!stationWmiSend(s, AR6014_WMI_ADD_CIPHER_KEY, add, sizeof(add))) return false;
	if(s->wpa.haveGtk)
	{
		wifiWpaBuildAddKey(&s->wpa, true, add);
		if(!stationWmiSend(s, AR6014_WMI_ADD_CIPHER_KEY, add, sizeof(add))) return false;
	}
	return true;
}

bool wifiStationConnect(WifiStation *const s, Ar6014 *const chip, const char *const ssid,
                        const char *const password, const uint16_t localPort,
                        const WifiNetUdpRxFn udpRx, void *const udpRxCtx)
{
	if(s == NULL || chip == NULL || ssid == NULL || password == NULL) return false;
	memset(s, 0, sizeof(*s));
	s->chip = chip;
	s->stage = WIFI_STAGE_IDLE;
	memcpy(s->mac, chip->mac, 6);
	s->localPort = localPort;
	s->udpRx = udpRx;
	s->udpRxCtx = udpRxCtx;
	s->nowMs = 0;

	const uint32_t sl = (uint32_t)strlen(ssid);
	const uint32_t pl = (uint32_t)strlen(password);
	if(sl == 0 || sl > WIFI_STATION_SSID_MAX || pl > WIFI_STATION_PASS_MAX ||
	   (pl != 0 && pl < WIFI_STATION_PASS_MIN))
	{
		s->lastError = 1;
		s->stage = WIFI_STAGE_FAILED;
		return false;
	}
	s->ssidLen = (uint8_t)sl;
	memcpy(s->ssid, ssid, sl);
	s->passLen = (uint8_t)pl;
	if(pl != 0) memcpy(s->password, password, pl);

	wifiNetInit(&s->net, s->mac, localPort, stationNetTx, s, udpRx, udpRxCtx);

	if(!stationScan(s, SCAN_TIMEOUT_MS))
	{
		s->lastError = 2;
		s->stage = WIFI_STAGE_FAILED;
		return false;
	}
	if(!stationPickTarget(s))
	{
		s->lastError = 3;
		s->stage = WIFI_STAGE_FAILED;
		return false;
	}
	if(s->useWpa)
	{
		wifiPbkdf2Sha1((const uint8_t*)s->password, s->passLen, s->target.ssid,
		               s->target.ssidLen, 4096, s->pmk, sizeof(s->pmk));
		uint8_t snonce[32];
		fillNonce(s, snonce);
		wifiWpaInit(&s->wpa, s->pmk, s->mac, s->target.bssid, snonce, s->target.groupRsn);
		s->wpa.rsnVariant = 0;
		s->wpaVariant = 0;
	}
	if(!stationConnectWmi(s, CONNECT_TIMEOUT_MS))
	{
		s->lastError = 4;
		s->stage = WIFI_STAGE_FAILED;
		return false;
	}
	if(s->useWpa)
	{
		const uint32_t ticks = WPA_TIMEOUT_MS / 10u;
		for(uint32_t i = 0; i < ticks && !s->wpa.complete && !s->wpa.failed; i++)
		{
			if(s->chip->fwAsserted) break;
			stationPumpFrame(s, 10);
			if(!s->linkUp && s->disconnectReason != 0) break;
			wifiWpaTimedOut(&s->wpa, s->nowMs);
		}
		if(!s->wpa.complete)
		{
			s->lastError = 5;
			s->stage = WIFI_STAGE_FAILED;
			return false;
		}
		s->wpaVariant = s->wpa.rsnVariant;
		if(!stationDoWpa(s))
		{
			s->lastError = 6;
			s->stage = WIFI_STAGE_FAILED;
			return false;
		}
	}

	s->stage = WIFI_STAGE_DHCP;
	wifiNetStartDhcp(&s->net, s->nowMs);
	const uint32_t ticks = DHCP_TIMEOUT_MS / 10u;
	for(uint32_t i = 0; i < ticks && !wifiNetIsBound(&s->net) && !wifiNetDhcpFailed(&s->net); i++)
	{
		stationPumpFrame(s, 10);
		wifiNetTick(&s->net, s->nowMs);
	}
	if(!wifiNetIsBound(&s->net))
	{
		s->lastError = 7;
		s->stage = WIFI_STAGE_FAILED;
		return false;
	}
	s->dhcpDoneMs = s->nowMs;
	s->stage = WIFI_STAGE_READY;
	return true;
}

int wifiStationService(WifiStation *const s, const uint32_t nowMs)
{
	if(s == NULL || s->stage != WIFI_STAGE_READY) return 0;
	s->nowMs = nowMs;
	const int r = ar6014WmiPoll(s->chip, 0, stationWmiEvent, s, stationEth, s);
	wifiNetTick(&s->net, nowMs);
	return r;
}

bool wifiStationUdpSend(WifiStation *const s, const uint32_t dstIp, const uint16_t dstPort,
                        const void *const data, const uint32_t len, const uint32_t nowMs)
{
	if(s == NULL || s->stage != WIFI_STAGE_READY) return false;
	return wifiNetUdpSend(&s->net, dstIp, dstPort, data, len, nowMs);
}

bool wifiStationUdpBroadcast(WifiStation *const s, const uint16_t dstPort, const void *const data,
                             const uint32_t len)
{
	if(s == NULL || s->stage != WIFI_STAGE_READY) return false;
	return wifiNetUdpBroadcast(&s->net, dstPort, data, len);
}

bool wifiStationReady(const WifiStation *const s)
{
	return s != NULL && s->stage == WIFI_STAGE_READY;
}

uint32_t wifiStationIp(const WifiStation *const s)
{
	return s != NULL ? wifiNetIp(&s->net) : 0;
}
