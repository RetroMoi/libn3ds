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
#include "arm11/drivers/wifi/ar6014.h"

#define WMI_TX_MAX      128u
#define ETH_TX_MAX      1590u // 24-byte wire overhead + payload <= 1600
#define ETH_RX_MAX      1620u

static uint8_t s_wmiTx[WMI_TX_MAX];
static uint8_t s_dataTx[ETH_RX_MAX];
static uint8_t s_ethRx[ETH_RX_MAX];

static void putLe16(uint8_t *const p, const uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

bool ar6014WmiSend(Ar6014 *const c, const uint16_t cmdId, const void *const payload,
                   const uint32_t len)
{
	if(c == NULL || c->wmiEp == 0 || c->fwAsserted) return false;
	if(len > WMI_TX_MAX - 2u || (len != 0 && payload == NULL)) return false;
	if(c->htcCredit == 0) return false;

	putLe16(s_wmiTx, cmdId);
	if(len != 0) memmove(s_wmiTx + 2, payload, len);
	const uint8_t flags = c->htcCredit <= 2u ? AR6014_HTC_FLAGS_NEED_CREDITS : 0u;
	if(!ar6014HtcSend(c, c->wmiEp, flags, s_wmiTx, 2u + len))
		return false;
	c->htcCredit--;
	return true;
}

static bool isDataEndpoint(const Ar6014 *const c, const uint8_t ep)
{
	for(unsigned i = 0; i < 4; i++)
		if(c->svcStatus[i] == 0 && c->svcEp[i] == ep && ep != 0)
			return true;
	return false;
}

int ar6014HtcDispatch(Ar6014 *const c, const Ar6014WmiEventFn evFn, void *const evCtx,
                      const Ar6014EthernetFn ethFn, void *const ethCtx)
{
	const uint8_t *const p = c->htcRxBuf + AR6014_HTC_HDR_LEN;
	const uint32_t len = c->htcRxLen;

	if(c->htcRxEp == c->wmiEp && c->wmiEp != 0)
	{
		if(len >= 2 && evFn != NULL) evFn(evCtx, p, len);
		return 1;
	}
	if(!isDataEndpoint(c, c->htcRxEp)) return 1; // other endpoint: ignore
	if(len < 4) return 1;

	// NWM data prefix: [RSSI, info]; bits 7:6 of info = frame type.
	const uint8_t info = p[1];
	const uint32_t type = (info >> 6) & 3u;
	if(type == 2u)
	{
		// Large WMI event carried on a data endpoint (event id range WMI).
		if(len >= 4u)
		{
			const uint16_t id = (uint16_t)(p[2] | ((uint16_t)p[3] << 8));
			if(id >= 0x1001u && id < 0x1040u && evFn != NULL)
				evFn(evCtx, p + 2, len - 2u);
		}
		return 1;
	}
	if(type != 0u) return 1;

	// Type 0: network frame. NWM sends it either as 802.3 + LLC/SNAP
	// (length field < 0x600: dst6, src6, len16, AA AA 03 00 00 00, type2,
	// payload) or already as Ethernet II (type >= 0x600). Convert both to
	// Ethernet II for the station stack.
	const uint8_t *const f = p + 2;
	const uint32_t flen = len - 2u;
	if(flen < 14u) return 1;
	const uint16_t lenOrType = (uint16_t)(((uint16_t)f[12] << 8) | f[13]);
	uint32_t ethLen;
	if(lenOrType < 0x600u)
	{
		if(flen < 22u || f[14] != 0xAAu || f[15] != 0xAAu || f[16] != 0x03u ||
		   f[17] != 0u || f[18] != 0u || f[19] != 0u)
			return 1;
		const uint32_t payLen = flen - 22u;
		if(payLen > ETH_RX_MAX - 14u) return 1;
		memcpy(s_ethRx, f, 12);
		memcpy(s_ethRx + 12, f + 20, 2); // SNAP ethertype
		memcpy(s_ethRx + 14, f + 22, payLen);
		ethLen = 14u + payLen;
	}
	else
	{
		if(flen > ETH_RX_MAX) return 1;
		memcpy(s_ethRx, f, flen);
		ethLen = flen;
	}
	if(ethFn != NULL) ethFn(ethCtx, s_ethRx, ethLen);
	return 1;
}

int ar6014WmiPoll(Ar6014 *const c, const uint32_t timeoutMs, const Ar6014WmiEventFn evFn,
                  void *const evCtx, const Ar6014EthernetFn ethFn, void *const ethCtx)
{
	const int len = ar6014HtcRecv(c, timeoutMs);
	if(len < 0) return 0;
	return ar6014HtcDispatch(c, evFn, evCtx, ethFn, ethCtx);
}

bool ar6014DataSend(Ar6014 *const c, const uint8_t *const ethFrame, const uint32_t len)
{
	if(c == NULL || ethFrame == NULL || len < 14u || len > ETH_TX_MAX || c->fwAsserted)
		return false;
	if(c->htcCredit == 0) return false;

	uint8_t ep = 0;
	for(unsigned i = 0; i < 4; i++)
		if(c->svcStatus[i] == 0 && c->svcEp[i] != 0)
		{
			ep = c->svcEp[i];
			break;
		}
	if(ep == 0) return false;

	// NWM prefix (00 00) + 802.3 header with length + LLC/SNAP + payload.
	const uint32_t payLen = len - 14u;
	static const uint8_t llc[6] = {0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00};
	const uint16_t lenField = (uint16_t)(8u + payLen);
	s_dataTx[0] = 0; // RSSI (unused on TX)
	s_dataTx[1] = 0; // info: 802.3 data, priority 0
	memcpy(s_dataTx + 2, ethFrame, 12);
	s_dataTx[14] = (uint8_t)(lenField >> 8);
	s_dataTx[15] = (uint8_t)lenField;
	memcpy(s_dataTx + 16, llc, sizeof(llc));
	memcpy(s_dataTx + 22, ethFrame + 12, 2); // ethertype
	memcpy(s_dataTx + 24, ethFrame + 14, payLen);
	const uint32_t total = 24u + payLen;
	const uint8_t flags = c->htcCredit <= 2u ? AR6014_HTC_FLAGS_NEED_CREDITS : 0u;
	if(!ar6014HtcSend(c, ep, flags, s_dataTx, total))
		return false;
	c->htcCredit--;
	return true;
}
