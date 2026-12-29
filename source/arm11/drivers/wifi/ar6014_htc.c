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

static uint8_t s_htcTxFrame[AR6014_HTC_FRAME_MAX]; // core1 single-threaded scratch

static uint32_t htcPad(const uint32_t n)
{
	return (n + (AR6014_HTC_BLOCK - 1u)) & ~(AR6014_HTC_BLOCK - 1u);
}

static uint16_t getLe16(const uint8_t *const p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t getLe32(const uint8_t *const p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

static void putLe16(uint8_t *const p, const uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

bool ar6014HtcDisableInterrupts(Ar6014 *const c)
{
	for(unsigned i = 0; i < 4; i++)
		if(!ar6014Write8(c, 1, AR6014_HIF_INT_STATUS_ENABLE + i, 0))
			return false;
	return true;
}

// Reads 0x400..0x40B in one pass (as ath6kl does). COUNTER_INT_STATUS bit 0
// (0x403) is the target's debug/assert interrupt: once set, the firmware has
// stopped answering and waits must end.
static bool htcPending(Ar6014 *const c, uint32_t *const lookahead)
{
	uint8_t r[12];
	for(unsigned i = 0; i < sizeof(r); i++)
		if(!ar6014Read8(c, 1, AR6014_HIF_HOST_INT_STATUS + i, &r[i]))
			return false;
	if(r[3] & 0x01u) c->fwAsserted = 1;
	if(lookahead != NULL) *lookahead = getLe32(&r[8]);
	return (r[0] & 0x01u) && (r[5] & 0x01u);
}

bool ar6014HtcSend(Ar6014 *const c, const uint8_t ep, const uint8_t flags,
                   const void *const payload, const uint32_t len)
{
	if(c == NULL || len > AR6014_HTC_FRAME_MAX - AR6014_HTC_HDR_LEN ||
	   (len != 0 && payload == NULL))
	{
		if(c != NULL) c->lastError = 10;
		return false;
	}
	const uint32_t total = AR6014_HTC_HDR_LEN + len;
	const uint32_t padded = htcPad(total);
	if(padded > AR6014_HTC_FRAME_MAX) return false;

	uint8_t *const frame = s_htcTxFrame;
	memset(frame, 0, padded);
	frame[0] = ep;
	frame[1] = flags;
	putLe16(&frame[2], (uint16_t)len);
	if(len != 0) memmove(&frame[AR6014_HTC_HDR_LEN], payload, len);

	bool ok = false;
	const uint32_t addrBase = AR6014_HIF_MBOX_END - padded;
	switch(c->htcStyle)
	{
		case AR6014_HTC_STYLE_BLOCK:
			ok = ar6014WriteBlock(c, 1, addrBase, frame, padded, AR6014_HTC_BLOCK);
			break;
		case AR6014_HTC_STYLE_CMD52:
			ok = true;
			for(uint32_t i = 0; i < padded && ok; i++)
				ok = ar6014Write8(c, 1, addrBase + i, frame[i]);
			break;
		case AR6014_HTC_STYLE_BYTE:
		default:
			ok = true;
			for(uint32_t off = 0; off < padded && ok; off += AR6014_HTC_BYTE_MAX)
			{
				uint32_t n = padded - off;
				if(n > AR6014_HTC_BYTE_MAX) n = AR6014_HTC_BYTE_MAX;
				ok = ar6014WriteBlock(c, 1, addrBase + off, frame + off, n, 0);
			}
			break;
	}
	if(!ok) c->lastError = 11;
	else c->htcTxFrames++;
	return ok;
}

// Trailer records (id, len, data). A credit record returns credits named by
// (endpoint, credits) pairs; endpoint 0 control messages do not use the pool.
static void htcParseTrailer(Ar6014 *const c, const uint8_t *const t, const uint32_t n)
{
	uint32_t i = 0;
	while(i + 2u <= n)
	{
		const uint32_t id = t[i];
		const uint32_t rl = t[i + 1u];
		if(i + 2u + rl > n) break;
		if(id == AR6014_HTC_REC_CREDIT)
		{
			for(uint32_t k = 0; k + 2u <= rl; k += 2u)
			{
				const uint32_t ep = t[i + 2u + k];
				const uint32_t credits = t[i + 3u + k];
				if(ep != AR6014_HTC_EP0 && c->wmiEp != 0)
					c->htcCredit += credits;
			}
		}
		i += 2u + rl;
	}
}

static bool htcReadFrame(Ar6014 *const c, const uint32_t look, const uint32_t total)
{
	if(c->bus->slowClock != NULL && c->bus->slowClock(c->busCtx))
	{
		// 523 kHz identification clock: byte CMD52 reads avoid the slow-clock
		// CMD53 data path during boot and association.
		for(uint32_t i = 0; i < total; i++)
			if(!ar6014Read8(c, 1, AR6014_HIF_MBOX0 + i, &c->htcRxBuf[i]))
				return false;
	}
	else
	{
		uint32_t off = 0;
		while(off < total)
		{
			uint32_t n = total - off;
			if(n > AR6014_HTC_BYTE_MAX) n = AR6014_HTC_BYTE_MAX;
			if(!ar6014ReadBlock(c, 1, AR6014_HIF_MBOX0 + off, c->htcRxBuf + off, n, 0))
				return false;
			off += n;
		}
	}
	// The first header word must match the lookahead that announced it.
	return getLe32(c->htcRxBuf) == look;
}

int ar6014HtcRecv(Ar6014 *const c, const uint32_t timeoutMs)
{
	if(c == NULL || c->bus == NULL) return -1;
	const uint32_t ticks = timeoutMs / AR6014_HTC_TICK_MS + 1u;
	uint32_t look = 0;
	bool have = false;
	for(unsigned i = 0; i < ticks; i++)
	{
		if(htcPending(c, &look))
		{
			have = true;
			break;
		}
		if(c->fwAsserted) break;
		// Non-blocking poll (timeoutMs < tick): check once, never sleep.
		if(timeoutMs < AR6014_HTC_TICK_MS) break;
		wifiBusDelayMs(c->bus, c->busCtx, AR6014_HTC_TICK_MS);
	}
	if(!have) return -1;

	const uint32_t annLen = (look >> 16) & 0xFFFFu;
	const uint32_t total = htcPad(AR6014_HTC_HDR_LEN + annLen);
	if(total > AR6014_HTC_FRAME_MAX)
	{
		c->lastError = 12;
		return -1;
	}
	if(!htcReadFrame(c, look, total))
	{
		c->lastError = 13;
		return -1;
	}

	uint32_t len = getLe16(&c->htcRxBuf[2]);
	uint32_t payloadOff = AR6014_HTC_HDR_LEN;
	if(len + payloadOff > total) len = total - payloadOff;
	const uint8_t flags = c->htcRxBuf[1];
	const uint32_t trailerLen = c->htcRxBuf[4];
	if((flags & AR6014_HTC_FLAGS_RECV_TRAILER) && trailerLen <= len)
	{
		htcParseTrailer(c, c->htcRxBuf + payloadOff + len - trailerLen, trailerLen);
		len -= trailerLen;
	}
	c->htcRxEp = c->htcRxBuf[0];
	c->htcRxLen = len;
	c->htcRxFrames++;
	return (int)len;
}

bool ar6014HtcConnectService(Ar6014 *const c, const uint16_t serviceId, const uint16_t flags,
                             uint8_t *const statusOut, uint8_t *const epOut,
                             uint32_t *const maxMsgOut)
{
	uint8_t req[8];
	req[0] = (uint8_t)AR6014_HTC_MSG_CONNECT_SERVICE;
	req[1] = 0;
	putLe16(req + 2, serviceId);
	putLe16(req + 4, flags);
	req[6] = 0;
	req[7] = 0;
	if(!ar6014HtcSend(c, AR6014_HTC_EP0, 0, req, sizeof(req)))
		return false;

	unsigned attempts = 0;
	for(unsigned n = 0; n < 8; n++)
	{
		const int len = ar6014HtcRecv(c, 2000);
		if(len < 0) return false;
		attempts++;
		const uint8_t *const p = c->htcRxBuf + AR6014_HTC_HDR_LEN;
		if(c->htcRxEp == AR6014_HTC_EP0 && len >= 8 &&
		   getLe16(p) == AR6014_HTC_MSG_CONNECT_RESPONSE &&
		   getLe16(p + 2) == serviceId)
		{
			const uint8_t status = p[4];
			const uint8_t ep = p[5];
			const uint32_t maxMsg = getLe16(p + 6);
			if(statusOut != NULL) *statusOut = status;
			if(epOut != NULL) *epOut = ep;
			if(maxMsgOut != NULL) *maxMsgOut = maxMsg;
			return status == 0 && ep != 0;
		}
	}
	(void)attempts;
	c->lastError = 14;
	return false;
}

bool ar6014HtcSetupComplete(Ar6014 *const c)
{
	uint8_t req[2] = { (uint8_t)AR6014_HTC_MSG_SETUP_COMPLETE, 0 };
	return ar6014HtcSend(c, AR6014_HTC_EP0, 0, req, sizeof(req));
}

static bool htcConnectServices(Ar6014 *const c)
{
	// Connect WMI control service, trying the supported write styles until
	// the firmware answers (patched type4 firmware answers style BYTE).
	bool controlOk = false;
	for(uint8_t style = 0; style < AR6014_HTC_STYLE_COUNT && !controlOk; style++)
	{
		c->htcStyle = style;
		uint8_t status = 0xFF, ep = 0;
		uint32_t maxMsg = 0;
		if(ar6014HtcConnectService(c, AR6014_WMI_CONTROL_SVC, 0, &status, &ep, &maxMsg) &&
		   ep != 0)
		{
			c->wmiEp = ep;
			c->wmiMaxMsg = maxMsg;
			controlOk = true;
		}
	}
	if(!controlOk) return false;

	// Connect the four WMI data services (best effort; active scans need
	// their endpoints set up). Flags: reduce credit dribble + one half.
	for(unsigned i = 0; i < 4; i++)
	{
		const uint16_t svc = (uint16_t)(AR6014_WMI_DATA_BE_SVC + i);
		uint8_t status = 0xFF, ep = 0;
		uint32_t maxMsg = 0;
		c->svcStatus[i] = 0xFF;
		c->svcEp[i] = 0;
		if(ar6014HtcConnectService(c, svc, 0x0005u, &status, &ep, &maxMsg))
		{
			c->svcStatus[i] = status;
			c->svcEp[i] = ep;
		}
	}
	return true;
}

bool ar6014WmiStart(Ar6014 *const c)
{
	if(c == NULL) return false;
	c->lastError = 0;
	c->fwAsserted = 0;
	c->stage = AR6014_STAGE_HTC;

	// Clear error interrupt bits latched by the BMI phase (write bits back,
	// as the HTC handshakes do) so they do not look like a target assert.
	{
		uint8_t errInt = 0;
		if(ar6014Read8(c, 1, AR6014_HIF_ERROR_INT_STATUS, &errInt) && errInt != 0)
			(void)ar6014Write8(c, 1, AR6014_HIF_ERROR_INT_STATUS, errInt);
	}

	// 1) HTC_READY from the target (endpoint 0): id 1, credit count,
	//    credit size, endpoint count.
	bool ready = false;
	for(unsigned n = 0; n < 8 && !ready; n++)
	{
		const int len = ar6014HtcRecv(c, 2000);
		if(len < 0) break;
		const uint8_t *const p = c->htcRxBuf + AR6014_HTC_HDR_LEN;
		if(c->htcRxEp == AR6014_HTC_EP0 && len >= 6 &&
		   getLe16(p) == AR6014_HTC_MSG_READY)
		{
			c->htcCredits = getLe16(p + 2);
			c->htcCreditSize = getLe16(p + 4);
			ready = true;
		}
	}
	if(!ready)
	{
		c->lastError = 20;
		return false;
	}
	c->stage = AR6014_STAGE_WMI;

	// 2) WMI control + data services, then HTC_SETUP_COMPLETE.
	if(!htcConnectServices(c))
	{
		c->lastError = 21;
		return false;
	}
	if(!ar6014HtcSetupComplete(c))
	{
		c->lastError = 22;
		return false;
	}

	// 3) WMI_READY on the WMI endpoint: bare u16 event id 0x1001, MAC[6],
	//    PHY capability, reserved, firmware version (u32 LE).
	for(unsigned n = 0; n < 8; n++)
	{
		const int len = ar6014HtcRecv(c, 2000);
		if(len < 0) break;
		if(c->htcRxEp != c->wmiEp) continue;
		const uint8_t *const p = c->htcRxBuf + AR6014_HTC_HDR_LEN;
		if(len >= 14 && getLe16(p) == AR6014_WMI_READY_EVENT)
		{
			memcpy(c->mac, p + 2, 6);
			c->fwVersion = getLe32(p + 10);
			c->htcCredit = c->htcCredits;
			c->stage = AR6014_STAGE_READY;
			return true;
		}
	}
	c->lastError = 23;
	return false;
}
