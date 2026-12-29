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

// BMI command ids (ath6kl bmi.h) and mailbox geometry.
#define BMI_DONE               1u
#define BMI_WRITE_MEMORY       3u
#define BMI_EXECUTE            4u
#define BMI_READ_SOC_REGISTER  6u
#define BMI_WRITE_SOC_REGISTER 7u
#define BMI_GET_TARGET_INFO    8u
#define BMI_LZ_STREAM_START    13u
#define BMI_LZ_DATA            14u

#define BMI_POLL_MS            3000u

static void putLe32(uint8_t *const p, const uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static uint32_t getLe32(const uint8_t *const p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}

void ar6014Init(Ar6014 *const c, const WifiBus *const bus, void *const busCtx)
{
	memset(c, 0, sizeof(*c));
	c->bus = bus;
	c->busCtx = busCtx;
}

bool ar6014SetFirmware(Ar6014 *const c, const uint8_t *const stubData,
                       const uint32_t stubDataLen, const uint8_t *const stubCode,
                       const uint32_t stubCodeLen, const uint8_t *const database,
                       const uint32_t databaseLen, const uint8_t *const mainImage,
                       const uint32_t mainImageLen)
{
	if(c == NULL || stubData == NULL || stubCode == NULL || database == NULL ||
	   mainImage == NULL || stubDataLen == 0 || stubCodeLen == 0 ||
	   databaseLen == 0 || mainImageLen == 0)
		return false;
	c->stubData = stubData;
	c->stubDataLen = stubDataLen;
	c->stubCode = stubCode;
	c->stubCodeLen = stubCodeLen;
	c->database = database;
	c->databaseLen = databaseLen;
	c->mainImage = mainImage;
	c->mainImageLen = mainImageLen;
	return true;
}

static bool busOk(Ar6014 *const c, const bool ok)
{
	if(!ok) c->busErrors++;
	return ok;
}

bool ar6014Read8(Ar6014 *const c, const uint8_t func, const uint32_t addr, uint8_t *const out)
{
	uint8_t v = 0;
	const bool ok = c->bus->cmd52_read(c->busCtx, func, addr, &v);
	if(ok && out != NULL) *out = v;
	return busOk(c, ok);
}

bool ar6014Write8(Ar6014 *const c, const uint8_t func, const uint32_t addr, const uint8_t val)
{
	return busOk(c, c->bus->cmd52_write(c->busCtx, func, addr, val));
}

bool ar6014ReadBlock(Ar6014 *const c, const uint8_t func, const uint32_t addr,
                     void *const buf, const uint32_t len, const uint32_t blkSize)
{
	return busOk(c, c->bus->cmd53_read(c->busCtx, func, addr, buf, len, blkSize));
}

bool ar6014WriteBlock(Ar6014 *const c, const uint8_t func, const uint32_t addr,
                      const void *const buf, const uint32_t len, const uint32_t blkSize)
{
	return busOk(c, c->bus->cmd53_write(c->busCtx, func, addr, buf, len, blkSize));
}

// Diagnostic window: WINDOW_DATA 0x474, WRITE_ADDR 0x478, READ_ADDR 0x47C.
// The low address byte is written last because it starts the access.
static bool diagSetAddr(Ar6014 *const c, const uint32_t reg, const uint32_t addr)
{
	return ar6014Write8(c, 1, reg + 3u, (uint8_t)(addr >> 24)) &&
	       ar6014Write8(c, 1, reg + 2u, (uint8_t)(addr >> 16)) &&
	       ar6014Write8(c, 1, reg + 1u, (uint8_t)(addr >> 8)) &&
	       ar6014Write8(c, 1, reg + 0u, (uint8_t)addr);
}

bool ar6014DiagRead32(Ar6014 *const c, const uint32_t addr, uint32_t *const out)
{
	uint8_t b[4];
	if(!diagSetAddr(c, AR6014_HIF_WINDOW_READ_ADDR, addr)) return false;
	for(unsigned i = 0; i < 4; i++)
		if(!ar6014Read8(c, 1, AR6014_HIF_WINDOW_DATA + i, &b[i])) return false;
	if(out != NULL) *out = getLe32(b);
	return true;
}

bool ar6014DiagWrite32(Ar6014 *const c, const uint32_t addr, const uint32_t val)
{
	uint8_t b[4];
	putLe32(b, val);
	for(unsigned i = 0; i < 4; i++)
		if(!ar6014Write8(c, 1, AR6014_HIF_WINDOW_DATA + i, b[i])) return false;
	return diagSetAddr(c, AR6014_HIF_WINDOW_WRITE_ADDR, addr);
}

// ---------------------------------------------------------------------------
// BMI mailbox helpers
// ---------------------------------------------------------------------------
static bool bmiWaitRx(Ar6014 *const c)
{
	for(unsigned i = 0; i < BMI_POLL_MS; i++)
	{
		uint8_t v = 0;
		if(!ar6014Read8(c, 1, AR6014_HIF_RX_LOOKAHEAD_VALID, &v)) return false;
		if(v & 0x01u) return true;
		wifiBusDelayMs(c->bus, c->busCtx, 1);
	}
	c->lastError = 1; // timeout waiting for BMI reply
	return false;
}

static bool bmiRecvBytes(Ar6014 *const c, uint8_t *const buf, const uint32_t len)
{
	if(!bmiWaitRx(c)) return false;
	for(uint32_t i = 0; i < len; i++)
		if(!ar6014Read8(c, 1, AR6014_HIF_MBOX0 + i, &buf[i])) return false;
	return true;
}

static bool bmiRecvWord(Ar6014 *const c, uint32_t *const out)
{
	uint8_t b[4];
	if(!bmiRecvBytes(c, b, 4)) return false;
	if(out != NULL) *out = getLe32(b);
	return true;
}

static void bmiDrain(Ar6014 *const c)
{
	uint8_t v;
	for(unsigned n = 0; n < 16; n++)
	{
		if(!ar6014Read8(c, 1, AR6014_HIF_RX_LOOKAHEAD_VALID, &v)) return;
		if(!(v & 0x01u)) return;
		for(unsigned i = 0; i < 4; i++)
			if(!ar6014Read8(c, 1, AR6014_HIF_MBOX0 + i, &v)) return;
	}
}

// Reading COUNT_DEC consumes a credit when it is non-zero; a single byte read
// is one access (a wider read would consume/lose credits).
static bool bmiWaitCredit(Ar6014 *const c)
{
	unsigned bad = 0;
	for(unsigned i = 0; i < BMI_POLL_MS; i++)
	{
		uint8_t v = 0;
		if(ar6014Read8(c, 1, AR6014_HIF_COUNT_DEC, &v))
		{
			bad = 0;
			if(v) return true;
		}
		else if(++bad > 8)
			return false;
		wifiBusDelayMs(c->bus, c->busCtx, 1);
	}
	c->lastError = 2; // BMI credit timeout
	return false;
}

static bool bmiSend(Ar6014 *const c, const uint8_t *const buf, const uint32_t len)
{
	if(len == 0 || len > AR6014_BMI_FIFO || (len & 3u) != 0)
	{
		c->lastError = 3;
		return false;
	}
	if(!bmiWaitCredit(c)) return false;
	// Commands are end-aligned in mailbox 0 (a write ending at 0xFFF marks
	// end of message). Copying to a local aligned buffer also avoids any
	// unaligned access from the caller's stack.
	uint8_t tmp[AR6014_BMI_FIFO];
	memcpy(tmp, buf, len);
	if(!ar6014WriteBlock(c, 1, AR6014_HIF_MBOX_END - len, tmp, len, 0))
	{
		c->lastError = 4;
		return false;
	}
	c->bmiSends++;
	return true;
}

static bool bmiWriteWord(Ar6014 *const c, const uint32_t addr, const uint32_t val);
static bool bmiWriteMem(Ar6014 *const c, const uint32_t addr, const uint8_t *const data,
                        const uint32_t len);
static bool bmiExecute(Ar6014 *const c, const uint32_t addr, const uint32_t param);
static bool bmiLzStart(Ar6014 *const c, const uint32_t addr);
static bool bmiLzData(Ar6014 *const c, const uint8_t *const data, const uint32_t len);
static bool bmiFastDownload(Ar6014 *const c, const uint32_t addr, const uint8_t *const data,
                            const uint32_t len);

bool ar6014BmiGetTargetInfo(Ar6014 *const c)
{
	uint8_t cmd[4];
	putLe32(cmd, BMI_GET_TARGET_INFO);
	if(!bmiSend(c, cmd, sizeof(cmd))) return false;
	uint32_t v0 = 0;
	if(!bmiRecvWord(c, &v0)) return false;
	uint32_t ver = 0, type = 0;
	if(v0 == 0xFFFFFFFFu)
	{
		uint32_t bc = 0;
		if(!bmiRecvWord(c, &bc)) return false;
		uint8_t info[32];
		if(bc < 12u) bc = 12u;
		if(bc > 4u + sizeof(info)) bc = 4u + sizeof(info);
		memset(info, 0, sizeof(info));
		if(!bmiRecvBytes(c, info, bc - 4u)) return false;
		ver = getLe32(info);
		type = getLe32(info + 4);
	}
	else
	{
		ver = v0;
		if(!bmiRecvWord(c, &type)) return false;
	}
	bmiDrain(c);
	c->bmiVersion = ver;
	c->bmiType = type;
	return true;
}

static bool bmiWriteWord(Ar6014 *const c, const uint32_t addr, const uint32_t val)
{
	uint8_t cmd[16];
	putLe32(cmd + 0, BMI_WRITE_MEMORY);
	putLe32(cmd + 4, addr);
	putLe32(cmd + 8, 4u);
	putLe32(cmd + 12, val);
	return bmiSend(c, cmd, sizeof(cmd));
}

static bool bmiWriteMem(Ar6014 *const c, const uint32_t addr, const uint8_t *const data,
                        const uint32_t len)
{
	const uint32_t maxData = (AR6014_BMI_FIFO - 12u) & ~3u; // 116
	uint32_t off = 0;
	while(off < len)
	{
		uint32_t chunk = len - off;
		if(chunk > maxData) chunk = maxData;
		const uint32_t txLen = (chunk + 3u) & ~3u;
		uint8_t cmd[12 + 116];
		putLe32(cmd + 0, BMI_WRITE_MEMORY);
		putLe32(cmd + 4, addr + off);
		putLe32(cmd + 8, txLen);
		for(uint32_t i = 0; i < txLen; i++)
			cmd[12 + i] = (off + i < len) ? data[off + i] : 0u;
		if(!bmiSend(c, cmd, 12u + txLen)) return false;
		off += chunk;
	}
	return true;
}

static bool bmiExecute(Ar6014 *const c, const uint32_t addr, const uint32_t param)
{
	uint8_t cmd[12];
	putLe32(cmd + 0, BMI_EXECUTE);
	putLe32(cmd + 4, addr);
	putLe32(cmd + 8, param);
	if(!bmiSend(c, cmd, sizeof(cmd))) return false;
	uint32_t ret = 0;
	if(!bmiRecvWord(c, &ret)) return false;
	bmiDrain(c);
	return true;
}

static bool bmiLzStart(Ar6014 *const c, const uint32_t addr)
{
	uint8_t cmd[8];
	putLe32(cmd + 0, BMI_LZ_STREAM_START);
	putLe32(cmd + 4, addr);
	return bmiSend(c, cmd, sizeof(cmd));
}

static bool bmiLzData(Ar6014 *const c, const uint8_t *const data, const uint32_t len)
{
	const uint32_t maxData = (AR6014_BMI_FIFO - 8u) & ~3u; // 120
	uint32_t off = 0;
	while(off < len)
	{
		uint32_t chunk = len - off;
		if(chunk > maxData) chunk = maxData;
		uint8_t cmd[8 + 120];
		putLe32(cmd + 0, BMI_LZ_DATA);
		putLe32(cmd + 4, chunk);
		memcpy(cmd + 8, data + off, chunk);
		if(!bmiSend(c, cmd, 8u + chunk)) return false;
		off += chunk;
	}
	return true;
}

static bool bmiFastDownload(Ar6014 *const c, const uint32_t addr, const uint8_t *const data,
                            const uint32_t len)
{
	const uint32_t aligned = len & ~3u;
	const uint32_t rem = len & 3u;
	if(!bmiLzStart(c, addr)) return false;
	if(aligned && !bmiLzData(c, data, aligned)) return false;
	if(rem)
	{
		uint8_t last[4] = {0, 0, 0, 0};
		for(uint32_t i = 0; i < rem; i++) last[i] = data[aligned + i];
		if(!bmiLzData(c, last, 4u)) return false;
	}
	// A second stream start flushes the target caches.
	return bmiLzStart(c, 0u);
}

bool ar6014BmiBootStub(Ar6014 *const c)
{
	if(c->stubData == NULL || c->stubCode == NULL) return false;
	c->stage = AR6014_STAGE_STUB;
	if(!bmiWriteMem(c, AR6014_PART_STUBDATA_DST, c->stubData, c->stubDataLen)) return false;
	if(!bmiWriteMem(c, AR6014_PART_STUBCODE_DST, c->stubCode, c->stubCodeLen)) return false;
	if(!bmiExecute(c, AR6014_PART_STUBCODE_DST + AR6014_EXEC_MIRROR,
	               AR6014_PART_STUBCODE_DST)) return false;
	wifiBusDelayMs(c->bus, c->busCtx, 100);
	return true;
}

bool ar6014BmiBootMain(Ar6014 *const c)
{
	if(c->mainImage == NULL || c->stubData == NULL || c->database == NULL) return false;
	c->stage = AR6014_STAGE_MAIN;
	if(!bmiFastDownload(c, AR6014_PART_MAIN_DST, c->mainImage, c->mainImageLen)) return false;
	// Preset 0 (verified on hardware): re-write stub_data, register the
	// database BDIFF patch (HI+0x18 = 0x53FE18) and set the finish words.
	if(!bmiWriteMem(c, AR6014_PART_STUBDATA_DST, c->stubData, c->stubDataLen)) return false;
	if(!bmiWriteMem(c, AR6014_PART_DB_DST, c->database, c->databaseLen)) return false;
	if(!bmiWriteWord(c, AR6014_HI_DSET_LIST_HEAD, AR6014_PART_DB_DST)) return false;
	if(!bmiWriteWord(c, AR6014_HI_BASE + 0x6Cu, 0x80u)) return false;
	if(!bmiWriteWord(c, AR6014_HI_BASE + 0x74u, 0x63u)) return false;
	return true;
}

bool ar6014BmiDone(Ar6014 *const c)
{
	uint8_t cmd[4];
	putLe32(cmd, BMI_DONE);
	if(!bmiSend(c, cmd, sizeof(cmd))) return false;
	c->stage = AR6014_STAGE_HTC;
	return true;
}

bool ar6014Boot(Ar6014 *const c)
{
	if(c == NULL || c->bus == NULL || c->mainImage == NULL)
	{
		if(c != NULL) c->lastError = 5;
		return false;
	}
	c->lastError = 0;
	c->busErrors = 0;
	c->stage = AR6014_STAGE_BMI;
	// Give the chip time to be ready for BMI after enumeration (Linux port).
	wifiBusDelayMs(c->bus, c->busCtx, 100);
	if(!ar6014BmiGetTargetInfo(c)) return false;
	if(!ar6014BmiBootStub(c)) return false;
	if(!ar6014BmiBootMain(c)) return false;
	if(!ar6014HtcDisableInterrupts(c)) return false;
	if(!ar6014BmiDone(c)) return false;
	c->stage = AR6014_STAGE_HTC;
	return true;
}
