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

// Polled SDIO host for the AR6014 Wi-Fi chip on TMIO controller 2
// (0x10122000). Register facts from 3dbrew (WIFI_Registers) and the verified
// bare-metal bring-up notes (1-bit bus, 523 kHz identification clock, 16-bit
// FIFO PIO for CMD53; 16-bit FIFO avoids the 32-bit FIFO/DMA path).

#include <string.h>
#include "arm11/drivers/wifi/sdio.h"
#include "arm11/drivers/wifi/sdio_spec.h"
#include "drivers/tmio.h"
#include "arm11/drivers/timer.h"

#define SDIO_CLK_ID     0x20u // 523 kHz identification clock divider
#define SDIO_FIFO_ERR   0x807Fu // status1 error mask (SD bus errors)

static WifiSdioStats g_stats;

static Tmio *wifiRegs(void)
{
	return getTmioRegs(0); // ARM11 controller 2 = Wi-Fi SDIO (0x10122000)
}

static volatile uint16_t *stat0Reg(void)
{
	return (volatile uint16_t*)((uintptr_t)wifiRegs() + 0x1Cu);
}

static volatile uint16_t *stat1Reg(void)
{
	return (volatile uint16_t*)((uintptr_t)wifiRegs() + 0x1Eu);
}

static void clearStatus(void)
{
	*stat0Reg() = 0;
	*stat1Reg() = 0;
}

static void setClock(const uint8_t div)
{
	Tmio *const regs = wifiRegs();
	regs->sd_clk_ctrl = div;               // divider first (clock gated)
	regs->sd_clk_ctrl = (uint16_t)(0x100u | div); // enable clock
	g_stats.clockDiv = div;
}

static void clockFallBackToSlow(void)
{
	if(g_stats.clockDiv != SDIO_CLK_ID)
	{
		setClock(SDIO_CLK_ID);
		TIMER_sleepMs(10);
	}
}

static void controllerInit(void)
{
	Tmio *const regs = wifiRegs();
	regs->sd_fifo32_cnt &= 0xF7FFu;
	regs->sd_fifo32_cnt &= 0xEFFFu;
	regs->sd_fifo32_cnt |= 0x402u;
	regs->dma_ext_mode = (uint16_t)((regs->dma_ext_mode & 0xFFDDu) | 2u);
	regs->dma_ext_mode &= 0xFFDFu;
	regs->sd_blocklen32 = 512u;
	regs->sd_blockcount32 = 1u;
	regs->soft_rst = 0; // assert reset
	regs->soft_rst = 1; // release
	regs->sd_status_mask |= 0x837F031Du;
	regs->ext_cdet_mask |= 0x00DBu;
	regs->ext_cdet_dat3_mask |= 0x00DBu;
	regs->sd_portsel &= (uint16_t)~PORTSEL_MASK;
	regs->sd_clk_ctrl = 0x20u;
	regs->sd_option = 0x40E9u;
	regs->sd_portsel &= (uint16_t)~PORTSEL_MASK;
	regs->sd_blocklen = 512u;
	regs->sd_stop = 0;
	// Port 0, 523 kHz identification clock, 1-bit bus.
	regs->sd_option |= OPTION_BUS_WIDTH1;
	setClock(SDIO_CLK_ID);
}

static bool waitCmdIdle(void)
{
	for(unsigned i = 0; i < 5000; i++)
	{
		if(!(wifiRegs()->sd_status & STATUS_CMD_BUSY)) return true;
		TIMER_sleepUs(10);
	}
	g_stats.cmdTimeouts++;
	return false;
}

// Non-data command (CMD0/3/5/7/52). Waits for the response end and returns
// resp[0]; checks controller error bits.
static bool command(const uint16_t cmd, const uint32_t arg, uint32_t *const respOut)
{
	Tmio *const regs = wifiRegs();
	if(!waitCmdIdle()) return false;
	clearStatus();
	regs->sd_stop = 0;
	regs->sd_arg = arg;
	regs->sd_cmd = cmd;

	bool done = false;
	for(unsigned i = 0; i < 25000; i++)
	{
		const uint32_t st = regs->sd_status;
		if(st & STATUS_MASK_ERR)
		{
			g_stats.cmdErrors++;
			clearStatus();
			clockFallBackToSlow();
			return false;
		}
		if(st & STATUS_RESP_END) { done = true; break; }
		TIMER_sleepUs(10);
	}
	if(!done)
	{
		g_stats.cmdTimeouts++;
		clockFallBackToSlow();
		return false;
	}
	if(respOut != NULL) *respOut = regs->sd_resp[0];
	clearStatus();
	return true;
}

static bool commandR5(const uint16_t cmd, const uint32_t arg, uint32_t *const respOut)
{
	uint32_t resp = 0;
	if(!command(cmd, arg, &resp)) return false;
	if(resp & (SDIO_R5_ERROR | SDIO_R5_FUNCTION_NUMBER | SDIO_R5_OUT_OF_RANGE))
	{
		g_stats.cmdErrors++;
		return false;
	}
	if(respOut != NULL) *respOut = resp;
	return true;
}

static bool cmd52Read(const uint8_t func, const uint32_t addr, uint8_t *const out)
{
	g_stats.cmd52Count++;
	const uint32_t arg = ((uint32_t)func << 28) | ((addr & 0x1FFFFu) << 9);
	uint32_t resp = 0;
	if(!commandR5(SDIO_IO_RW_DIRECT, arg, &resp)) return false;
	if(out != NULL) *out = (uint8_t)(resp & 0xFFu);
	return true;
}

static bool cmd52Write(const uint8_t func, const uint32_t addr, const uint8_t val)
{
	g_stats.cmd52Count++;
	const uint32_t arg = (1u << 31) | ((uint32_t)func << 28) |
	                     ((addr & 0x1FFFFu) << 9) | (val & 0xFFu);
	uint32_t resp = 0;
	return commandR5(SDIO_IO_RW_DIRECT, arg, &resp);
}

// CMD53 data transfer through the 16-bit FIFO (DATA16 mode). blkSize == 0 is
// byte mode (len <= 512); otherwise block mode with blkSize-byte blocks.
static bool cmd53(const bool write, const uint8_t func, const uint32_t addr, const bool incr,
                  void *const buf, const uint32_t len, const uint32_t blkSize)
{
	if(buf == NULL || len == 0) return false;
	if(blkSize == 0 && len > 512u) return false;
	g_stats.cmd53Count++;

	Tmio *const regs = wifiRegs();
	if(!waitCmdIdle()) return false;
	clearStatus();

	// DATA16 mode: disable 32-bit FIFO (FIFO32_EN bit and data control bit).
	regs->sd_fifo32_cnt &= (uint16_t)~FIFO32_EN;
	regs->dma_ext_mode &= (uint16_t)~0x0002u;

	const uint32_t bytes = (len + 3u) & ~3u;
	const uint32_t blocks = blkSize ? (len + blkSize - 1u) / blkSize : 0u;
	regs->sd_stop = 0;
	regs->sd_blockcount = (uint16_t)(blocks ? blocks : 1u);
	regs->sd_blocklen = (uint16_t)(blkSize ? blkSize : bytes);
	if(blocks != 0)
	{
		regs->sd_blockcount32 = (uint16_t)blocks;
		regs->sd_blocklen32 = (uint16_t)blkSize;
	}
	const uint32_t count = blocks ? blocks : len;
	uint32_t arg = ((uint32_t)(write ? 1u : 0u) << 31) |
	               ((uint32_t)(func & 7u) << 28) |
	               ((blocks ? 1u : 0u) << 27) |
	               ((uint32_t)(incr ? 1u : 0u) << 26) |
	               ((addr & 0x1FFFFu) << 9) | (count & 0x1FFu);
	uint16_t cmd = (uint16_t)(53u | CMD_RESP_R5 | CMD_DATA_EN | CMD_SEC_SDIO |
	                          (write ? CMD_DATA_W : CMD_DATA_R));
	if(blocks > 1u) cmd |= CMD_MULTI_DATA;
	regs->sd_arg = arg;
	regs->sd_cmd = cmd;

	uint8_t *const data = (uint8_t*)buf;
	const uint32_t halfTotal = bytes / 2u;
	const uint32_t halfPerBlock = (blocks ? blkSize : bytes) / 2u;
	uint32_t halfDone = 0;
	bool dataDone = false;

	for(unsigned iter = 0; iter < 200000; iter++)
	{
		const uint32_t st = regs->sd_status;
		const uint16_t s0 = (uint16_t)st;
		const uint16_t s1 = (uint16_t)(st >> 16);
		if(s1 & SDIO_FIFO_ERR)
		{
			g_stats.dataErrors++;
			controllerInit();
			return false;
		}
		if(!write && (s1 & 0x0100u) && halfDone < halfTotal) // RXRDY
		{
			*stat1Reg() = 0; // acknowledge RXRDY
			uint32_t n = halfPerBlock;
			if(n > halfTotal - halfDone) n = halfTotal - halfDone;
			for(uint32_t i = 0; i < n; i++)
			{
				const uint16_t v = regs->sd_fifo;
				data[halfDone * 2u] = (uint8_t)v;
				data[halfDone * 2u + 1u] = (uint8_t)(v >> 8);
				halfDone++;
			}
			if(halfDone >= halfTotal) dataDone = true;
		}
		else if(write && (s1 & 0x0200u) && halfDone < halfTotal) // TXRQ
		{
			*stat1Reg() = 0; // acknowledge TXRQ
			uint32_t n = halfPerBlock;
			if(n > halfTotal - halfDone) n = halfTotal - halfDone;
			for(uint32_t i = 0; i < n; i++)
			{
				const uint16_t v = (uint16_t)(data[halfDone * 2u] |
				                              ((uint16_t)data[halfDone * 2u + 1u] << 8));
				regs->sd_fifo = v;
				halfDone++;
			}
			if(halfDone >= halfTotal) dataDone = true;
		}
		if(!(s1 & 0x4000u) && dataDone && (s0 & 0x0004u)) // !CMDBUSY && DATA_END
		{
			clearStatus();
			return true;
		}
		if((iter & 0x3Fu) == 0u) TIMER_sleepUs(1);
	}
	g_stats.dataTimeouts++;
	controllerInit();
	return false;
}

static bool cmd53Read(const uint8_t func, const uint32_t addr, void *const buf,
                      const uint32_t len, const uint32_t blkSize)
{
	return cmd53(false, func, addr, true, buf, len, blkSize);
}

static bool cmd53Write(const uint8_t func, const uint32_t addr, const void *const buf,
                       const uint32_t len, const uint32_t blkSize)
{
	return cmd53(true, func, addr, true, (void*)buf, len, blkSize);
}

static void busDelayMs(void *const ctx, const uint32_t ms)
{
	(void)ctx;
	TIMER_sleepMs(ms);
}

static uint32_t g_fakeNowMs;

static uint32_t busNowMs(void *const ctx)
{
	(void)ctx;
	return ++g_fakeNowMs;
}

static bool busSlowClock(void *const ctx)
{
	(void)ctx;
	return g_stats.clockDiv == SDIO_CLK_ID;
}

static const WifiBus g_sdioBus =
{
	.ctx = NULL,
	.cmd52_read = NULL, // replaced at init below (need wrappers with ctx ignored)
	.cmd52_write = NULL,
	.cmd53_read = NULL,
	.cmd53_write = NULL,
	.delayMs = busDelayMs,
	.nowMs = busNowMs,
	.slowClock = busSlowClock,
};

static bool busCmd52Read(void *const ctx, const uint8_t func, const uint32_t addr, uint8_t *const out)
{
	(void)ctx;
	return cmd52Read(func, addr, out);
}
static bool busCmd52Write(void *const ctx, const uint8_t func, const uint32_t addr, const uint8_t val)
{
	(void)ctx;
	return cmd52Write(func, addr, val);
}
static bool busCmd53Read(void *const ctx, const uint8_t func, const uint32_t addr,
                         void *const buf, const uint32_t len, const uint32_t blkSize)
{
	(void)ctx;
	return cmd53Read(func, addr, buf, len, blkSize);
}
static bool busCmd53Write(void *const ctx, const uint8_t func, const uint32_t addr,
                          const void *const buf, const uint32_t len, const uint32_t blkSize)
{
	(void)ctx;
	return cmd53Write(func, addr, buf, len, blkSize);
}

static WifiBus g_bus;

const WifiBus *wifiSdioBus(void)
{
	return &g_bus;
}

uint8_t wifiSdioReadCccr(const uint8_t addr)
{
	uint8_t v = 0;
	cmd52Read(0, addr, &v);
	return v;
}

bool wifiSdioWriteCccr(const uint8_t addr, const uint8_t val)
{
	return cmd52Write(0, addr, val);
}

void wifiSdioGetStats(WifiSdioStats *const out)
{
	if(out != NULL) *out = g_stats;
}

static bool readCccrSig(uint8_t out[5])
{
	static const uint16_t regs[5] = {0x00u, 0x07u, 0x08u, 0x110u, 0x111u};
	for(unsigned i = 0; i < 5; i++)
		if(!cmd52Read(0, regs[i], &out[i])) return false;
	return true;
}

bool wifiSdioFastClock(void)
{
	uint8_t ref[5];
	if(!readCccrSig(ref)) return false;
	static const uint8_t divs[4] = {0x01u, 0x02u, 0x04u, 0x08u};
	for(unsigned i = 0; i < 4; i++)
	{
		setClock(divs[i]);
		TIMER_sleepMs(10); // Let the new clock settle as Linux tmio does.
		uint8_t sig[5];
		if(readCccrSig(sig) && memcmp(sig, ref, 5) == 0)
			return true;
	}
	setClock(SDIO_CLK_ID);
	TIMER_sleepMs(10);
	return false;
}

bool wifiSdioInit(void)
{
	memset(&g_stats, 0, sizeof(g_stats));
	controllerInit();
	TIMER_sleepMs(10); // >= 74 SD clocks before CMD5

	// CMD5 (IO_SEND_OP_COND): query OCR, then wait for the ready bit.
	uint32_t resp = 0;
	if(!command(SDIO_IO_SEND_OP_COND, 0, &resp)) return false;
	uint32_t ocr = resp & 0x00FFFFFFu;
	if(ocr == 0) ocr = 0x00FF8000u;
	bool ready = false;
	for(unsigned i = 0; i < 100; i++)
	{
		if(!command(SDIO_IO_SEND_OP_COND, ocr, &resp)) return false;
		if(resp & SDIO_READY) { ready = true; break; }
		TIMER_sleepMs(10);
	}
	if(!ready) return false;

	// CMD3 -> RCA, CMD7 select.
	if(!command(SDIO_SEND_RELATIVE_ADDR, 0, &resp)) return false;
	const uint32_t rca = resp & 0xFFFF0000u;
	if(!command(SDIO_SELECT_CARD, rca, &resp)) return false;

	// Enable I/O function 1 (CCCR 0x02 IOE bit 1), wait IOR bit 1 (0x03).
	uint8_t v = 0;
	if(!cmd52Read(0, 0x02, &v)) return false;
	if(!cmd52Write(0, 0x02, (uint8_t)(v | 0x02u))) return false;
	ready = false;
	for(unsigned i = 0; i < 50; i++)
	{
		if(!cmd52Read(0, 0x03, &v)) return false;
		if(v & 0x02u) { ready = true; break; }
		TIMER_sleepMs(10);
	}
	if(!ready) return false;

	// Function 1 block size = 128 (FBR 0x110/0x111), interrupt enable (CCCR 0x04).
	if(!cmd52Write(0, 0x110, 128u & 0xFFu)) return false;
	if(!cmd52Write(0, 0x111, (128u >> 8) & 0xFFu)) return false;
	if(!cmd52Write(0, 0x04, 0x03u)) return false;

	g_bus = g_sdioBus;
	g_bus.ctx = NULL;
	g_bus.cmd52_read = busCmd52Read;
	g_bus.cmd52_write = busCmd52Write;
	g_bus.cmd53_read = busCmd53Read;
	g_bus.cmd53_write = busCmd53Write;
	g_bus.delayMs = busDelayMs;
	g_bus.nowMs = busNowMs;
	g_bus.slowClock = busSlowClock;
	return true;
}

void wifiSdioShutdown(void)
{
	Tmio *const regs = wifiRegs();
	regs->sd_clk_ctrl = 0;      // clock off
	regs->sdio_mode = 0;
	regs->sd_status_mask = STATUS_MASK_ALL;
	regs->sdio_status_mask = SDIO_STATUS_MASK_ALL;
}
