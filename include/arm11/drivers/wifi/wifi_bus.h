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

// Minimal SDIO host bus abstraction for the AR6014 Wi-Fi driver. Hardware uses
// the 3DS Wi-Fi SDIO controller (TMIO controller 2, 0x10122000); host tests
// plug a simulated chip behind the same interface.
//
// cmd53_* transfers: `blkSize == 0` selects byte mode (`len` bytes, max 512),
// otherwise block mode with `blkSize`-byte blocks (len multiple of blkSize).
// Both buffers passed to cmd53 must be 4-byte aligned.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct WifiBus
{
	void *ctx;
	bool (*cmd52_read)(void *ctx, uint8_t func, uint32_t addr, uint8_t *out);
	bool (*cmd52_write)(void *ctx, uint8_t func, uint32_t addr, uint8_t val);
	bool (*cmd53_read)(void *ctx, uint8_t func, uint32_t addr, void *buf, uint32_t len, uint32_t blkSize);
	bool (*cmd53_write)(void *ctx, uint8_t func, uint32_t addr, const void *buf, uint32_t len, uint32_t blkSize);
	void (*delayMs)(void *ctx, uint32_t ms);
	uint32_t (*nowMs)(void *ctx);
	// Optional: true while the host bus runs at the 523 kHz identification
	// clock. HTC frame reads then use byte CMD52 accesses (the slow-clock
	// path verified during boot/join) instead of CMD53 block reads.
	bool (*slowClock)(void *ctx);
} WifiBus;

static inline bool wifiBusRead8(const WifiBus *const b, const uint8_t func,
                                const uint32_t addr, uint8_t *const out)
{
	return b->cmd52_read(b->ctx, func, addr, out);
}

static inline bool wifiBusWrite8(const WifiBus *const b, const uint8_t func,
                                 const uint32_t addr, const uint8_t val)
{
	return b->cmd52_write(b->ctx, func, addr, val);
}

static inline void wifiBusDelayMs(const WifiBus *const b, void *const ctx, const uint32_t ms)
{
	if(b->delayMs != NULL && ms != 0) b->delayMs(ctx, ms);
}

#ifdef __cplusplus
}
#endif
