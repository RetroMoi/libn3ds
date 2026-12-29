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

// Hardware SDIO host for the AR6014 on the 3DS Wi-Fi SDIO controller (TMIO
// controller 2, 0x10122000). Polled PIO (no IRQs/DMA), 1-bit bus at the
// 523 kHz identification clock. Exposes a WifiBus for the AR6014 protocol
// engine (ar6014_*.c).

#include <stdbool.h>
#include <stdint.h>
#include "arm11/drivers/wifi/wifi_bus.h"

#ifdef __cplusplus
extern "C" {
#endif

// Resets controller, enumerates the AR6014 (CMD5/CMD3/CMD7), enables I/O
// function 1 and sets its block size to 128 bytes.
bool wifiSdioInit(void);
void wifiSdioShutdown(void);
const WifiBus *wifiSdioBus(void);

// Raw CCCR access (function 0), for diagnostics / bus-width changes.
uint8_t wifiSdioReadCccr(uint8_t addr);
bool wifiSdioWriteCccr(uint8_t addr, uint8_t val);

// Diagnostic counters.
typedef struct
{
	uint32_t cmdTimeouts;
	uint32_t cmdErrors;
	uint32_t dataTimeouts;
	uint32_t dataErrors;
	uint32_t cmd52Count;
	uint32_t cmd53Count;
} WifiSdioStats;

void wifiSdioGetStats(WifiSdioStats *out);

#ifdef __cplusplus
}
#endif
