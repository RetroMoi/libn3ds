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

// AR6014 hardware bring-up (power, reset, SDIO enumeration). Protocol-level
// boot (BMI/HTC/WMI) is driven by ar6014_*.c over the returned WifiBus.

#include <stdbool.h>
#include "arm11/drivers/wifi/wifi_bus.h"

#ifdef __cplusplus
extern "C" {
#endif

bool WIFI_init(void);
void WIFI_deinit(void);
const WifiBus *WIFI_getBus(void);

#ifdef __cplusplus
}
#endif
