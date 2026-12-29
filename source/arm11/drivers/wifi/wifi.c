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

#include "arm11/drivers/wifi/wifi.h"
#include "arm11/drivers/wifi/sdio.h"
#include "arm11/drivers/cfg11.h"
#include "arm11/drivers/gpio.h"
#include "arm11/drivers/mcu.h"
#include "arm11/drivers/timer.h"

static bool g_wifiReady = false;

bool WIFI_init(void)
{
	if(g_wifiReady) return true;

	// Power the Wi-Fi subsystem (CFG11_WIFICNT bit 0). Without it the chip
	// may enumerate but does not complete boot reliably.
	getCfg11Regs()->wifi_power = WIFI_POWER_ON;
	// Select the SDIO (Atheros) interface rather than the legacy DS radio.
	GPIO_write(GPIO_WIFI_IFACE_SEL, 0);

	// Full reset pulse: the chip only (re)enters its boot loader from reset
	// (GPIO_3_12 / GPIO_DATA4 bit 0: 0 = reset, 1 = released).
	GPIO_write(GPIO_3_12, 0);
	TIMER_sleepMs(100);
	GPIO_write(GPIO_3_12, 1);
	TIMER_sleepMs(400);

	if(!wifiSdioInit())
	{
		WIFI_deinit();
		return false;
	}
	MCU_setWifiLedState(1);
	g_wifiReady = true;
	return true;
}

void WIFI_deinit(void)
{
	wifiSdioShutdown();
	MCU_setWifiLedState(0);
	GPIO_write(GPIO_3_12, 0);
	getCfg11Regs()->wifi_power = 0;
	g_wifiReady = false;
}

const WifiBus *WIFI_getBus(void)
{
	return wifiSdioBus();
}
