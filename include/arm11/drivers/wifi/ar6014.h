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

// Atheros AR6014 (3DS Wi-Fi) driver core, split into a hardware-independent
// protocol engine (BMI firmware upload, HTC mailbox/credits, WMI control) on
// top of WifiBus. Hardware glue (SDIO/TMIO, power, reset) lives in
// wifi_sdio.c; the fake-chip host test drives this same code through a
// simulated bus.
//
// Facts derived from GBATEK / 3dbrew and bare-metal AR6014 bring-up notes:
//   - NWM firmware blobs are uploaded every boot: BMI stub -> main (LZ stream
//     to 0x524C00) -> database at 0x53FE18 + HI+0x18 = 0x53FE18 -> BMI_DONE.
//   - HTC frames: 6-byte header (ep, flags, len16) + payload, padded to
//     128-byte SDIO blocks; target frames may carry a credit trailer (flag
//     0x02, trailer length in header byte 4).
//   - NWM firmware WMI messages: bare u16 id + payload (no ath6kl info1).
//   - Main image must be type4 (database BDIFF patch is relocated for it).

#include <stdbool.h>
#include <stdint.h>
#include "arm11/drivers/wifi/wifi_bus.h"

#ifdef __cplusplus
extern "C" {
#endif

// Function-1 HIF register block (byte addresses within SDIO function 1).
#define AR6014_HIF_HOST_INT_STATUS     0x400u
#define AR6014_HIF_CPU_INT_STATUS      0x401u
#define AR6014_HIF_ERROR_INT_STATUS    0x402u
#define AR6014_HIF_COUNTER_INT_STATUS  0x403u
#define AR6014_HIF_MBOX_FRAME          0x404u
#define AR6014_HIF_RX_LOOKAHEAD_VALID  0x405u
#define AR6014_HIF_RX_LOOKAHEAD        0x408u
#define AR6014_HIF_INT_STATUS_ENABLE   0x418u
#define AR6014_HIF_COUNT_DEC           0x450u // byte; each read consumes one credit
#define AR6014_HIF_WINDOW_DATA         0x474u
#define AR6014_HIF_WINDOW_WRITE_ADDR   0x478u
#define AR6014_HIF_WINDOW_READ_ADDR    0x47Cu
#define AR6014_HIF_MBOX0               0x800u
#define AR6014_HIF_MBOX_END            0x1000u

// Target RAM addresses used during boot.
#define AR6014_HI_BASE                 0x00520000u
#define AR6014_HI_DSET_LIST_HEAD       (AR6014_HI_BASE + 0x18u)
#define AR6014_HI_BOARD_DATA_INIT      (AR6014_HI_BASE + 0x58u)
#define AR6014_PART_MAIN_DST           0x00524C00u
#define AR6014_PART_STUBDATA_DST       0x00524C00u
#define AR6014_PART_STUBCODE_DST       0x00527000u
#define AR6014_PART_DB_DST             0x0053FE18u
#define AR6014_EXEC_MIRROR             0x00400000u

// Hardware protocol limits.
#define AR6014_HTC_BLOCK               128u
#define AR6014_HTC_BYTE_MAX            512u
#define AR6014_HTC_HDR_LEN             6u
#define AR6014_HTC_FRAME_MAX           1664u
#define AR6014_BMI_FIFO                128u
#define AR6014_HTC_TICK_MS             10u

// HTC message / flag constants.
#define AR6014_HTC_EP0                 0u
#define AR6014_HTC_FLAGS_RECV_TRAILER  0x02u
#define AR6014_HTC_FLAGS_NEED_CREDITS  0x01u
#define AR6014_HTC_REC_CREDIT          1u
#define AR6014_HTC_MSG_READY           1u
#define AR6014_HTC_MSG_CONNECT_SERVICE 2u
#define AR6014_HTC_MSG_CONNECT_RESPONSE 3u
#define AR6014_HTC_MSG_SETUP_COMPLETE  4u

// WMI services / event ids.
#define AR6014_WMI_CONTROL_SVC         0x0100u
#define AR6014_WMI_DATA_BE_SVC         0x0101u
#define AR6014_WMI_DATA_BK_SVC         0x0102u
#define AR6014_WMI_DATA_VI_SVC         0x0103u
#define AR6014_WMI_DATA_VO_SVC         0x0104u
#define AR6014_WMI_READY_EVENT         0x1001u

// WMI command ids (NWM firmware: bare u16 id + payload).
#define AR6014_WMI_CONNECT             1u
#define AR6014_WMI_DISCONNECT          3u
#define AR6014_WMI_START_SCAN          7u
#define AR6014_WMI_SET_SCAN_PARAMS     8u
#define AR6014_WMI_SET_BSS_FILTER      9u
#define AR6014_WMI_SET_PROBED_SSID     10u
#define AR6014_WMI_SET_CHANNEL_PARAMS  17u
#define AR6014_WMI_SET_POWER_MODE      18u
#define AR6014_WMI_ADD_CIPHER_KEY      22u
// Type4 "Special AP Mode" (GBATEK: WMIcmd 004Ah..0052h; ATHEros F00Bh..):
#define AR6014_WMI_AP_HIDDEN_SSID      0x4Au
#define AR6014_WMI_AP_SET_NUM_STA      0x4Bu
#define AR6014_WMI_AP_ACL_POLICY       0x4Cu
#define AR6014_WMI_AP_ACL_MAC_LIST     0x4Du
#define AR6014_WMI_AP_CONFIG_COMMIT    0x4Eu
#define AR6014_WMI_AP_SET_MLME         0x4Fu
#define AR6014_WMI_AP_SET_PVB          0x50u
#define AR6014_WMI_AP_CONN_INACT       0x51u
#define AR6014_WMI_AP_PROT_SCAN_TIME   0x52u
// WMI_CONNECT networkType values (ath6kl/GBATEK):
#define AR6014_NETTYPE_INFRA           0x01u
#define AR6014_NETTYPE_ADHOC           0x02u
#define AR6014_NETTYPE_ADHOC_CREATOR   0x04u
#define AR6014_NETTYPE_AP              0x10u
#define AR6014_NETTYPE_P2P             0x20u

// WMI event ids.
#define AR6014_WMI_CONNECT_EVENT       0x1002u
#define AR6014_WMI_DISCONNECT_EVENT    0x1003u
#define AR6014_WMI_BSSINFO_EVENT       0x1004u
#define AR6014_WMI_CMDERROR_EVENT      0x1005u
#define AR6014_WMI_REGDOMAIN_EVENT     0x1006u
#define AR6014_WMI_SCAN_COMPLETE_EVENT 0x100Au

// HTC write styles tried during handshake.
#define AR6014_HTC_STYLE_BYTE          0u // CMD53 byte mode (ath6kl behavior)
#define AR6014_HTC_STYLE_BLOCK         1u // CMD53 block mode, 128-byte blocks
#define AR6014_HTC_STYLE_CMD52         2u // CMD52 one byte at a time
#define AR6014_HTC_STYLE_COUNT         3u

// Diagnostic stages (for logs / tests).
#define AR6014_STAGE_RESET   0u
#define AR6014_STAGE_BMI     1u
#define AR6014_STAGE_STUB    2u
#define AR6014_STAGE_MAIN    3u
#define AR6014_STAGE_DONE    4u
#define AR6014_STAGE_HTC     5u
#define AR6014_STAGE_WMI     6u
#define AR6014_STAGE_READY   7u

typedef struct Ar6014
{
	const WifiBus *bus;
	void *busCtx;

	// Firmware images (caller-owned; not modified/freed).
	const uint8_t *stubData;
	uint32_t stubDataLen;
	const uint8_t *stubCode;
	uint32_t stubCodeLen;
	const uint8_t *database;
	uint32_t databaseLen;
	const uint8_t *mainImage;
	uint32_t mainImageLen;

	// Boot / diagnostics.
	uint32_t stage;
	uint32_t lastError;
	uint32_t bmiVersion;
	uint32_t bmiType;
	uint32_t fwVersion;
	uint8_t mac[6];
	uint32_t fwAsserted;
	uint32_t busErrors;
	uint32_t bmiSends;
	uint32_t htcTxFrames;
	uint32_t htcRxFrames;

	// HTC state.
	uint32_t htcStyle;
	uint32_t htcCredits;
	uint32_t htcCreditSize;
	uint32_t htcCredit;
	uint8_t wmiEp;
	uint32_t wmiMaxMsg;
	uint8_t svcEp[4];
	uint8_t svcStatus[4];

	// Frame scratch (HTC frames are at most 1664 bytes): TX frames are built
	// here, and a received frame is read here. On success ar6014HtcRecv()
	// leaves the payload at htcRxBuf + AR6014_HTC_HDR_LEN, sets htcRxEp and
	// returns htcRxLen (trailer stripped). Callers must consume/copy the
	// payload before the next HTC send/receive.
	uint8_t htcRxBuf[AR6014_HTC_FRAME_MAX];
	uint8_t htcRxEp;
	uint32_t htcRxLen;
} Ar6014;

// Initialization / firmware binding.
void ar6014Init(Ar6014 *c, const WifiBus *bus, void *busCtx);
bool ar6014SetFirmware(Ar6014 *c, const uint8_t *stubData, uint32_t stubDataLen,
                       const uint8_t *stubCode, uint32_t stubCodeLen,
                       const uint8_t *database, uint32_t databaseLen,
                       const uint8_t *mainImage, uint32_t mainImageLen);

// Low-level register helpers via the bus (count bus errors).
bool ar6014Read8(Ar6014 *c, uint8_t func, uint32_t addr, uint8_t *out);
bool ar6014Write8(Ar6014 *c, uint8_t func, uint32_t addr, uint8_t val);
bool ar6014ReadBlock(Ar6014 *c, uint8_t func, uint32_t addr, void *buf, uint32_t len, uint32_t blkSize);
bool ar6014WriteBlock(Ar6014 *c, uint8_t func, uint32_t addr, const void *buf, uint32_t len, uint32_t blkSize);

// Target diagnostic window (reads/writes target RAM independent of target CPU).
bool ar6014DiagRead32(Ar6014 *c, uint32_t addr, uint32_t *out);
bool ar6014DiagWrite32(Ar6014 *c, uint32_t addr, uint32_t val);

// BMI (bootloader) phase.
bool ar6014BmiGetTargetInfo(Ar6014 *c);
bool ar6014BmiBootStub(Ar6014 *c);
bool ar6014BmiBootMain(Ar6014 *c);
bool ar6014BmiDone(Ar6014 *c);

// Full boot to HTC_READY (stub + main + database patch + BMI_DONE + ready).
bool ar6014Boot(Ar6014 *c);

// HTC layer.
bool ar6014HtcSend(Ar6014 *c, uint8_t ep, uint8_t flags, const void *payload, uint32_t len);
// Receives one HTC frame. Returns payload length (>=0; payload stays in
// c->htcRxBuf + AR6014_HTC_HDR_LEN, endpoint in c->htcRxEp), or -1 when none
// arrived within timeoutMs (or on bus error; check c->lastError / busErrors).
int ar6014HtcRecv(Ar6014 *c, uint32_t timeoutMs);
bool ar6014HtcConnectService(Ar6014 *c, uint16_t serviceId, uint16_t flags,
                             uint8_t *statusOut, uint8_t *epOut, uint32_t *maxMsgOut);
bool ar6014HtcSetupComplete(Ar6014 *c);
bool ar6014HtcDisableInterrupts(Ar6014 *c);

// Bring up WMI: HTC_READY, connect WMI control + data services, SETUP_COMPLETE,
// wait WMI_READY (fills mac[]/fwVersion). On success htcCredit is set to the
// credit pool reported by HTC_READY.
bool ar6014WmiStart(Ar6014 *c);

// ---------------------------------------------------------------------------
// WMI / data-frame layer (ar6014_wmi.c)
// ---------------------------------------------------------------------------
// WMI events are delivered as the bare payload (u16 event id + data). 802.3
// data frames received on a data endpoint (NWM 2-byte prefix, info type 0)
// are converted to Ethernet II (dst[6], src[6], ethertype[2], payload) and
// delivered to ethFn. Both callbacks receive pointers into driver scratch
// (valid only during the callback); copy anything that must outlive it.
typedef void (*Ar6014WmiEventFn)(void *ctx, const uint8_t *event, uint32_t len);
typedef void (*Ar6014EthernetFn)(void *ctx, const uint8_t *frame, uint32_t len);

// Sends one WMI command (consumes one HTC credit; asks the target for a
// credit update when few remain). Fails when no credit is available.
bool ar6014WmiSend(Ar6014 *c, uint16_t cmdId, const void *payload, uint32_t len);

// Dispatches the frame left in c->htcRxBuf by ar6014HtcRecv(). Returns 1 when
// a frame was consumed (WMI event, data frame or ignored other endpoint).
int ar6014HtcDispatch(Ar6014 *c, Ar6014WmiEventFn evFn, void *evCtx,
                      Ar6014EthernetFn ethFn, void *ethCtx);

// Waits up to timeoutMs for one HTC frame and dispatches it. Returns 1 when a
// frame was dispatched, 0 on timeout/error.
int ar6014WmiPoll(Ar6014 *c, uint32_t timeoutMs, Ar6014WmiEventFn evFn, void *evCtx,
                  Ar6014EthernetFn ethFn, void *ethCtx);

// Sends one Ethernet II frame through the best-effort WMI data endpoint
// (NWM prefix + 802.3 LLC/SNAP on the wire). Consumes one HTC credit.
bool ar6014DataSend(Ar6014 *c, const uint8_t *ethFrame, uint32_t len);

#ifdef __cplusplus
}
#endif
