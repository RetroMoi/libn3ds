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
#include "arm11/drivers/wifi/wifi_wpa.h"
#include "arm11/drivers/wifi/wifi_crypto.h"

// Key Information bits.
#define KI_VERSION_MASK  0x0007u
#define KI_PAIRWISE      0x0008u
#define KI_INSTALL       0x0040u
#define KI_ACK           0x0080u
#define KI_MIC           0x0100u
#define KI_SECURE        0x0200u
#define KI_ERROR         0x0400u
#define KI_REQUEST       0x0800u
#define KI_ENC_KEY_DATA  0x1000u

#define EAPOL_HDR_LEN    4u
#define KEY_FIXED_LEN    95u
#define KEY_MIC_OFF      77u // relative to key body (EAPOL + 4)

static uint16_t rd16(const uint8_t *const p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void wr16(uint8_t *const p, const uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

uint32_t wifiWpaBuildRsnIe(const uint8_t variant, const uint8_t groupRsn, uint8_t *const out)
{
	uint32_t o = 0;
	out[o++] = 48; // RSN element id
	const uint32_t lenPos = o++;
	out[o++] = 1; out[o++] = 0; // version 1
	out[o++] = 0x00; out[o++] = 0x0F; out[o++] = 0xAC; out[o++] = groupRsn;
	out[o++] = 1; out[o++] = 0; // pairwise count 1
	out[o++] = 0x00; out[o++] = 0x0F; out[o++] = 0xAC; out[o++] = 4; // CCMP
	out[o++] = 1; out[o++] = 0; // AKM count 1
	out[o++] = 0x00; out[o++] = 0x0F; out[o++] = 0xAC; out[o++] = 2; // PSK
	if(variant == 0 || variant == 1)
	{
		const uint16_t caps = variant == 0 ? 0x0000u : 0x000Cu;
		wr16(out + o, caps);
		o += 2;
	}
	out[lenPos] = (uint8_t)(o - 2);
	return o;
}

void wifiWpaInit(WifiWpa *const w, const uint8_t pmk[32], const uint8_t staMac[6],
                 const uint8_t apMac[6], const uint8_t snonce[32], const uint8_t groupRsn)
{
	memset(w, 0, sizeof(*w));
	memcpy(w->pmk, pmk, 32);
	memcpy(w->staMac, staMac, 6);
	memcpy(w->apMac, apMac, 6);
	memcpy(w->snonce, snonce, 32);
	w->groupRsn = groupRsn;
	w->gtkCipher = groupRsn == WIFI_RSN_GROUP_TKIP ? WIFI_WMI_CIPHER_TKIP : WIFI_WMI_CIPHER_AES;
	w->state = 1;
}

static void buildPtk(WifiWpa *const w)
{
	uint8_t data[76];
	uint8_t *p = data;
	const uint8_t *a = w->apMac, *s = w->staMac;
	if(memcmp(a, s, 6) <= 0) { memcpy(p, a, 6); memcpy(p + 6, s, 6); }
	else { memcpy(p, s, 6); memcpy(p + 6, a, 6); }
	p += 12;
	const uint8_t *an = w->anonce, *sn = w->snonce;
	if(memcmp(an, sn, 32) <= 0) { memcpy(p, an, 32); memcpy(p + 32, sn, 32); }
	else { memcpy(p, sn, 32); memcpy(p + 32, an, 32); }
	wifiWpaPrf(w->pmk, 32, "Pairwise key expansion", data, 76, w->ptk, 48);
	w->havePtk = true;
}

// Builds an EAPOL-Key frame in a static buffer and hands it to `tx`.
static bool sendEapolKey(WifiWpa *const w, const uint16_t keyInfo, const uint8_t *const nonce,
                         const uint8_t *const keyData, const uint32_t keyDataLen,
                         WifiWpaSendFn tx, void *txCtx)
{
	if(tx == NULL || keyDataLen > 128u) return false;
	uint8_t frame[14 + 4 + KEY_FIXED_LEN + 128];
	memset(frame, 0, sizeof(frame));
	memcpy(frame, w->apMac, 6);
	memcpy(frame + 6, w->staMac, 6);
	wr16(frame + 12, WIFI_WPA_ETHERTYPE);
	uint8_t *const eapol = frame + 14;
	const uint32_t kdOff = EAPOL_HDR_LEN + KEY_FIXED_LEN;
	const uint32_t eapolLen = kdOff + keyDataLen;
	eapol[0] = 2; // EAPOL version 2 (2004)
	eapol[1] = 3; // EAPOL-Key
	wr16(eapol + 2, (uint16_t)(eapolLen - 4u));
	uint8_t *const kb = eapol + EAPOL_HDR_LEN;
	kb[0] = 2; // key descriptor type: RSN
	wr16(kb + 1, keyInfo);
	wr16(kb + 3, 16); // key length (CCMP)
	memcpy(kb + 5, w->replay, 8);
	if(nonce != NULL) memcpy(kb + 13, nonce, 32);
	// IV/RSC/KeyID stay zero for pairwise messages.
	wr16(kb + 93, (uint16_t)keyDataLen);
	if(keyDataLen != 0) memcpy(kb + 95, keyData, keyDataLen);

	if(keyInfo & KI_MIC)
	{
		uint8_t mic[20];
		wifiHmacSha1(w->ptk, 16, eapol, eapolLen, mic);
		memcpy(kb + KEY_MIC_OFF, mic, 16);
	}
	const bool ok = tx(txCtx, frame, 14u + eapolLen);
	if(ok) w->txCount++;
	return ok;
}

static bool sendMessage2(WifiWpa *const w, WifiWpaSendFn tx, void *txCtx)
{
	uint8_t rsn[32];
	const uint32_t rsnLen = wifiWpaBuildRsnIe(w->rsnVariant, w->groupRsn, rsn);
	return sendEapolKey(w, (uint16_t)(2u | KI_PAIRWISE | KI_MIC), w->snonce, rsn, rsnLen,
	                    tx, txCtx);
}

static uint32_t parseGtkKde(const uint8_t *const kd, const uint32_t kdLen, uint8_t *const gtk,
                            uint8_t *const keyId)
{
	uint32_t o = 0;
	while(o + 2u <= kdLen)
	{
		const uint8_t tag = kd[o];
		const uint8_t len = kd[o + 1u];
		if(o + 2u + len > kdLen) break;
		if(tag == 0xDD && len >= 6u && kd[o + 2] == 0x00 && kd[o + 3] == 0x0F &&
		   kd[o + 4] == 0xAC && kd[o + 5] == 0x01)
		{
			const uint32_t glen = len - 6u;
			if(glen > 32u) return 0;
			*keyId = kd[o + 6] & 0x03u;
			memcpy(gtk, kd + o + 8, glen);
			return glen;
		}
		o += 2u + len;
	}
	return 0;
}

bool wifiWpaHandleFrame(WifiWpa *const w, const uint8_t *const frame, const uint32_t len,
                        const uint32_t nowMs, WifiWpaSendFn tx, void *txCtx)
{
	if(w == NULL || frame == NULL || len < 14u + 4u) return false;
	if(rd16(frame + 12) != WIFI_WPA_ETHERTYPE) return false;
	if(memcmp(frame + 6, w->apMac, 6) != 0) return false;
	if(memcmp(frame, w->staMac, 6) != 0) return false;

	const uint8_t *const eapol = frame + 14;
	const uint32_t avail = len - 14u;
	if(eapol[1] != 3) return true; // EAPOL-Start etc: consumed, ignored
	// EAPOL length field counts the body after the 4-byte EAPOL header.
	const uint32_t bodyLen = rd16(eapol + 2);
	const uint32_t totalEapol = 4u + bodyLen;
	if(bodyLen < KEY_FIXED_LEN || totalEapol > avail) return true;
	const uint8_t *const kb = eapol + EAPOL_HDR_LEN;
	if(kb[0] != 2) return true;
	const uint16_t keyInfo = rd16(kb + 1);
	const uint32_t version = keyInfo & KI_VERSION_MASK;
	if(version != 2) return true; // only HMAC-SHA1/AES (CCMP) descriptors
	if(keyInfo & KI_REQUEST) return true;
	const uint8_t *const nonce = kb + 13;
	const uint32_t kdLen = rd16(kb + 93);
	if(KEY_FIXED_LEN + kdLen > bodyLen) return true;
	const uint8_t *const keyData = kb + 95;
	const bool pairwise = (keyInfo & KI_PAIRWISE) != 0;
	const bool ack = (keyInfo & KI_ACK) != 0;
	const bool mic = (keyInfo & KI_MIC) != 0;

	if(pairwise && ack && !mic)
	{
		// Message 1: ANonce + replay counter. Derive PTK and answer with M2.
		w->m1Count++;
		w->lastRxMs = nowMs;
		memcpy(w->replay, kb + 5, 8);
		memcpy(w->anonce, nonce, 32);
		buildPtk(w);
		w->state = 2;
		sendMessage2(w, tx, txCtx);
		return true;
	}
	if(pairwise && ack && mic && (keyInfo & KI_INSTALL))
	{
		// Message 3: verify MIC (with MIC field zeroed in a scratch copy),
		// unwrap the GTK and answer with message 4.
		if(!w->havePtk) return true;
		uint8_t tmp[4 + KEY_FIXED_LEN + 128];
		if(totalEapol > sizeof(tmp)) return true;
		memcpy(tmp, eapol, totalEapol);
		memset(tmp + EAPOL_HDR_LEN + KEY_MIC_OFF, 0, 16);
		uint8_t calc[20];
		wifiHmacSha1(w->ptk, 16, tmp, totalEapol, calc);
		if(memcmp(calc, kb + KEY_MIC_OFF, 16) != 0)
		{
			w->micErrors++;
			return true;
		}
		// ANonce in message 3 must match message 1.
		if(memcmp(nonce, w->anonce, 32) != 0) return true;

		// Message 4 echoes the replay counter of message 3 (the AP usually
		// increments it between M1 and M3).
		memcpy(w->replay, kb + 5, 8);
		w->m3Count++;
		w->lastRxMs = nowMs;
		uint8_t plain[160];
		const uint8_t *gtkSrc = keyData;
		uint32_t gtkSrcLen = kdLen;
		if(keyInfo & KI_ENC_KEY_DATA)
		{
			if(kdLen < 16u || kdLen > sizeof(plain) || !wifiAesKeyUnwrap(w->ptk + 16, keyData, kdLen, plain))
				return true;
			gtkSrc = plain;
			gtkSrcLen = kdLen - 8u;
		}
		const uint32_t glen = parseGtkKde(gtkSrc, gtkSrcLen, w->gtk, &w->gtkKeyId);
		if(glen != 0)
		{
			w->gtkLen = glen;
			w->haveGtk = true;
		}
		else if(w->gtkLen == 0)
		{
			// No KDE: group cipher may be absent (e.g. CCMP-only APs still
			// send one); keep handshake complete with pairwise key only.
		}

		// Message 4: MIC + Secure, no key data, zero nonce, same replay.
		static const uint8_t zeroNonce[32] = {0};
		sendEapolKey(w, (uint16_t)(2u | KI_PAIRWISE | KI_MIC | KI_SECURE), zeroNonce,
		             NULL, 0, tx, txCtx);
		w->complete = true;
		w->state = 3;
		return true;
	}
	return true;
}

bool wifiWpaTimedOut(WifiWpa *const w, const uint32_t nowMs)
{
	if(w == NULL || w->complete || w->failed) return w != NULL && w->failed;
	if(w->m1Count >= 3 && w->m3Count == 0)
	{
		w->failed = true;
		return true;
	}
	if(w->state != 0 && (int32_t)(nowMs - w->lastRxMs) > 8000)
	{
		w->failed = true;
		return true;
	}
	return false;
}

void wifiWpaBuildAddKey(const WifiWpa *const w, const bool group, uint8_t out[45])
{
	memset(out, 0, 45);
	if(!group)
	{
		out[0] = 0; // key index
		out[1] = WIFI_WMI_CIPHER_AES;
		out[2] = 0; // usage: pairwise
		out[3] = 16; // key length
		memcpy(out + 12, w->ptk + 32, 16); // TK
	}
	else
	{
		uint32_t len = w->gtkLen;
		if(len == 0) return;
		if(len > 32u) len = 32u;
		uint8_t key[32];
		memcpy(key, w->gtk, len);
		// A TKIP group key carries the MIC key in the second half; the
		// firmware/driver ABI expects the two 8-byte MIC halves swapped.
		if(w->gtkCipher == WIFI_WMI_CIPHER_TKIP && len >= 32u)
		{
			for(unsigned i = 0; i < 8u; i++)
			{
				key[16u + i] = w->gtk[24u + i];
				key[24u + i] = w->gtk[16u + i];
			}
			len = 32u;
		}
		out[0] = (uint8_t)(w->gtkKeyId & 3u);
		out[1] = w->gtkCipher;
		out[2] = 1; // usage: group
		out[3] = (uint8_t)len;
		memcpy(out + 12, key, len);
	}
	out[44] = 3; // KEY_OP_INIT_VAL
}
