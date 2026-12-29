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

// Minimal crypto for WPA2-PSK (IEEE 802.11i): SHA-1, HMAC-SHA1, PBKDF2,
// WPA PRF-384 and AES-128 key wrap/unwrap. Portable C99, host-testable.

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct
{
	uint32_t h[5];
	uint64_t total;
	uint8_t block[64];
	uint32_t used;
} WifiSha1;

void wifiSha1Init(WifiSha1 *ctx);
void wifiSha1Update(WifiSha1 *ctx, const uint8_t *data, uint32_t len);
void wifiSha1Final(WifiSha1 *ctx, uint8_t out[20]);
void wifiSha1(const uint8_t *data, uint32_t len, uint8_t out[20]);

void wifiHmacSha1(const uint8_t *key, uint32_t keyLen, const uint8_t *data, uint32_t len,
                  uint8_t out[20]);

// outLen bytes of PBKDF2-HMAC-SHA1 (WPA passphrase PMK: 32 bytes, 4096 iters).
void wifiPbkdf2Sha1(const uint8_t *pass, uint32_t passLen, const uint8_t *salt,
                    uint32_t saltLen, uint32_t iterations, uint8_t *out, uint32_t outLen);

// PRF-384/PRF-n: label is a NUL-terminated string (NUL included as separator).
void wifiWpaPrf(const uint8_t *key, uint32_t keyLen, const char *label,
                const uint8_t *data, uint32_t dataLen, uint8_t *out, uint32_t outLen);

// AES-128 block and RFC 3394 key wrap/unwrap (plainLen/wrappedLen multiple of 8).
void wifiAes128EncryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void wifiAes128DecryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void wifiAesKeyWrap(const uint8_t kek[16], const uint8_t *plain, uint32_t plainLen,
                    uint8_t *out);
bool wifiAesKeyUnwrap(const uint8_t kek[16], const uint8_t *wrapped, uint32_t wrappedLen,
                      uint8_t *out);

#ifdef __cplusplus
}
#endif
