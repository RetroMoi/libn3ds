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
#include "arm11/drivers/wifi/wifi_crypto.h"

static uint32_t rotl32(const uint32_t v, const unsigned n)
{
	return (v << n) | (v >> (32u - n));
}

// ---------------------------------------------------------------------------
// SHA-1
// ---------------------------------------------------------------------------
static void sha1Block(WifiSha1 *const ctx, const uint8_t *const p)
{
	uint32_t w[80];
	for(unsigned i = 0; i < 16; i++)
		w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
		       ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
	for(unsigned i = 16; i < 80; i++)
		w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

	uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3], e = ctx->h[4];
	for(unsigned i = 0; i < 80; i++)
	{
		uint32_t f, k;
		if(i < 20) { f = (b & c) | (~b & d); k = 0x5A827999u; }
		else if(i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
		else if(i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
		else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
		const uint32_t t = rotl32(a, 5) + f + e + k + w[i];
		e = d; d = c; c = rotl32(b, 30); b = a; a = t;
	}
	ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d; ctx->h[4] += e;
}

void wifiSha1Init(WifiSha1 *const ctx)
{
	ctx->h[0] = 0x67452301u;
	ctx->h[1] = 0xEFCDAB89u;
	ctx->h[2] = 0x98BADCFEu;
	ctx->h[3] = 0x10325476u;
	ctx->h[4] = 0xC3D2E1F0u;
	ctx->total = 0;
	ctx->used = 0;
}

void wifiSha1Update(WifiSha1 *const ctx, const uint8_t *data, uint32_t len)
{
	ctx->total += len;
	while(len != 0)
	{
		uint32_t n = 64u - ctx->used;
		if(n > len) n = len;
		memcpy(ctx->block + ctx->used, data, n);
		ctx->used += n;
		data += n;
		len -= n;
		if(ctx->used == 64u)
		{
			sha1Block(ctx, ctx->block);
			ctx->used = 0;
		}
	}
}

void wifiSha1Final(WifiSha1 *const ctx, uint8_t out[20])
{
	const uint64_t bits = ctx->total * 8u;
	uint8_t pad = 0x80u;
	wifiSha1Update(ctx, &pad, 1);
	uint8_t zero = 0;
	while(ctx->used != 56u) wifiSha1Update(ctx, &zero, 1);
	uint8_t lenBytes[8];
	for(unsigned i = 0; i < 8; i++)
		lenBytes[i] = (uint8_t)(bits >> (8u * (7u - i)));
	wifiSha1Update(ctx, lenBytes, 8);
	for(unsigned i = 0; i < 5; i++)
	{
		out[i * 4] = (uint8_t)(ctx->h[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(ctx->h[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(ctx->h[i] >> 8);
		out[i * 4 + 3] = (uint8_t)ctx->h[i];
	}
}

void wifiSha1(const uint8_t *const data, const uint32_t len, uint8_t out[20])
{
	WifiSha1 ctx;
	wifiSha1Init(&ctx);
	wifiSha1Update(&ctx, data, len);
	wifiSha1Final(&ctx, out);
}

// ---------------------------------------------------------------------------
// HMAC-SHA1
// ---------------------------------------------------------------------------
void wifiHmacSha1(const uint8_t *const key, const uint32_t keyLen, const uint8_t *const data,
                  const uint32_t len, uint8_t out[20])
{
	uint8_t k[64];
	memset(k, 0, sizeof(k));
	if(keyLen > 64u)
		wifiSha1(key, keyLen, k);
	else if(keyLen != 0)
		memcpy(k, key, keyLen);

	uint8_t ipad[64], opad[64];
	for(unsigned i = 0; i < 64; i++)
	{
		ipad[i] = (uint8_t)(k[i] ^ 0x36u);
		opad[i] = (uint8_t)(k[i] ^ 0x5Cu);
	}
	uint8_t inner[20];
	WifiSha1 ctx;
	wifiSha1Init(&ctx);
	wifiSha1Update(&ctx, ipad, 64);
	wifiSha1Update(&ctx, data, len);
	wifiSha1Final(&ctx, inner);

	wifiSha1Init(&ctx);
	wifiSha1Update(&ctx, opad, 64);
	wifiSha1Update(&ctx, inner, 20);
	wifiSha1Final(&ctx, out);
}

void wifiPbkdf2Sha1(const uint8_t *const pass, const uint32_t passLen, const uint8_t *const salt,
                    const uint32_t saltLen, const uint32_t iterations, uint8_t *const out,
                    const uint32_t outLen)
{
	uint32_t blockIndex = 1;
	uint32_t produced = 0;
	while(produced < outLen)
	{
		uint8_t block[20];
		WifiSha1 ctx;
		wifiSha1Init(&ctx);
		// U1 = PRF(pass, salt || INT_32_BE(i))
		// HMAC via streaming is not exposed; build the HMAC keyed context by
		// calling HMAC over concatenated data. Salt is small (SSID <= 32 B).
		uint8_t msg[64];
		if(saltLen + 4u > sizeof(msg)) return;
		memcpy(msg, salt, saltLen);
		msg[saltLen] = (uint8_t)(blockIndex >> 24);
		msg[saltLen + 1] = (uint8_t)(blockIndex >> 16);
		msg[saltLen + 2] = (uint8_t)(blockIndex >> 8);
		msg[saltLen + 3] = (uint8_t)blockIndex;
		uint8_t k[64];
		memset(k, 0, sizeof(k));
		if(passLen > 64u) wifiSha1(pass, passLen, k);
		else if(passLen != 0) memcpy(k, pass, passLen);
		uint8_t ipad[64], opad[64];
		for(unsigned i = 0; i < 64; i++)
		{
			ipad[i] = (uint8_t)(k[i] ^ 0x36u);
			opad[i] = (uint8_t)(k[i] ^ 0x5Cu);
		}
		wifiSha1Init(&ctx);
		wifiSha1Update(&ctx, ipad, 64);
		wifiSha1Update(&ctx, msg, saltLen + 4u);
		wifiSha1Final(&ctx, block);
		wifiSha1Init(&ctx);
		wifiSha1Update(&ctx, opad, 64);
		wifiSha1Update(&ctx, block, 20);
		wifiSha1Final(&ctx, block);

		uint8_t u[20];
		memcpy(u, block, 20);
		uint8_t acc[20];
		memcpy(acc, u, 20);
		for(uint32_t it = 1; it < iterations; it++)
		{
			wifiHmacSha1(pass, passLen, u, 20, u);
			for(unsigned i = 0; i < 20; i++) acc[i] ^= u[i];
		}
		uint32_t take = outLen - produced;
		if(take > 20u) take = 20u;
		memcpy(out + produced, acc, take);
		produced += take;
		blockIndex++;
	}
}

// ---------------------------------------------------------------------------
// WPA PRF (802.11i PRF-384): HMAC-SHA1(key, label || 0 || data || counter)
// ---------------------------------------------------------------------------
void wifiWpaPrf(const uint8_t *const key, const uint32_t keyLen, const char *const label,
                const uint8_t *const data, const uint32_t dataLen, uint8_t *const out,
                const uint32_t outLen)
{
	const uint32_t labelLen = (uint32_t)strlen(label) + 1u; // include NUL
	const uint32_t msgLen = labelLen + dataLen + 1u;
	if(msgLen > 256u) return;
	uint8_t msg[256];
	memcpy(msg, label, labelLen);
	if(dataLen != 0 && data != NULL) memcpy(msg + labelLen, data, dataLen);
	msg[labelLen + dataLen] = 0; // counter byte (overwritten per block)
	uint32_t produced = 0;
	for(uint8_t i = 0; produced < outLen; i++)
	{
		msg[labelLen + dataLen] = i;
		uint8_t block[20];
		wifiHmacSha1(key, keyLen, msg, msgLen, block);
		uint32_t take = outLen - produced;
		if(take > 20u) take = 20u;
		memcpy(out + produced, block, take);
		produced += take;
	}
}

// ---------------------------------------------------------------------------
// AES-128 (FIPS-197) and RFC 3394 key wrap
// ---------------------------------------------------------------------------
static const uint8_t sbox[256] = {
	0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
	0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
	0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
	0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
	0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
	0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
	0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
	0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
	0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
	0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
	0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
	0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
	0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
	0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
	0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
	0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16,
};

static const uint8_t rsbox[256] = {
	0x52,0x09,0x6A,0xD5,0x30,0x36,0xA5,0x38,0xBF,0x40,0xA3,0x9E,0x81,0xF3,0xD7,0xFB,
	0x7C,0xE3,0x39,0x82,0x9B,0x2F,0xFF,0x87,0x34,0x8E,0x43,0x44,0xC4,0xDE,0xE9,0xCB,
	0x54,0x7B,0x94,0x32,0xA6,0xC2,0x23,0x3D,0xEE,0x4C,0x95,0x0B,0x42,0xFA,0xC3,0x4E,
	0x08,0x2E,0xA1,0x66,0x28,0xD9,0x24,0xB2,0x76,0x5B,0xA2,0x49,0x6D,0x8B,0xD1,0x25,
	0x72,0xF8,0xF6,0x64,0x86,0x68,0x98,0x16,0xD4,0xA4,0x5C,0xCC,0x5D,0x65,0xB6,0x92,
	0x6C,0x70,0x48,0x50,0xFD,0xED,0xB9,0xDA,0x5E,0x15,0x46,0x57,0xA7,0x8D,0x9D,0x84,
	0x90,0xD8,0xAB,0x00,0x8C,0xBC,0xD3,0x0A,0xF7,0xE4,0x58,0x05,0xB8,0xB3,0x45,0x06,
	0xD0,0x2C,0x1E,0x8F,0xCA,0x3F,0x0F,0x02,0xC1,0xAF,0xBD,0x03,0x01,0x13,0x8A,0x6B,
	0x3A,0x91,0x11,0x41,0x4F,0x67,0xDC,0xEA,0x97,0xF2,0xCF,0xCE,0xF0,0xB4,0xE6,0x73,
	0x96,0xAC,0x74,0x22,0xE7,0xAD,0x35,0x85,0xE2,0xF9,0x37,0xE8,0x1C,0x75,0xDF,0x6E,
	0x47,0xF1,0x1A,0x71,0x1D,0x29,0xC5,0x89,0x6F,0xB7,0x62,0x0E,0xAA,0x18,0xBE,0x1B,
	0xFC,0x56,0x3E,0x4B,0xC6,0xD2,0x79,0x20,0x9A,0xDB,0xC0,0xFE,0x78,0xCD,0x5A,0xF4,
	0x1F,0xDD,0xA8,0x33,0x88,0x07,0xC7,0x31,0xB1,0x12,0x10,0x59,0x27,0x80,0xEC,0x5F,
	0x60,0x51,0x7F,0xA9,0x19,0xB5,0x4A,0x0D,0x2D,0xE5,0x7A,0x9F,0x93,0xC9,0x9C,0xEF,
	0xA0,0xE0,0x3B,0x4D,0xAE,0x2A,0xF5,0xB0,0xC8,0xEB,0xBB,0x3C,0x83,0x53,0x99,0x61,
	0x17,0x2B,0x04,0x7E,0xBA,0x77,0xD6,0x26,0xE1,0x69,0x14,0x63,0x55,0x21,0x0C,0x7D,
};

static uint8_t xtime(const uint8_t x)
{
	return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0u));
}

static uint8_t gmul(const uint8_t a, const uint8_t b)
{
	uint8_t p = 0, aa = a, bb = b;
	for(unsigned i = 0; i < 8; i++)
	{
		if(bb & 1u) p ^= aa;
		aa = xtime(aa);
		bb >>= 1;
	}
	return p;
}

static void aesKeyExpand(const uint8_t key[16], uint8_t rk[176])
{
	static const uint8_t rcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36};
	memcpy(rk, key, 16);
	for(unsigned i = 4; i < 44; i++)
	{
		uint8_t t[4];
		memcpy(t, rk + (i - 1) * 4, 4);
		if((i & 3u) == 0)
		{
			const uint8_t tmp = t[0];
			t[0] = (uint8_t)(sbox[t[1]] ^ rcon[i / 4 - 1]);
			t[1] = sbox[t[2]];
			t[2] = sbox[t[3]];
			t[3] = sbox[tmp];
		}
		for(unsigned j = 0; j < 4; j++)
			rk[i * 4 + j] = (uint8_t)(rk[(i - 4) * 4 + j] ^ t[j]);
	}
}

static void aesAddRoundKey(uint8_t s[16], const uint8_t *const rk)
{
	for(unsigned i = 0; i < 16; i++) s[i] ^= rk[i];
}

static void aesEncryptBlockRk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	memcpy(s, in, 16);
	aesAddRoundKey(s, rk);
	for(unsigned round = 1; round <= 10; round++)
	{
		// SubBytes
		for(unsigned i = 0; i < 16; i++) s[i] = sbox[s[i]];
		// ShiftRows (state column-major: index = row + 4*col)
		uint8_t t[16];
		for(unsigned c = 0; c < 4; c++)
			for(unsigned r = 0; r < 4; r++)
				t[c * 4 + r] = s[((c + r) & 3u) * 4 + r];
		memcpy(s, t, 16);
		// MixColumns (not on last round)
		if(round != 10)
		{
			for(unsigned c = 0; c < 4; c++)
			{
				const uint8_t a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
				s[c * 4]     = (uint8_t)(gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3);
				s[c * 4 + 1] = (uint8_t)(a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3);
				s[c * 4 + 2] = (uint8_t)(a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3));
				s[c * 4 + 3] = (uint8_t)(gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2));
			}
		}
		aesAddRoundKey(s, rk + round * 16);
	}
	memcpy(out, s, 16);
}

static void aesInvShiftRows(uint8_t s[16])
{
	uint8_t t[16];
	for(unsigned c = 0; c < 4; c++)
		for(unsigned r = 0; r < 4; r++)
			t[((c + r) & 3u) * 4 + r] = s[c * 4 + r];
	memcpy(s, t, 16);
}

static void aesInvSubBytes(uint8_t s[16])
{
	for(unsigned i = 0; i < 16; i++) s[i] = rsbox[s[i]];
}

static void aesInvMixColumns(uint8_t s[16])
{
	for(unsigned c = 0; c < 4; c++)
	{
		const uint8_t a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
		s[c * 4]     = (uint8_t)(gmul(a0, 0x0E) ^ gmul(a1, 0x0B) ^ gmul(a2, 0x0D) ^ gmul(a3, 0x09));
		s[c * 4 + 1] = (uint8_t)(gmul(a0, 0x09) ^ gmul(a1, 0x0E) ^ gmul(a2, 0x0B) ^ gmul(a3, 0x0D));
		s[c * 4 + 2] = (uint8_t)(gmul(a0, 0x0D) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0E) ^ gmul(a3, 0x0B));
		s[c * 4 + 3] = (uint8_t)(gmul(a0, 0x0B) ^ gmul(a1, 0x0D) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0E));
	}
}

static void aesDecryptBlockRk(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	memcpy(s, in, 16);
	// Inverse of the encryption schedule: AddRK10, then for rounds 9..1
	// (InvShiftRows, InvSubBytes, AddRK, InvMixColumns), final
	// (InvShiftRows, InvSubBytes, AddRK0).
	aesAddRoundKey(s, rk + 160);
	for(unsigned round = 9; round >= 1; round--)
	{
		aesInvShiftRows(s);
		aesInvSubBytes(s);
		aesAddRoundKey(s, rk + round * 16);
		aesInvMixColumns(s);
	}
	aesInvShiftRows(s);
	aesInvSubBytes(s);
	aesAddRoundKey(s, rk);
	memcpy(out, s, 16);
}

void wifiAes128EncryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	uint8_t rk[176];
	aesKeyExpand(key, rk);
	aesEncryptBlockRk(rk, in, out);
}

void wifiAes128DecryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	uint8_t rk[176];
	aesKeyExpand(key, rk);
	aesDecryptBlockRk(rk, in, out);
}

void wifiAesKeyWrap(const uint8_t kek[16], const uint8_t *const plain, const uint32_t plainLen,
                    uint8_t *const out)
{
	const uint32_t n = plainLen / 8u;
	uint8_t a[8] = {0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6};
	uint8_t r[8 * 64];
	if(n == 0 || n > 64u) return;
	memcpy(r, plain, plainLen);
	uint8_t rk[176];
	aesKeyExpand(kek, rk);
	for(uint32_t j = 0; j < 6; j++)
	{
		for(uint32_t i = 0; i < n; i++)
		{
			uint8_t in[16];
			memcpy(in, a, 8);
			memcpy(in + 8, r + i * 8, 8);
			uint8_t b[16];
			aesEncryptBlockRk(rk, in, b);
			const uint32_t t = n * j + i + 1u;
			for(unsigned k = 0; k < 8; k++)
			{
				const unsigned shift = 8u * (7u - k);
				const uint8_t tb = shift < 32u ? (uint8_t)(t >> shift) : 0u;
				a[k] = (uint8_t)(b[k] ^ tb);
			}
			memcpy(r + i * 8, b + 8, 8);
		}
	}
	memcpy(out, a, 8);
	memcpy(out + 8, r, plainLen);
}

bool wifiAesKeyUnwrap(const uint8_t kek[16], const uint8_t *const wrapped,
                      const uint32_t wrappedLen, uint8_t *const out)
{
	if(wrappedLen < 16u || (wrappedLen & 7u) != 0 || wrappedLen > 16u + 64u * 8u) return false;
	const uint32_t n = wrappedLen / 8u - 1u;
	uint8_t a[8];
	uint8_t r[8 * 64];
	memcpy(a, wrapped, 8);
	memcpy(r, wrapped + 8, n * 8u);
	uint8_t rk[176];
	aesKeyExpand(kek, rk);
	for(uint32_t j = 6; j-- > 0; )
	{
		for(uint32_t i = n; i-- > 0; )
		{
			const uint32_t t = n * j + i + 1u;
			uint8_t b[16];
			for(unsigned k = 0; k < 8; k++)
			{
				const unsigned shift = 8u * (7u - k);
				const uint8_t tb = shift < 32u ? (uint8_t)(t >> shift) : 0u;
				b[k] = (uint8_t)(a[k] ^ tb);
			}
			memcpy(b + 8, r + i * 8, 8);
			uint8_t in[16];
			aesDecryptBlockRk(rk, b, in);
			memcpy(a, in, 8);
			memcpy(r + i * 8, in + 8, 8);
		}
	}
	static const uint8_t iv[8] = {0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6};
	uint8_t diff = 0;
	for(unsigned k = 0; k < 8; k++) diff |= (uint8_t)(a[k] ^ iv[k]);
	if(diff != 0) return false;
	memcpy(out, r, n * 8u);
	return true;
}
