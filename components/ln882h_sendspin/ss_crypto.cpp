// Uses Monocypher 4.0.3 (vendored unmodified as monocypher.c / monocypher.h, BSD-2-Clause OR CC0-1.0,
// https://github.com/LoupVaillant/Monocypher/releases/download/4.0.3/monocypher-4.0.3.tar.gz) for X25519,
// ChaCha20 and Poly1305. SHA-256 / HMAC / HKDF / base64url are implemented here.
#include "ss_crypto.h"

#include <cstring>

#include "monocypher.h"

namespace sendspin {

namespace {
RandomFn g_random = nullptr;

inline uint32_t ror(uint32_t x, unsigned r) { return (x >> r) | (x << (32 - r)); }

const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

void sha256_block(uint32_t h[8], const uint8_t *p) {
  uint32_t w[16];
  for (int i = 0; i < 16; i++)
    w[i] = (uint32_t) p[4 * i] << 24 | (uint32_t) p[4 * i + 1] << 16 | (uint32_t) p[4 * i + 2] << 8 | p[4 * i + 3];
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; i++) {
    uint32_t wi;
    if (i < 16) {
      wi = w[i];
    } else {
      uint32_t w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
      uint32_t s0 = ror(w15, 7) ^ ror(w15, 18) ^ (w15 >> 3);
      uint32_t s1 = ror(w2, 17) ^ ror(w2, 19) ^ (w2 >> 10);
      wi = w[i & 15] = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
    }
    uint32_t t1 = hh + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + wi;
    uint32_t t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    hh = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
}

void noise_nonce(uint8_t nonce[12], uint64_t n) {
  memset(nonce, 0, 4);
  for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t) (n >> (8 * i));
}

const char B64URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int b64url_value(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}
}  // namespace

void secure_wipe(void *p, size_t n) { crypto_wipe(p, n); }

void set_random(RandomFn fn) { g_random = fn; }

void random_bytes(uint8_t *out, size_t len) {
  if (g_random == nullptr) __builtin_trap();  // never hand out predictable key material
  g_random(out, len);
}

void x25519_keypair(uint8_t priv[32], uint8_t pub[32]) {
  random_bytes(priv, 32);
  crypto_x25519_public_key(pub, priv);
}

void x25519_public(uint8_t pub[32], const uint8_t priv[32]) { crypto_x25519_public_key(pub, priv); }

bool x25519(uint8_t out[32], const uint8_t priv[32], const uint8_t peer_pub[32]) {
  crypto_x25519(out, priv, peer_pub);
  uint8_t acc = 0;
  for (int i = 0; i < 32; i++) acc |= out[i];
  return acc != 0;
}

void Sha256::init() {
  static const uint32_t IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  memcpy(h_, IV, sizeof(h_));
  total_ = 0;
  buf_len_ = 0;
}

void Sha256::update(const void *d, size_t n) {
  if (n == 0) return;
  const uint8_t *p = static_cast<const uint8_t *>(d);
  total_ += n;
  if (buf_len_ > 0) {
    size_t take = 64 - buf_len_;
    if (take > n) take = n;
    memcpy(buf_ + buf_len_, p, take);
    buf_len_ += take;
    p += take;
    n -= take;
    if (buf_len_ < 64) return;
    sha256_block(h_, buf_);
    buf_len_ = 0;
  }
  while (n >= 64) {
    sha256_block(h_, p);
    p += 64;
    n -= 64;
  }
  memcpy(buf_, p, n);
  buf_len_ = n;
}

void Sha256::final(uint8_t out[32]) {
  uint64_t bits = total_ * 8;
  buf_[buf_len_++] = 0x80;
  if (buf_len_ > 56) {
    memset(buf_ + buf_len_, 0, 64 - buf_len_);
    sha256_block(h_, buf_);
    buf_len_ = 0;
  }
  memset(buf_ + buf_len_, 0, 56 - buf_len_);
  for (int i = 0; i < 8; i++) buf_[56 + i] = (uint8_t) (bits >> (56 - 8 * i));
  sha256_block(h_, buf_);
  for (int i = 0; i < 8; i++) {
    out[4 * i] = (uint8_t) (h_[i] >> 24);
    out[4 * i + 1] = (uint8_t) (h_[i] >> 16);
    out[4 * i + 2] = (uint8_t) (h_[i] >> 8);
    out[4 * i + 3] = (uint8_t) h_[i];
  }
  crypto_wipe(this, sizeof(*this));
}

void sha256(const void *d, size_t n, uint8_t out[32]) {
  Sha256 s;
  s.init();
  s.update(d, n);
  s.final(out);
}

namespace {
// HMAC split into start/finish so the HKDF can feed several pieces of data without copying them together.
void hmac_start(Sha256 *inner, uint8_t opad_key[64], const uint8_t *key, size_t klen) {
  uint8_t k[64];
  memset(k, 0, 64);
  if (klen > 64) {
    sha256(key, klen, k);
  } else {
    memcpy(k, key, klen);
  }
  for (int i = 0; i < 64; i++) {
    opad_key[i] = k[i] ^ 0x5c;
    k[i] ^= 0x36;
  }
  inner->init();
  inner->update(k, 64);
  crypto_wipe(k, sizeof(k));
}

void hmac_finish(Sha256 *inner, uint8_t opad_key[64], uint8_t out[32]) {
  uint8_t ih[32];
  inner->final(ih);
  Sha256 outer;
  outer.init();
  outer.update(opad_key, 64);
  outer.update(ih, 32);
  outer.final(out);
  crypto_wipe(ih, sizeof(ih));
  crypto_wipe(opad_key, 64);
}
}  // namespace

void hmac_sha256(const uint8_t *key, size_t klen, const void *d, size_t n, uint8_t out[32]) {
  Sha256 inner;
  uint8_t opad[64];
  hmac_start(&inner, opad, key, klen);
  inner.update(d, n);
  hmac_finish(&inner, opad, out);
}

void noise_hkdf(const uint8_t ck[32], const uint8_t *ikm, size_t ikm_len, uint8_t o1[32], uint8_t o2[32],
                uint8_t *o3) {
  uint8_t temp[32], t1[32], t2[32];
  uint8_t one = 1, two = 2, three = 3;
  hmac_sha256(ck, 32, ikm, ikm_len, temp);
  hmac_sha256(temp, 32, &one, 1, t1);
  Sha256 inner;
  uint8_t opad[64];
  hmac_start(&inner, opad, temp, 32);
  inner.update(t1, 32);
  inner.update(&two, 1);
  hmac_finish(&inner, opad, t2);
  if (o3 != nullptr) {
    hmac_start(&inner, opad, temp, 32);
    inner.update(t2, 32);
    inner.update(&three, 1);
    hmac_finish(&inner, opad, o3);
  }
  memcpy(o1, t1, 32);
  memcpy(o2, t2, 32);
  crypto_wipe(temp, sizeof(temp));
  crypto_wipe(t1, sizeof(t1));
  crypto_wipe(t2, sizeof(t2));
}

// Monocypher's incremental AEAD rekeys after each message, but its first message under a fresh
// crypto_aead_init_ietf context is exactly RFC 8439 ChaCha20-Poly1305.
size_t aead_encrypt(const uint8_t key[32], uint64_t n, const uint8_t *ad, size_t adlen, const uint8_t *pt,
                    size_t ptlen, uint8_t *out) {
  uint8_t nonce[12];
  noise_nonce(nonce, n);
  crypto_aead_ctx ctx;
  crypto_aead_init_ietf(&ctx, key, nonce);
  crypto_aead_write(&ctx, out, out + ptlen, ad, adlen, pt, ptlen);
  crypto_wipe(&ctx, sizeof(ctx));
  return ptlen + 16;
}

bool aead_decrypt(const uint8_t key[32], uint64_t n, const uint8_t *ad, size_t adlen, const uint8_t *ct,
                  size_t ctlen, uint8_t *out) {
  if (ctlen < 16) return false;
  uint8_t nonce[12];
  noise_nonce(nonce, n);
  crypto_aead_ctx ctx;
  crypto_aead_init_ietf(&ctx, key, nonce);
  int bad = crypto_aead_read(&ctx, out, ct + ctlen - 16, ad, adlen, ct, ctlen - 16);
  crypto_wipe(&ctx, sizeof(ctx));
  return bad == 0;
}

size_t b64url_encode(const uint8_t *in, size_t n, char *out) {
  size_t o = 0, i = 0;
  for (; i + 3 <= n; i += 3) {
    uint32_t v = (uint32_t) in[i] << 16 | (uint32_t) in[i + 1] << 8 | in[i + 2];
    out[o++] = B64URL[v >> 18];
    out[o++] = B64URL[(v >> 12) & 63];
    out[o++] = B64URL[(v >> 6) & 63];
    out[o++] = B64URL[v & 63];
  }
  if (n - i == 1) {
    uint32_t v = (uint32_t) in[i] << 16;
    out[o++] = B64URL[v >> 18];
    out[o++] = B64URL[(v >> 12) & 63];
  } else if (n - i == 2) {
    uint32_t v = (uint32_t) in[i] << 16 | (uint32_t) in[i + 1] << 8;
    out[o++] = B64URL[v >> 18];
    out[o++] = B64URL[(v >> 12) & 63];
    out[o++] = B64URL[(v >> 6) & 63];
  }
  out[o] = '\0';
  return o;
}

int b64url_decode(const char *in, size_t n, uint8_t *out, size_t cap) {
  while (n > 0 && in[n - 1] == '=') n--;
  if (n % 4 == 1) return -1;
  size_t need = n / 4 * 3 + (n % 4 == 0 ? 0 : n % 4 - 1);
  if (need > cap) return -1;
  size_t o = 0;
  uint32_t acc = 0;
  int bits = 0;
  for (size_t i = 0; i < n; i++) {
    int v = b64url_value(in[i]);
    if (v < 0) return -1;
    acc = (acc << 6) | (uint32_t) v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (uint8_t) (acc >> bits);
    }
  }
  return (int) o;
}

}  // namespace sendspin
