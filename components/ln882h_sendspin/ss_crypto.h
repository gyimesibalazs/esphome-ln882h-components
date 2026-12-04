// Crypto primitives for the Sendspin client: X25519, ChaCha20-Poly1305 (RFC 8439), SHA-256, HMAC-SHA256,
// the Noise HKDF, base64url and a platform random hook. Portable C++17, no heap.
#pragma once

#include <cstddef>
#include <cstdint>

namespace sendspin {

using RandomFn = void (*)(uint8_t *out, size_t len);
void set_random(RandomFn fn);  // must be set before any key generation
void random_bytes(uint8_t *out, size_t len);  // traps when no RandomFn is set

void x25519_keypair(uint8_t priv[32], uint8_t pub[32]);  // priv from random_bytes
void x25519_public(uint8_t pub[32], const uint8_t priv[32]);
bool x25519(uint8_t out[32], const uint8_t priv[32], const uint8_t peer_pub[32]);  // false: all-zero result

struct Sha256 {
  void init();
  void update(const void *d, size_t n);
  void final(uint8_t out[32]);
  uint32_t h_[8];
  uint64_t total_;
  uint8_t buf_[64];
  uint32_t buf_len_;
};
void sha256(const void *d, size_t n, uint8_t out[32]);
void hmac_sha256(const uint8_t *key, size_t klen, const void *d, size_t n, uint8_t out[32]);

// Noise HKDF (spec rev 34, section 4.3): two or three 32-byte outputs; o3 may be nullptr.
// Outputs may alias ck.
void noise_hkdf(const uint8_t ck[32], const uint8_t *ikm, size_t ikm_len, uint8_t o1[32], uint8_t o2[32],
                uint8_t *o3);

// AEAD with the Noise nonce layout (4 zero bytes, then the 64-bit counter little-endian). out = ciphertext || 16-byte tag.
size_t aead_encrypt(const uint8_t key[32], uint64_t n, const uint8_t *ad, size_t adlen, const uint8_t *pt,
                    size_t ptlen, uint8_t *out);  // returns ptlen + 16; in-place allowed
bool aead_decrypt(const uint8_t key[32], uint64_t n, const uint8_t *ad, size_t adlen, const uint8_t *ct,
                  size_t ctlen, uint8_t *out);  // out: ctlen - 16 bytes; in-place allowed

size_t b64url_encode(const uint8_t *in, size_t n, char *out);  // no padding, NUL-terminated, returns strlen
int b64url_decode(const char *in, size_t n, uint8_t *out, size_t cap);  // -1 on error; trailing '=' tolerated

void secure_wipe(void *p, size_t n);

}  // namespace sendspin
