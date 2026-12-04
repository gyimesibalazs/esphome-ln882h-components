#include "ss_noise.h"

#include <cstring>

#include "ss_crypto.h"

namespace sendspin {

// SHA-256("sendspin-sentinel-psk-v1"), published in spec/connection.md.
const uint8_t SENTINEL_PSK[32] = {0x1b, 0x5e, 0x24, 0xdb, 0xc1, 0xae, 0xd9, 0x5f, 0xc2, 0xa5, 0xa3,
                                  0x38, 0xa9, 0x0c, 0x05, 0xdf, 0x44, 0xbd, 0x10, 0xf5, 0xec, 0x1f,
                                  0x4c, 0xd6, 0x6c, 0xbf, 0x86, 0x27, 0x27, 0x67, 0xb9, 0xd3};

void psk_id(const uint8_t psk[32], char out[44]) {
  static const char LABEL[] = "sendspin-psk-id-v1";
  Sha256 s;
  s.init();
  s.update(LABEL, sizeof(LABEL) - 1);
  s.update(psk, 32);
  uint8_t d[32];
  s.final(d);
  b64url_encode(d, 32, out);
}

size_t CipherState::encrypt(const uint8_t *pt, size_t len, uint8_t *out) {
  // Nonce 2^64-1 is reserved by Noise; reaching it ends the session.
  if (!valid || n == UINT64_MAX) return 0;
  size_t r = aead_encrypt(key, n, nullptr, 0, pt, len, out);
  n++;
  return r;
}

bool CipherState::decrypt(const uint8_t *ct, size_t len, uint8_t *out) {
  if (!valid || n == UINT64_MAX) return false;
  // A failed decrypt does not advance n, so a replayed or reordered message never authenticates.
  if (!aead_decrypt(key, n, nullptr, 0, ct, len, out)) return false;
  n++;
  return true;
}

void NoiseResponder::mix_hash(const uint8_t *d, size_t n) {
  Sha256 s;
  s.init();
  s.update(h_, 32);
  s.update(d, n);
  s.final(h_);
}

void NoiseResponder::mix_key(const uint8_t ikm[32]) {
  noise_hkdf(ck_, ikm, 32, ck_, k_, nullptr);
  n_ = 0;
}

void NoiseResponder::wipe_secrets() {
  secure_wipe(ck_, sizeof(ck_));
  secure_wipe(k_, sizeof(k_));
  secure_wipe(s_priv_, sizeof(s_priv_));
}

void NoiseResponder::start(const uint8_t s_priv[32], const uint8_t s_pub[32], const uint8_t rs_pub[32],
                           const uint8_t *prologue, size_t prologue_len) {
  // The protocol name is longer than 32 bytes, so h = SHA-256(name).
  static const char NAME[] = "Noise_KKpsk2_25519_ChaChaPoly_SHA256";
  sha256(NAME, sizeof(NAME) - 1, h_);
  memcpy(ck_, h_, 32);
  memset(k_, 0, 32);
  n_ = 0;
  memcpy(s_priv_, s_priv, 32);
  memcpy(rs_, rs_pub, 32);
  mix_hash(prologue, prologue_len);
  // KK pre-messages: initiator's static first, then the responder's.
  mix_hash(rs_pub, 32);
  mix_hash(s_pub, 32);
  phase_ = STARTED;
}

bool NoiseResponder::read_message1(const uint8_t *msg, size_t len, uint8_t *payload_out, size_t *payload_len) {
  if (phase_ != STARTED || len < 32 + 16) {
    wipe_secrets();
    phase_ = FAILED;
    return false;
  }
  uint8_t dh[32];
  bool ok = true;
  // e: with a psk modifier the ephemeral public key is also mixed into the chaining key.
  memcpy(re_, msg, 32);
  mix_hash(re_, 32);
  mix_key(re_);
  // es (responder side: DH(s, re)), then ss.
  ok = x25519(dh, s_priv_, re_) && ok;
  mix_key(dh);
  ok = x25519(dh, s_priv_, rs_) && ok;
  mix_key(dh);
  secure_wipe(dh, sizeof(dh));
  // DecryptAndHash: AD is h before the ciphertext is hashed in; hash first so the payload may alias msg.
  const uint8_t *ct = msg + 32;
  size_t ctlen = len - 32;
  uint8_t h_next[32];
  Sha256 s;
  s.init();
  s.update(h_, 32);
  s.update(ct, ctlen);
  s.final(h_next);
  ok = ok && aead_decrypt(k_, n_, h_, 32, ct, ctlen, payload_out);
  if (!ok) {
    wipe_secrets();
    phase_ = FAILED;
    return false;
  }
  n_++;
  memcpy(h_, h_next, 32);
  *payload_len = ctlen - 16;
  phase_ = GOT_MSG1;
  return true;
}

size_t NoiseResponder::write_message2(const uint8_t psk[32], const uint8_t *payload, size_t payload_len,
                                      uint8_t *out) {
  if (phase_ != GOT_MSG1) return 0;
  uint8_t e_priv[32], dh[32];
  bool ok = true;
  // The payload may alias out + 32: keep it in place until the encryption below.
  x25519_keypair(e_priv, out);
  mix_hash(out, 32);
  mix_key(out);  // psk modifier: e also feeds MixKey
  ok = x25519(dh, e_priv, re_) && ok;  // ee
  mix_key(dh);
  ok = x25519(dh, e_priv, rs_) && ok;  // se (responder side: DH(e, rs))
  mix_key(dh);
  secure_wipe(dh, sizeof(dh));
  secure_wipe(e_priv, sizeof(e_priv));
  if (!ok) {
    wipe_secrets();
    phase_ = FAILED;
    return 0;
  }
  // psk: MixKeyAndHash.
  uint8_t temp_h[32];
  noise_hkdf(ck_, psk, 32, ck_, temp_h, k_);
  n_ = 0;
  mix_hash(temp_h, 32);
  secure_wipe(temp_h, sizeof(temp_h));
  // EncryptAndHash.
  size_t ctlen = aead_encrypt(k_, n_, h_, 32, payload, payload_len, out + 32);
  n_++;
  mix_hash(out + 32, ctlen);
  phase_ = DONE;
  return 32 + ctlen;
}

void NoiseResponder::split(CipherState *rx, CipherState *tx) {
  if (phase_ != DONE) {
    rx->valid = tx->valid = false;
    return;
  }
  noise_hkdf(ck_, nullptr, 0, rx->key, tx->key, nullptr);
  rx->n = tx->n = 0;
  rx->valid = tx->valid = true;
  wipe_secrets();
  phase_ = IDLE;
}

void NoiseResponder::handshake_hash(uint8_t out[32]) const { memcpy(out, h_, 32); }

}  // namespace sendspin
