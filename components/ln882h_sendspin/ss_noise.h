// Noise_KKpsk2_25519_ChaChaPoly_SHA256, responder side only (the Sendspin server is always the initiator).
// Noise spec rev 34. No heap. Peak stack of read_message1 / write_message2 is about 1.2 kB on a Cortex-M4 with
// -Os (GCC 10.3 call graph, `make arm-size` in tests/sendspin), plus whatever the RandomFn needs.
#pragma once

#include <cstddef>
#include <cstdint>

namespace sendspin {

struct CipherState {
  uint8_t key[32];
  uint64_t n;
  bool valid;
  size_t encrypt(const uint8_t *pt, size_t len, uint8_t *out);  // empty AD; returns len + 16
  bool decrypt(const uint8_t *ct, size_t len, uint8_t *out);    // false: auth failure (connection must close)
};

class NoiseResponder {  // one handshake; reusable via start()
 public:
  // prologue: client/init bytes || server/init bytes (first handshake) or the previous handshake hash (re-handshake)
  void start(const uint8_t s_priv[32], const uint8_t s_pub[32], const uint8_t rs_pub[32], const uint8_t *prologue,
             size_t prologue_len);
  // message 1 (-> e, es, ss). payload_out needs len - 48 bytes. false: malformed / auth failure.
  bool read_message1(const uint8_t *msg, size_t len, uint8_t *payload_out, size_t *payload_len);
  // message 2 (<- e, ee, se, psk). out needs 32 + payload_len + 16 bytes. Returns the length written, 0 on error.
  size_t write_message2(const uint8_t psk[32], const uint8_t *payload, size_t payload_len, uint8_t *out);
  void split(CipherState *rx, CipherState *tx);  // rx = server->client, tx = client->server
  void handshake_hash(uint8_t out[32]) const;

 private:
  enum Phase : uint8_t { IDLE, STARTED, GOT_MSG1, DONE, FAILED };
  void mix_hash(const uint8_t *d, size_t n);
  void mix_key(const uint8_t ikm[32]);
  void wipe_secrets();

  uint8_t ck_[32];
  uint8_t h_[32];
  uint8_t k_[32];
  uint64_t n_;
  uint8_t s_priv_[32];
  uint8_t rs_[32];
  uint8_t re_[32];
  Phase phase_ = IDLE;
};

extern const uint8_t SENTINEL_PSK[32];
void psk_id(const uint8_t psk[32], char out[44]);  // base64url(SHA-256("sendspin-psk-id-v1" || psk))

}  // namespace sendspin
