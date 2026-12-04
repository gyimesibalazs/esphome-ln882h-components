// Sendspin player client session (sans-IO): WebSocket upgrade, client/init, Noise KKpsk2 (responder) with PSK
// selection, hello / activate, clock sync, client/state, player streams into a PlaybackBuffer, server commands,
// re-handshake and the Pairing PSK flow. Plain C++17 plus ArduinoJson; no sockets, tasks or storage of its own:
// everything platform-specific goes through SessionHost.
//
// Threading: every Session method and every SessionHost callback runs on one task (the network task). The
// PlaybackBuffer is the only object shared with another task (the audio reader); it takes its own lock.
#pragma once

#include <cstddef>
#include <cstdint>

#include "ss_audio.h"
#include "ss_noise.h"
#include "ss_time_filter.h"
#include "ss_ws.h"

namespace sendspin {

// Pairing token (spec/pairing.md "Pairing Token"): "SP:" + version + base32 (RFC 4648, no padding, '2' -> '9').
// Returns the string length, 0 when cap is too small. Version 0 (client_key || pairing_psk) needs 108 bytes.
size_t encode_pairing_token(char version, const uint8_t *payload, size_t n, char *out, size_t cap);
constexpr size_t PAIRING_TOKEN_SIZE = 108;  // "SP:0" + 103 + NUL

enum class BlobId : uint8_t { IDENTITY_KEY = 0, PAIRING_PSK = 1, PAIRING_RECORDS = 2 };
enum class LogLevel : uint8_t { ERROR = 0, WARN, INFO, DEBUG, VERBOSE };

enum class Status : uint8_t {
  DISCONNECTED,  // no connection
  CONNECTING,    // TCP up, WebSocket / Noise / hello in progress
  WAITING,       // activated without the player role or without 'playback' (approval or pairing needed)
  PAIRING,       // a pairing activity is declared on the connection
  READY,         // player role and 'playback' active, no stream
  STREAMING,     // player stream active
};
const char *status_name(Status s);

// Persisted pairing records (spec: at least 5). The layout is the stored blob, so keep it stable.
struct PairingRecords {
  static constexpr int N = 5;
  static constexpr uint32_t MAGIC = 0x53535031;  // "SSP1"
  uint32_t magic;
  uint32_t last_used[N];  // 0: slot empty; larger = more recently used
  uint8_t server_id[N][32];
  uint8_t psk[N][32];
};

struct SessionConfig {
  const char *host = nullptr;
  uint16_t port = 8927;
  const char *path = "/sendspin";
  const char *name = "Sendspin player";  // client/hello name, <= 64 bytes UTF-8
  const char *product_name = nullptr;     // device_info (optional fields, <= 64 bytes each)
  const char *manufacturer = nullptr;
  const char *software_version = nullptr;
  const char *mac_address = nullptr;  // lowercase aa:bb:cc:dd:ee:ff
  bool unpaired_access = true;
  bool offer_16k = true;                 // supported_formats: 16 kHz first (if offered), then 48 kHz
  uint32_t buffer_capacity = 48000;      // bytes, see player buffer accounting
  uint16_t min_buffer_ms = 250;
  uint16_t required_lead_time_ms = 300;
  uint32_t handshake_timeout_ms = 30000;  // per expected message before the first server/activate
  uint32_t idle_timeout_ms = 30000;       // no data at all for this long while running: close
  uint32_t time_reply_timeout_ms = 1000;  // one client/time round trip; a timeout ends the burst (invalid)
  uint32_t pair_attempt_timeout_ms = 120000;
};

class SessionHost {
 public:
  virtual int64_t now_us() = 0;                              // monotonic local clock (also the playback clock)
  virtual bool send(const uint8_t *data, size_t len) = 0;   // raw TCP bytes; false: the connection is broken
  virtual void close() = 0;                                  // close the TCP connection soon (after feed returns)
  virtual bool load_blob(BlobId id, uint8_t *data, size_t len) = 0;  // false: nothing stored
  virtual bool save_blob(BlobId id, const uint8_t *data, size_t len) = 0;
  virtual void log(LogLevel level, const char *text) = 0;
  // Events (optional).
  virtual void on_status(Status /*status*/) {}
  virtual void on_stream(bool /*active*/, uint32_t /*sample_rate*/) {}  // player stream started / ended
  virtual void on_command(int /*volume*/, bool /*muted*/) {}   // the server changed volume or mute
  virtual void on_paired(const char * /*server_id*/) {}         // a pairing record was stored
  virtual void on_message(bool /*outgoing*/, const char * /*json*/, size_t /*len*/) {}  // every JSON message (debugging)

 protected:
  ~SessionHost() = default;
};

class Session {
 public:
  // rx_buf: WebSocket message buffer (largest message + 16; 16 kB covers a 150 ms 48 kHz mono chunk).
  // frag_buf: Sendspin fragment reassembly (JSON / audio delivered in fragments), may be small.
  // playback: may be null (audio is then discarded).
  Session(SessionHost *host, const SessionConfig &config, uint8_t *rx_buf, size_t rx_cap, uint8_t *frag_buf,
          size_t frag_cap, PlaybackBuffer *playback);

  // Loads or creates the identity key, the pairing PSK and the pairing records. Needs set_random() first.
  // Returns false if something could not be stored (the keys still work until reboot).
  bool init();
  const char *client_id() const { return this->client_id_; }
  size_t pairing_token(char *out, size_t cap) const;  // version-0 token, see encode_pairing_token
  int paired_servers() const;
  void forget_pairings();

  void connect();                                         // the TCP connection is up: start the WebSocket upgrade
  void feed(const uint8_t *data, size_t n, int64_t rx_us);  // received bytes; rx_us = when they arrived
  void poll();                                            // timers; call at least every 50 ms
  void disconnected();                                    // the TCP connection is gone (any reason)
  bool connected() const { return this->phase_ != CLOSED && this->phase_ != IDLE; }
  void goodbye(const char *reason);  // client/goodbye (if the encrypted channel is up) then close
  // Reason of the goodbye that ended the last connection (nullptr: none). After 'unauthorized', 'pairing_required'
  // and 'unpaired' the spec says not to reconnect automatically.
  const char *last_goodbye() const { return this->last_goodbye_; }

  // Local state, reported to the server in client/state.
  void set_available(bool available);
  void set_volume(int volume);  // 0..100
  void set_muted(bool muted);
  bool available() const { return this->available_; }
  int volume() const { return this->volume_; }
  bool muted() const { return this->muted_; }

  Status status() const { return this->status_; }
  bool stream_active() const { return this->stream_active_; }
  uint32_t sample_rate() const { return this->rate_; }
  const SendspinTimeFilter &time_filter() const { return this->filter_; }
  uint32_t audio_chunks() const { return this->audio_chunks_; }
  uint32_t discarded_chunks() const { return this->discarded_chunks_; }

 private:
  enum Phase : uint8_t { IDLE, WS_OPENING, WAIT_SERVER_INIT, WAIT_NOISE1, WAIT_HELLO, WAIT_ACTIVATE, RUNNING, CLOSED };
  enum PskKind : uint8_t { PSK_NONE, PSK_LT, PSK_PR, PSK_SN };
  enum PairState : uint8_t { PAIR_NONE, PAIR_FINALIZE_SENT, PAIR_ABORTED };

  void log_(LogLevel level, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
  void reset_connection_();
  void fail_(const char *why);  // silent close (no further message)
  void end_stream_();
  void update_status_();

  // output
  bool send_frame_(uint8_t opcode, uint8_t *payload, size_t len);  // payload is masked in place
  bool send_text_(const char *json, size_t len);
  bool send_json_(const char *json, size_t len);  // encrypted, binary type 0
  template<typename Doc> bool send_doc_(const Doc &doc, bool encrypted);
  void send_client_init_();
  void send_client_hello_();
  void send_time_request_();
  void maybe_send_state_(bool force);
  void send_pair_abort_(const char *reason);
  void send_goodbye_(const char *reason);

  // input
  void on_ws_message_(const WsMessage &m, int64_t rx_us);
  void on_binary_(uint8_t type, const uint8_t *p, size_t len, int64_t rx_us);
  void on_message_(uint8_t type, const uint8_t *p, size_t len, int64_t rx_us);
  void on_cleartext_(const char *text, size_t len);
  void on_json_(const char *text, size_t len, int64_t rx_us);
  void on_audio_(const uint8_t *p, size_t len, int64_t rx_us);
  template<typename Obj> void on_activate_(const Obj &payload);
  template<typename Obj> void on_time_(const Obj &payload, int64_t rx_us);
  template<typename Obj> void on_stream_start_(const Obj &payload);
  template<typename Obj> void on_stream_clear_(const Obj &payload);
  template<typename Obj> void on_stream_end_(const Obj &payload);
  template<typename Obj> void on_command_(const Obj &payload);
  void on_rehandshake_(const char *data, size_t len);
  bool handshake_(const char *data_b64, size_t len, bool initial, uint8_t *msg2, size_t *msg2_len);
  bool select_psk_(const uint8_t *payload, size_t len, bool initial, uint8_t psk[32]);
  void on_pair_finalize_();
  void store_record_(const uint8_t server_id[32], const uint8_t psk[32]);
  void save_records_();
  bool allowed_set_(bool playback, bool pairing, bool unpaired_access) const;
  void write_pcm_(int64_t local_us, const uint8_t *le, size_t samples, int64_t now);
  void filter_updated_();

  SessionHost *host_;
  SessionConfig cfg_;
  PlaybackBuffer *pb_;
  WsClient ws_;
  uint8_t *frag_buf_;
  size_t frag_cap_;

  // identity
  uint8_t priv_[32];
  uint8_t pub_[32];
  char client_id_[44];
  uint8_t ppsk_[32];
  PairingRecords recs_;

  // connection
  Phase phase_ = IDLE;
  int64_t deadline_us_ = 0;
  int64_t last_rx_us_ = 0;
  uint8_t prologue_[512];
  size_t client_init_len_ = 0;
  size_t prologue_len_ = 0;
  uint8_t server_pub_[32];
  NoiseResponder noise_;
  CipherState rx_{}, tx_{};
  PskKind psk_kind_ = PSK_NONE;
  int psk_record_ = -1;

  // activation
  bool activated_ = false;
  bool rehs_ = false;  // between a re-handshake's message 1 and the following server/activate
  bool act_playback_ = false, act_pairing_ = false;
  bool roles_nonempty_ = false;  // persisted active_roles non-empty
  bool player_role_ = false;     // player@v1 in the persisted active_roles

  // pairing
  PairState pair_state_ = PAIR_NONE;
  uint32_t pairing_index_ = 0;
  uint8_t pending_psk_[32];
  int64_t pair_deadline_us_ = 0;

  // fragments
  bool frag_active_ = false, frag_discard_ = false;
  uint8_t frag_type_ = 0;
  size_t frag_len_ = 0;

  // clock sync
  SendspinTimeFilter filter_;
  bool time_waiting_ = false;
  int64_t time_t1_ = 0, time_deadline_us_ = 0, next_burst_us_ = 0;
  int burst_n_ = 0;
  int64_t best_meas_ = 0, best_err_ = 0, best_t4_ = 0;

  // state
  bool available_ = true;
  int volume_ = 60;
  bool muted_ = false;
  bool state_sent_ = false, state_player_ = false, sent_available_ = false, sent_muted_ = false;
  int sent_volume_ = -1;
  Status status_ = Status::DISCONNECTED;
  const char *last_goodbye_ = nullptr;

  // stream
  bool stream_active_ = false;
  uint32_t rate_ = 0;  // 0: no stream or a format we cannot play
  Decimator3 dec_;
  uint32_t dec_phase_ = 0;  // 48 kHz inputs since dec_.reset() modulo 3
  bool have_ref_ = false;
  int64_t ref_server_us_ = 0, ref_local_us_ = 0;
  uint32_t audio_chunks_ = 0, discarded_chunks_ = 0;
  int16_t pcm_in_[480];
  int16_t pcm_out_[256];

  uint8_t tx_buf_[1280];
};

}  // namespace sendspin
