#include "ss_session.h"

#include <ArduinoJson.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "ss_crypto.h"

static_assert(ARDUINOJSON_USE_LONG_LONG, "int64 timestamps need ARDUINOJSON_USE_LONG_LONG");

namespace sendspin {

namespace {

constexpr int BURST_SIZE = 8;               // spec: a valid burst has at least 8 exchanges
constexpr int64_t BURST_FAST_US = 1000000;  // until the filter has a few bursts
constexpr int64_t BURST_SLOW_US = 5000000;  // spec: bursts start at most 10 s apart
constexpr int FAST_BURSTS = 10;
constexpr int64_t SHIFT_MIN_US = 300;  // re-anchor queued audio when the mapping moved more than this
constexpr uint8_t MSG_JSON = 0, MSG_FRAGMENT = 1, MSG_AUDIO = 4;
constexpr size_t AUDIO_HEADER = 12;  // after the type byte: int64 timestamp, uint32 send_ahead

const char PLAYER_ROLE[] = "player@v1";

bool str_eq(const char *a, const char *b) { return a != nullptr && b != nullptr && std::strcmp(a, b) == 0; }

int64_t rd_be64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++)
    v = (v << 8) | p[i];
  return static_cast<int64_t>(v);
}

bool is_b64url_43(const char *s) {
  if (s == nullptr || std::strlen(s) != 43)
    return false;
  for (int i = 0; i < 43; i++) {
    char c = s[i];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
      return false;
  }
  return true;
}

// "roles" of stream/clear and stream/end: absent = every stream, else must name the player.
bool targets_player(JsonObjectConst payload, bool *malformed) {
  JsonVariantConst roles = payload["roles"];
  *malformed = false;
  if (roles.isNull())
    return true;
  if (!roles.is<JsonArrayConst>() || roles.as<JsonArrayConst>().size() == 0) {
    *malformed = true;
    return false;
  }
  for (JsonVariantConst r : roles.as<JsonArrayConst>())
    if (str_eq(r.as<const char *>(), "player"))
      return true;
  return false;
}

}  // namespace

const char *status_name(Status s) {
  switch (s) {
    case Status::DISCONNECTED:
      return "disconnected";
    case Status::CONNECTING:
      return "connecting";
    case Status::WAITING:
      return "waiting for approval";
    case Status::PAIRING:
      return "pairing";
    case Status::READY:
      return "ready";
    case Status::STREAMING:
      return "streaming";
  }
  return "?";
}

size_t encode_pairing_token(char version, const uint8_t *payload, size_t n, char *out, size_t cap) {
  static const char ALPHABET[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ934567";  // RFC 4648 base32 with '2' written as '9'
  size_t body = (n * 8 + 4) / 5;
  if (cap < 4 + body + 1)
    return 0;
  out[0] = 'S';
  out[1] = 'P';
  out[2] = ':';
  out[3] = version;
  size_t o = 4;
  uint32_t acc = 0;
  int bits = 0;
  for (size_t i = 0; i < n; i++) {
    acc = (acc << 8) | payload[i];
    bits += 8;
    while (bits >= 5) {
      out[o++] = ALPHABET[(acc >> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0)
    out[o++] = ALPHABET[(acc << (5 - bits)) & 31];
  out[o] = 0;
  return o;
}

Session::Session(SessionHost *host, const SessionConfig &config, uint8_t *rx_buf, size_t rx_cap, uint8_t *frag_buf,
                 size_t frag_cap, PlaybackBuffer *playback)
    : host_(host), cfg_(config), pb_(playback), ws_(rx_buf, rx_cap), frag_buf_(frag_buf), frag_cap_(frag_cap) {
  std::memset(&this->recs_, 0, sizeof(this->recs_));
  this->client_id_[0] = 0;
}

void Session::log_(LogLevel level, const char *fmt, ...) {
  char buf[200];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  this->host_->log(level, buf);
}

bool Session::init() {
  bool ok = true;
  if (!this->host_->load_blob(BlobId::IDENTITY_KEY, this->priv_, 32)) {
    x25519_keypair(this->priv_, this->pub_);
    ok &= this->host_->save_blob(BlobId::IDENTITY_KEY, this->priv_, 32);
    this->log_(LogLevel::INFO, "new identity key");
  }
  x25519_public(this->pub_, this->priv_);
  b64url_encode(this->pub_, 32, this->client_id_);
  if (!this->host_->load_blob(BlobId::PAIRING_PSK, this->ppsk_, 32)) {
    random_bytes(this->ppsk_, 32);
    ok &= this->host_->save_blob(BlobId::PAIRING_PSK, this->ppsk_, 32);
    this->log_(LogLevel::INFO, "new pairing PSK");
  }
  if (!this->host_->load_blob(BlobId::PAIRING_RECORDS, reinterpret_cast<uint8_t *>(&this->recs_),
                              sizeof(this->recs_)) ||
      this->recs_.magic != PairingRecords::MAGIC) {
    std::memset(&this->recs_, 0, sizeof(this->recs_));
    this->recs_.magic = PairingRecords::MAGIC;
  }
  return ok;
}

size_t Session::pairing_token(char *out, size_t cap) const {
  uint8_t payload[64];
  std::memcpy(payload, this->pub_, 32);
  std::memcpy(payload + 32, this->ppsk_, 32);
  size_t n = encode_pairing_token('0', payload, 64, out, cap);
  secure_wipe(payload, sizeof(payload));
  return n;
}

int Session::paired_servers() const {
  int n = 0;
  for (int i = 0; i < PairingRecords::N; i++)
    n += this->recs_.last_used[i] != 0;
  return n;
}

void Session::forget_pairings() {
  std::memset(&this->recs_, 0, sizeof(this->recs_));
  this->recs_.magic = PairingRecords::MAGIC;
  this->save_records_();
}

void Session::save_records_() {
  if (!this->host_->save_blob(BlobId::PAIRING_RECORDS, reinterpret_cast<const uint8_t *>(&this->recs_),
                              sizeof(this->recs_)))
    this->log_(LogLevel::ERROR, "pairing records could not be saved");
}

// ---------------------------------------------------------------------------------------------------------------
// Connection lifecycle

void Session::reset_connection_() {
  this->ws_.reset();
  this->deadline_us_ = 0;
  this->prologue_len_ = 0;
  this->client_init_len_ = 0;
  secure_wipe(&this->rx_, sizeof(this->rx_));
  secure_wipe(&this->tx_, sizeof(this->tx_));
  this->psk_kind_ = PSK_NONE;
  this->psk_record_ = -1;
  this->activated_ = false;
  this->rehs_ = false;
  this->act_playback_ = this->act_pairing_ = false;
  this->roles_nonempty_ = this->player_role_ = false;
  this->pair_state_ = PAIR_NONE;
  this->pairing_index_ = 0;
  secure_wipe(this->pending_psk_, 32);
  this->frag_active_ = false;
  this->frag_len_ = 0;
  this->filter_.reset();
  this->time_waiting_ = false;
  this->next_burst_us_ = 0;
  this->burst_n_ = 0;
  this->state_sent_ = false;
  this->sent_volume_ = -1;
  this->end_stream_();
}

void Session::connect() {
  this->reset_connection_();
  this->last_goodbye_ = nullptr;
  int64_t now = this->host_->now_us();
  this->last_rx_us_ = now;
  char req[384];
  size_t n = this->ws_.build_request(this->cfg_.host, this->cfg_.port, this->cfg_.path, req, sizeof(req));
  if (n == 0) {
    this->log_(LogLevel::ERROR, "WebSocket request does not fit");
    this->phase_ = CLOSED;
    this->host_->close();
    return;
  }
  this->phase_ = WS_OPENING;
  this->deadline_us_ = now + static_cast<int64_t>(this->cfg_.handshake_timeout_ms) * 1000;
  this->update_status_();
  if (!this->host_->send(reinterpret_cast<const uint8_t *>(req), n))
    this->fail_("send failed");
}

void Session::fail_(const char *why) {
  if (this->phase_ == CLOSED || this->phase_ == IDLE)
    return;
  this->log_(LogLevel::WARN, "closing: %s", why);
  this->phase_ = CLOSED;
  this->end_stream_();
  this->update_status_();
  this->host_->close();
}

void Session::disconnected() {
  if (this->phase_ != CLOSED && this->phase_ != IDLE)
    this->log_(LogLevel::INFO, "connection lost");
  this->phase_ = IDLE;
  this->reset_connection_();
  secure_wipe(&this->noise_, sizeof(this->noise_));
  this->update_status_();
}

void Session::goodbye(const char *reason) {
  if (this->phase_ == CLOSED || this->phase_ == IDLE)
    return;
  if (this->phase_ >= WAIT_HELLO)
    this->send_goodbye_(reason);
  uint8_t buf[14 + 2];
  buf[14] = 0x03;  // 1000 normal closure
  buf[15] = 0xe8;
  this->send_frame_(WsClient::OP_CLOSE, buf + 14, 2);
  this->log_(LogLevel::INFO, "goodbye (%s)", reason);
  this->last_goodbye_ = reason;
  this->phase_ = CLOSED;
  this->end_stream_();
  this->update_status_();
  this->host_->close();
}

void Session::end_stream_() {
  bool was = this->stream_active_;
  this->stream_active_ = false;
  this->rate_ = 0;
  this->have_ref_ = false;
  if (this->pb_ != nullptr)
    this->pb_->clear();
  if (was)
    this->host_->on_stream(false, 0);
}

void Session::update_status_() {
  Status s;
  if (this->phase_ == IDLE || this->phase_ == CLOSED)
    s = Status::DISCONNECTED;
  else if (!this->activated_)
    s = Status::CONNECTING;
  else if (this->stream_active_)
    s = Status::STREAMING;
  else if ((this->act_pairing_ && this->pair_state_ != PAIR_ABORTED) || this->pair_state_ == PAIR_FINALIZE_SENT)
    s = Status::PAIRING;
  else if (this->player_role_ && this->act_playback_)
    s = Status::READY;
  else
    s = Status::WAITING;
  if (s != this->status_) {
    this->status_ = s;
    this->log_(LogLevel::INFO, "status: %s", status_name(s));
    this->host_->on_status(s);
  }
}

void Session::poll() {
  if (this->phase_ == IDLE || this->phase_ == CLOSED)
    return;
  int64_t now = this->host_->now_us();
  if (this->phase_ != RUNNING) {
    if (now - this->deadline_us_ > 0)
      this->fail_("handshake timeout");
    return;
  }
  if (now - this->last_rx_us_ > static_cast<int64_t>(this->cfg_.idle_timeout_ms) * 1000) {
    this->fail_("no data from the server");
    return;
  }
  if (this->pair_state_ == PAIR_FINALIZE_SENT && now - this->pair_deadline_us_ > 0) {
    this->log_(LogLevel::WARN, "pairing attempt timed out");
    this->send_pair_abort_("attempt_timeout");
    secure_wipe(this->pending_psk_, 32);
    this->pair_state_ = PAIR_ABORTED;
    this->update_status_();
  }
  if (this->rehs_)
    return;
  if (this->time_waiting_) {
    if (now - this->time_deadline_us_ > 0) {
      this->time_waiting_ = false;  // the burst ends here and is not valid
      this->next_burst_us_ = now + BURST_FAST_US;
      this->log_(LogLevel::DEBUG, "server/time timeout after %d replies", this->burst_n_);
    }
  } else if (now - this->next_burst_us_ >= 0) {
    this->burst_n_ = 0;
    this->best_err_ = 0;
    this->send_time_request_();
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Output

bool Session::send_frame_(uint8_t opcode, uint8_t *payload, size_t len) {
  uint8_t hdr[14], mask[4];
  size_t hl = this->ws_.build_header(opcode, len, hdr, mask);
  WsClient::mask_payload(payload, len, mask);
  std::memcpy(payload - hl, hdr, hl);
  if (!this->host_->send(payload - hl, hl + len)) {
    this->fail_("send failed");
    return false;
  }
  return true;
}

template<typename Doc> bool Session::send_doc_(const Doc &doc, bool encrypted) {
  uint8_t *body = this->tx_buf_ + 15;  // 14 bytes for the frame header, 1 for the binary message type
  const size_t cap = sizeof(this->tx_buf_) - 15 - 16;
  size_t need = measureJson(doc);
  if (need >= cap) {
    this->log_(LogLevel::ERROR, "outgoing message too large (%u bytes)", static_cast<unsigned>(need));
    this->fail_("message too large");
    return false;
  }
  size_t n = serializeJson(doc, reinterpret_cast<char *>(body), cap);
  this->host_->on_message(true, reinterpret_cast<const char *>(body), n);
  if (!encrypted)
    return this->send_frame_(WsClient::OP_TEXT, body, n);
  uint8_t *pt = body - 1;
  pt[0] = MSG_JSON;
  size_t ct = this->tx_.encrypt(pt, n + 1, pt);
  return this->send_frame_(WsClient::OP_BINARY, pt, ct);
}

void Session::send_client_init_() {
  // The exact bytes are part of the prologue, so they are built here once and kept.
  char *p = reinterpret_cast<char *>(this->tx_buf_ + 14);
  int n = snprintf(p, sizeof(this->tx_buf_) - 14,
                   "{\"type\":\"client/init\",\"payload\":{\"client_id\":\"%s\",\"version\":1,"
                   "\"suite\":\"25519_ChaChaPoly_SHA256\"}}",
                   this->client_id_);
  std::memcpy(this->prologue_, p, n);
  this->client_init_len_ = n;
  this->host_->on_message(true, p, n);
  this->send_frame_(WsClient::OP_TEXT, this->tx_buf_ + 14, n);
}

void Session::send_client_hello_() {
  JsonDocument d;
  d["type"] = "client/hello";
  JsonObject p = d["payload"].to<JsonObject>();
  p["name"] = this->cfg_.name;
  JsonObject di = p["device_info"].to<JsonObject>();
  if (this->cfg_.product_name != nullptr)
    di["product_name"] = this->cfg_.product_name;
  if (this->cfg_.manufacturer != nullptr)
    di["manufacturer"] = this->cfg_.manufacturer;
  if (this->cfg_.software_version != nullptr)
    di["software_version"] = this->cfg_.software_version;
  if (this->cfg_.mac_address != nullptr)
    di["mac_address"] = this->cfg_.mac_address;
  p["supported_roles"].to<JsonArray>().add(PLAYER_ROLE);
  JsonObject ps = p["player@v1_support"].to<JsonObject>();
  JsonArray fm = ps["supported_formats"].to<JsonArray>();
  const uint32_t rates[2] = {16000, 48000};
  for (uint32_t r : rates) {
    if (r == 16000 && !this->cfg_.offer_16k)
      continue;
    JsonObject f = fm.add<JsonObject>();
    f["codec"] = "pcm";
    f["channels"] = 1;
    f["sample_rate"] = r;
    f["bit_depth"] = 16;
  }
  ps["buffer_capacity"] = this->cfg_.buffer_capacity;
  p["supported_pair_methods"]["pairing_psk"]["locations"].to<JsonArray>().add("operator");
  p["unpaired_access"]["enabled"] = this->cfg_.unpaired_access;
  this->send_doc_(d, true);
}

void Session::send_time_request_() {
  JsonDocument d;
  d["type"] = "client/time";
  this->time_t1_ = this->host_->now_us();
  d["payload"]["client_transmitted"] = this->time_t1_;
  this->time_waiting_ = true;
  this->time_deadline_us_ = this->time_t1_ + static_cast<int64_t>(this->cfg_.time_reply_timeout_ms) * 1000;
  this->send_doc_(d, true);
}

void Session::maybe_send_state_(bool force) {
  if (this->phase_ != RUNNING || this->rehs_ || !this->activated_)
    return;
  if (this->filter_.count() < 1)
    return;  // the initial client/state waits for the first clock-filter update
  bool player = this->player_role_;
  if (!force && this->state_sent_ && player == this->state_player_ && this->available_ == this->sent_available_ &&
      (!player || (this->volume_ == this->sent_volume_ && this->muted_ == this->sent_muted_)))
    return;
  JsonDocument d;
  d["type"] = "client/state";
  JsonObject p = d["payload"].to<JsonObject>();
  p["available"] = this->available_;
  if (player) {
    JsonObject pl = p["player"].to<JsonObject>();
    pl["volume"] = this->volume_;
    pl["muted"] = this->muted_;
    pl["output_delay_ms"] = 0;
    pl["required_lead_time_ms"] = this->cfg_.required_lead_time_ms;
    pl["min_buffer_ms"] = this->cfg_.min_buffer_ms;
    JsonArray sc = pl["supported_commands"].to<JsonArray>();
    sc.add("volume");
    sc.add("mute");
  }
  if (!this->send_doc_(d, true))
    return;
  this->state_sent_ = true;
  this->state_player_ = player;
  this->sent_available_ = this->available_;
  this->sent_volume_ = this->volume_;
  this->sent_muted_ = this->muted_;
}

void Session::send_pair_abort_(const char *reason) {
  JsonDocument d;
  d["type"] = "pair/abort";
  d["payload"]["reason"] = reason;
  this->send_doc_(d, true);
}

void Session::send_goodbye_(const char *reason) {
  JsonDocument d;
  d["type"] = "client/goodbye";
  d["payload"]["reason"] = reason;
  this->send_doc_(d, true);
}

// ---------------------------------------------------------------------------------------------------------------
// Local state

void Session::set_available(bool available) {
  if (available == this->available_)
    return;
  this->available_ = available;
  if (!available && this->pb_ != nullptr)
    this->pb_->clear();  // incoming audio is discarded until available again
  this->maybe_send_state_(false);
}

void Session::set_volume(int volume) {
  volume = volume < 0 ? 0 : (volume > 100 ? 100 : volume);
  if (volume == this->volume_)
    return;
  this->volume_ = volume;
  this->maybe_send_state_(false);
}

void Session::set_muted(bool muted) {
  if (muted == this->muted_)
    return;
  this->muted_ = muted;
  this->maybe_send_state_(false);
}

// ---------------------------------------------------------------------------------------------------------------
// Input

void Session::feed(const uint8_t *data, size_t n, int64_t rx_us) {
  if (n > 0)
    this->last_rx_us_ = rx_us;
  while (n > 0 && (this->phase_ != IDLE && this->phase_ != CLOSED)) {
    if (this->phase_ == WS_OPENING) {
      bool done = false;
      size_t c = this->ws_.feed_handshake(data, n, &done);
      if (this->ws_.error()) {
        this->fail_("WebSocket upgrade rejected");
        return;
      }
      data += c;
      n -= c;
      if (!done) {
        if (c == 0)
          return;
        continue;
      }
      this->log_(LogLevel::DEBUG, "WebSocket open");
      this->phase_ = WAIT_SERVER_INIT;
      this->send_client_init_();
      continue;
    }
    WsMessage m{};
    size_t c = this->ws_.feed(data, n, &m);
    if (this->ws_.error()) {
      this->fail_("WebSocket protocol error or message too large");
      return;
    }
    data += c;
    n -= c;
    if (m.kind != WsMessage::NONE)
      this->on_ws_message_(m, rx_us);
    else if (c == 0)
      return;
  }
}

void Session::on_ws_message_(const WsMessage &m, int64_t rx_us) {
  switch (m.kind) {
    case WsMessage::PING: {
      uint8_t buf[14 + 125];
      std::memcpy(buf + 14, m.data, m.len);
      this->send_frame_(WsClient::OP_PONG, buf + 14, m.len);
      return;
    }
    case WsMessage::PONG:
    case WsMessage::NONE:
      return;
    case WsMessage::CLOSE:
      this->log_(LogLevel::INFO, "server closed the WebSocket (code %u)",
                 m.len >= 2 ? static_cast<unsigned>(m.data[0] << 8 | m.data[1]) : 0u);
      this->fail_("closed by the server");
      return;
    case WsMessage::TEXT:
      if (this->phase_ == WAIT_SERVER_INIT || this->phase_ == WAIT_NOISE1)
        this->on_cleartext_(reinterpret_cast<const char *>(m.data), m.len);
      else
        this->fail_("cleartext message in transport mode");
      return;
    case WsMessage::BINARY: {
      if (this->phase_ < WAIT_HELLO) {
        this->fail_("binary message before the handshake");
        return;
      }
      if (m.len < 16 || !this->rx_.decrypt(m.data, m.len, m.data)) {
        this->fail_("transport message does not authenticate");
        return;
      }
      size_t len = m.len - 16;
      if (len == 0) {
        this->fail_("empty binary message");
        return;
      }
      this->on_binary_(m.data[0], m.data + 1, len - 1, rx_us);
      return;
    }
  }
}

void Session::on_binary_(uint8_t type, const uint8_t *p, size_t len, int64_t rx_us) {
  if (type != MSG_FRAGMENT) {
    if (this->frag_active_) {
      this->fail_("message inside a fragmented message");
      return;
    }
    this->on_message_(type, p, len, rx_us);
    return;
  }
  if (len < 1) {
    this->fail_("fragment without flags");
    return;
  }
  uint8_t flags = p[0];
  if (flags & 0xFC) {
    this->fail_("fragment with reserved flags");
    return;
  }
  const uint8_t *d;
  size_t dl;
  if (flags & 2) {
    if (this->frag_active_ || len < 2 || p[1] == MSG_FRAGMENT) {
      this->fail_("malformed first fragment");
      return;
    }
    this->frag_active_ = true;
    this->frag_type_ = p[1];
    this->frag_len_ = 0;
    // types we do not implement are tracked but not stored
    this->frag_discard_ = !(p[1] == MSG_JSON || p[1] == MSG_AUDIO);
    d = p + 2;
    dl = len - 2;
  } else {
    if (!this->frag_active_) {
      this->fail_("continuation fragment without a first fragment");
      return;
    }
    d = p + 1;
    dl = len - 1;
  }
  if (!this->frag_discard_) {
    if (this->frag_len_ + dl > this->frag_cap_) {
      this->fail_("fragmented message exceeds the reassembly buffer");
      return;
    }
    std::memcpy(this->frag_buf_ + this->frag_len_, d, dl);
    this->frag_len_ += dl;
  }
  if (flags & 1) {
    this->frag_active_ = false;
    if (!this->frag_discard_)
      this->on_message_(this->frag_type_, this->frag_buf_, this->frag_len_, rx_us);
  }
}

void Session::on_message_(uint8_t type, const uint8_t *p, size_t len, int64_t rx_us) {
  if (type == MSG_JSON) {
    this->on_json_(reinterpret_cast<const char *>(p), len, rx_us);
    return;
  }
  if (!this->activated_) {
    this->fail_("binary data before server/activate");
    return;
  }
  if (type == MSG_AUDIO) {
    if (len < AUDIO_HEADER) {
      this->fail_("audio message shorter than 13 bytes");
      return;
    }
    this->on_audio_(p, len, rx_us);
  }
  // other types: not implemented, ignored
}

void Session::on_cleartext_(const char *text, size_t len) {
  this->host_->on_message(false, text, len);
  JsonDocument doc;
  if (deserializeJson(doc, text, len) || !doc["type"].is<const char *>() || !doc["payload"].is<JsonObjectConst>()) {
    this->fail_("malformed cleartext message");
    return;
  }
  const char *type = doc["type"];
  JsonObjectConst p = doc["payload"];
  int64_t now = this->host_->now_us();
  if (this->phase_ == WAIT_SERVER_INIT) {
    if (str_eq(type, "server/error")) {
      this->log_(LogLevel::ERROR, "server/error: %s", p["reason"].as<const char *>() ? p["reason"].as<const char *>()
                                                                                      : "?");
      this->fail_("init rejected");
      return;
    }
    const char *sid = p["server_id"];
    if (!str_eq(type, "server/init") || !p["version"].is<int>() || p["version"].as<int>() != 1 ||
        !is_b64url_43(sid) || b64url_decode(sid, 43, this->server_pub_, 32) != 32) {
      this->fail_("bad server/init");
      return;
    }
    if (this->client_init_len_ + len > sizeof(this->prologue_)) {
      this->fail_("server/init too long");
      return;
    }
    std::memcpy(this->prologue_ + this->client_init_len_, text, len);  // the bytes as received
    this->prologue_len_ = this->client_init_len_ + len;
    this->phase_ = WAIT_NOISE1;
    this->deadline_us_ = now + static_cast<int64_t>(this->cfg_.handshake_timeout_ms) * 1000;
    return;
  }
  // WAIT_NOISE1
  const char *data = p["data"];
  if (!str_eq(type, "noise/handshake") || data == nullptr) {
    this->fail_("expected noise/handshake");
    return;
  }
  uint8_t msg2[64];
  size_t m2 = 0;
  if (!this->handshake_(data, std::strlen(data), true, msg2, &m2))
    return;
  char b64[100];
  b64url_encode(msg2, m2, b64);
  JsonDocument d;
  d["type"] = "noise/handshake";
  d["payload"]["data"] = b64;
  if (!this->send_doc_(d, false))
    return;
  this->noise_.split(&this->rx_, &this->tx_);
  this->phase_ = WAIT_HELLO;
  this->deadline_us_ = now + static_cast<int64_t>(this->cfg_.handshake_timeout_ms) * 1000;
}

// Noise message 1 -> PSK choice -> message 2. On failure the connection is already closed.
bool Session::handshake_(const char *data_b64, size_t len, bool initial, uint8_t *msg2, size_t *msg2_len) {
  uint8_t msg1[256];
  int m1 = b64url_decode(data_b64, len, msg1, sizeof(msg1));
  if (m1 < 48 + 2) {
    this->fail_("malformed noise message 1");
    return false;
  }
  if (initial) {
    this->noise_.start(this->priv_, this->pub_, this->server_pub_, this->prologue_, this->prologue_len_);
  } else {
    uint8_t h[32];
    this->noise_.handshake_hash(h);  // prologue of a re-handshake: the previous handshake hash
    this->noise_.start(this->priv_, this->pub_, this->server_pub_, h, 32);
  }
  uint8_t payload[256];
  size_t pl = 0;
  if (!this->noise_.read_message1(msg1, static_cast<size_t>(m1), payload, &pl)) {
    this->fail_("noise message 1 does not authenticate");
    return false;
  }
  uint8_t psk[32];
  if (!this->select_psk_(payload, pl, initial, psk))
    return false;
  *msg2_len = this->noise_.write_message2(psk, reinterpret_cast<const uint8_t *>("{}"), 2, msg2);
  secure_wipe(psk, 32);
  if (*msg2_len == 0) {
    this->fail_("noise message 2 failed");
    return false;
  }
  this->pairing_index_ = 0;  // counted per handshake
  return true;
}

bool Session::select_psk_(const uint8_t *payload, size_t len, bool initial, uint8_t psk[32]) {
  this->host_->on_message(false, reinterpret_cast<const char *>(payload), len);
  JsonDocument doc;
  if (deserializeJson(doc, reinterpret_cast<const char *>(payload), len) || !doc.is<JsonObjectConst>()) {
    this->fail_("malformed noise payload");
    return false;
  }
  const char *id = doc["psk_id"];
  const char *cat = doc["psk_category"];
  PskKind kind = str_eq(cat, "lt") ? PSK_LT : str_eq(cat, "pr") ? PSK_PR : str_eq(cat, "sn") ? PSK_SN : PSK_NONE;
  if (!is_b64url_43(id) || kind == PSK_NONE) {
    this->fail_("malformed noise payload");
    return false;
  }
  char cand[44];
  int record = -1;
  bool hit = false;
  if (kind == PSK_LT) {
    for (int i = 0; i < PairingRecords::N && !hit; i++) {
      if (this->recs_.last_used[i] == 0)
        continue;
      psk_id(this->recs_.psk[i], cand);
      if (std::strcmp(cand, id) == 0) {
        if (std::memcmp(this->recs_.server_id[i], this->server_pub_, 32) != 0) {
          this->fail_("long-term PSK belongs to another server");  // misbinding: no fallback
          return false;
        }
        hit = true;
        record = i;
        std::memcpy(psk, this->recs_.psk[i], 32);
      }
    }
  } else if (kind == PSK_PR) {
    psk_id(this->ppsk_, cand);
    if (std::strcmp(cand, id) == 0) {
      hit = true;
      std::memcpy(psk, this->ppsk_, 32);
    }
  } else {
    psk_id(SENTINEL_PSK, cand);
    hit = std::strcmp(cand, id) == 0;
  }
  if (!hit) {
    if (!initial) {
      this->fail_("unknown PSK in a re-handshake");
      return false;
    }
    this->log_(LogLevel::WARN, "PSK (%s) not found: Sentinel fallback (credential mismatch)", cat);
    kind = PSK_SN;
  }
  if (kind == PSK_SN)
    std::memcpy(psk, SENTINEL_PSK, 32);
  this->psk_kind_ = kind;
  this->psk_record_ = record;
  if (record >= 0) {
    uint32_t top = 0;
    for (int i = 0; i < PairingRecords::N; i++)
      top = this->recs_.last_used[i] > top ? this->recs_.last_used[i] : top;
    if (this->recs_.last_used[record] != top) {
      this->recs_.last_used[record] = top + 1;
      this->save_records_();
    }
  }
  this->log_(LogLevel::INFO, "handshake with the %s PSK",
             kind == PSK_LT ? "long-term" : kind == PSK_PR ? "pairing" : "Sentinel");
  return true;
}

void Session::on_json_(const char *text, size_t len, int64_t rx_us) {
  this->host_->on_message(false, text, len);
  JsonDocument doc;
  if (deserializeJson(doc, text, len) || !doc["type"].is<const char *>() || !doc["payload"].is<JsonObjectConst>()) {
    this->fail_("malformed JSON message");
    return;
  }
  const char *type = doc["type"];
  JsonObjectConst p = doc["payload"];
  int64_t now = this->host_->now_us();

  if (this->phase_ == WAIT_HELLO) {
    if (!str_eq(type, "server/hello")) {
      this->fail_("expected server/hello");
      return;
    }
    const char *name = p["name"];
    this->log_(LogLevel::INFO, "server: %s", name != nullptr ? name : "?");
    this->send_client_hello_();
    this->phase_ = WAIT_ACTIVATE;
    this->deadline_us_ = now + static_cast<int64_t>(this->cfg_.handshake_timeout_ms) * 1000;
    return;
  }
  if (str_eq(type, "noise/handshake")) {
    if (this->rehs_) {
      this->fail_("second noise message 1 in a re-handshake");
      return;
    }
    const char *data = p["data"];
    if (data == nullptr) {
      this->fail_("malformed noise/handshake");
      return;
    }
    this->on_rehandshake_(data, std::strlen(data));
    return;
  }
  if (str_eq(type, "server/activate")) {
    this->on_activate_(p);
    return;
  }
  if (!this->activated_) {
    this->fail_("message before server/activate");
    return;
  }
  if (this->rehs_)
    return;  // nothing but server/activate may follow noise message 1; be lenient and drop it

  if (str_eq(type, "server/time")) {
    this->on_time_(p, rx_us);
  } else if (str_eq(type, "stream/start")) {
    this->on_stream_start_(p);
  } else if (str_eq(type, "stream/clear")) {
    this->on_stream_clear_(p);
  } else if (str_eq(type, "stream/end")) {
    this->on_stream_end_(p);
  } else if (str_eq(type, "server/command")) {
    this->on_command_(p);
  } else if (str_eq(type, "group/update")) {
    if (!is_b64url_43(p["group_id"].as<const char *>()))
      this->fail_("group/update with a malformed group_id");
  } else if (str_eq(type, "server/unpair")) {
    if (this->psk_kind_ != PSK_LT)
      return;  // unpaired session: ignored
    this->log_(LogLevel::INFO, "unpaired by the server");
    if (this->psk_record_ >= 0) {
      this->recs_.last_used[this->psk_record_] = 0;
      secure_wipe(this->recs_.psk[this->psk_record_], 32);
      std::memset(this->recs_.server_id[this->psk_record_], 0, 32);
      this->save_records_();
    }
    this->goodbye("unpaired");
  } else if (str_eq(type, "server/pair-finalize")) {
    if (this->pair_state_ == PAIR_FINALIZE_SENT)
      this->on_pair_finalize_();
    else if (this->pair_state_ != PAIR_ABORTED)
      this->fail_("server/pair-finalize out of sequence");
  } else if (str_eq(type, "pair/abort")) {
    if (this->pair_state_ == PAIR_FINALIZE_SENT) {
      const char *reason = p["reason"];
      this->log_(LogLevel::WARN, "pairing aborted by the server: %s", reason != nullptr ? reason : "?");
      secure_wipe(this->pending_psk_, 32);
      this->pair_state_ = PAIR_ABORTED;
      this->update_status_();
    }
  } else if (str_eq(type, "server/pair-init") || str_eq(type, "server/pair-auth") ||
             str_eq(type, "server/pair-confirm")) {
    if (this->pair_state_ != PAIR_ABORTED)
      this->fail_("code-pairing message in the Pairing PSK flow");
  }
  // server/state, server/hello (again) and unknown types: ignored
}

void Session::on_rehandshake_(const char *data, size_t len) {
  uint8_t msg2[64];
  size_t m2 = 0;
  if (!this->handshake_(data, len, false, msg2, &m2))
    return;
  char b64[100];
  b64url_encode(msg2, m2, b64);
  JsonDocument d;
  d["type"] = "noise/handshake";
  d["payload"]["data"] = b64;
  if (!this->send_doc_(d, true))  // message 2 still goes under the old keys
    return;
  this->noise_.split(&this->rx_, &this->tx_);
  this->rehs_ = true;
  this->time_waiting_ = false;  // a burst in flight is abandoned
  if (this->pair_state_ == PAIR_FINALIZE_SENT) {
    secure_wipe(this->pending_psk_, 32);
    this->pair_state_ = PAIR_NONE;
  }
  this->log_(LogLevel::INFO, "re-handshake done");
}

bool Session::allowed_set_(bool playback, bool pairing, bool unpaired_access) const {
  if (this->psk_kind_ == PSK_LT)
    return !pairing;  // [] or ['playback']
  return !playback || unpaired_access;  // pairing / Sentinel PSK: playback only with unpaired access
}

template<typename Obj> void Session::on_activate_(const Obj &payload) {
  JsonVariantConst acts = payload["activities"];
  JsonVariantConst roles = payload["active_roles"];
  if (!acts.is<JsonArrayConst>() || (!roles.isNull() && !roles.is<JsonArrayConst>())) {
    this->fail_("malformed server/activate");
    return;
  }
  bool pb = false, pr = false, bad = false;
  for (JsonVariantConst a : acts.as<JsonArrayConst>()) {
    const char *s = a.as<const char *>();
    if (str_eq(s, "playback") && !pb)
      pb = true;
    else if (str_eq(s, "pairing") && !pr)
      pr = true;
    else
      bad = true;  // unknown or repeated member: not an allowed set
  }
  bool roles_given = !roles.isNull();
  bool new_nonempty = false, new_player = false;
  if (roles_given) {
    for (JsonVariantConst r : roles.as<JsonArrayConst>()) {
      new_nonempty = true;
      if (str_eq(r.as<const char *>(), PLAYER_ROLE))
        new_player = true;
    }
  } else if (this->activated_) {
    new_nonempty = this->roles_nonempty_;
    new_player = this->player_role_;
  }
  bool unpaired_session = this->psk_kind_ != PSK_LT;
  auto admissible = [&](bool unpaired_access) {
    if (bad || !this->allowed_set_(pb, pr, unpaired_access))
      return false;
    return !(roles_given && new_nonempty && !this->allowed_set_(true, pr, unpaired_access));
  };

  // A new activation ends a pairing attempt that was not finalized, and the discard window of an aborted one.
  if (this->pair_state_ == PAIR_FINALIZE_SENT)
    this->log_(LogLevel::WARN, "pairing ended without server/pair-finalize: nothing stored");
  secure_wipe(this->pending_psk_, 32);
  this->pair_state_ = PAIR_NONE;

  if (!admissible(this->cfg_.unpaired_access)) {
    if (unpaired_session && !this->cfg_.unpaired_access && admissible(true)) {
      this->log_(LogLevel::WARN, "activation needs unpaired access: pairing_required");
      this->goodbye("pairing_required");
    } else {
      this->log_(LogLevel::WARN, "activation not allowed for this PSK: unauthorized");
      this->goodbye("unauthorized");
    }
    return;
  }
  bool first = !this->activated_;
  if (!this->allowed_set_(true, pr, this->cfg_.unpaired_access)) {  // not playback-capable: roles count as empty
    new_nonempty = false;
    new_player = false;
  }
  bool had_player = this->player_role_;
  this->activated_ = true;
  this->rehs_ = false;
  this->act_playback_ = pb;
  this->act_pairing_ = pr;
  this->roles_nonempty_ = new_nonempty;
  this->player_role_ = new_player;
  if (first) {
    this->phase_ = RUNNING;
    this->next_burst_us_ = this->host_->now_us();  // time sync starts at once
  }
  this->log_(LogLevel::INFO, "activate: activities [%s%s%s], player role %s", pb ? "playback" : "",
             pb && pr ? ", " : "", pr ? "pairing" : "", new_player ? "active" : "inactive");
  if ((!pb || !new_player) && this->stream_active_)
    this->end_stream_();  // role removed or playback dropped: stop output, clear buffers

  if (pr) {
    this->pairing_index_++;
    const char *method = payload["pairing"]["method"];
    if (!str_eq(method, "pairing_psk") || this->psk_kind_ != PSK_PR) {
      this->log_(LogLevel::WARN, "pairing method %s not possible on this connection", method ? method : "(none)");
      this->send_pair_abort_("method_not_supported");
      this->pair_state_ = PAIR_ABORTED;
    } else {
      random_bytes(this->pending_psk_, 32);
      JsonDocument d;
      d["type"] = "client/pair-init";
      d["payload"]["pairing_index"] = this->pairing_index_;
      if (!this->send_doc_(d, true))
        return;
      char b64[44];
      b64url_encode(this->pending_psk_, 32, b64);
      JsonDocument f;
      f["type"] = "client/pair-finalize";
      f["payload"]["long_term_psk"] = b64;
      bool ok = this->send_doc_(f, true);
      secure_wipe(b64, sizeof(b64));
      if (!ok)
        return;
      this->pair_state_ = PAIR_FINALIZE_SENT;
      this->pair_deadline_us_ = this->host_->now_us() + static_cast<int64_t>(this->cfg_.pair_attempt_timeout_ms) * 1000;
      this->log_(LogLevel::INFO, "pairing: long-term PSK sent (pairing_index %u)",
                 static_cast<unsigned>(this->pairing_index_));
    }
  }
  this->update_status_();
  this->maybe_send_state_(this->player_role_ && !had_player);
}

void Session::on_pair_finalize_() {
  this->store_record_(this->server_pub_, this->pending_psk_);
  secure_wipe(this->pending_psk_, 32);
  this->pair_state_ = PAIR_NONE;
  char sid[44];
  b64url_encode(this->server_pub_, 32, sid);
  this->log_(LogLevel::INFO, "paired with server %s", sid);
  this->host_->on_paired(sid);
  this->update_status_();
}

void Session::store_record_(const uint8_t server_id[32], const uint8_t psk[32]) {
  int slot = -1;
  uint32_t top = 0;
  for (int i = 0; i < PairingRecords::N; i++) {
    top = this->recs_.last_used[i] > top ? this->recs_.last_used[i] : top;
    if (this->recs_.last_used[i] != 0 && std::memcmp(this->recs_.server_id[i], server_id, 32) == 0)
      slot = i;  // replaces the record already held for this server
  }
  for (int i = 0; i < PairingRecords::N && slot < 0; i++)
    if (this->recs_.last_used[i] == 0)
      slot = i;
  if (slot < 0) {  // full: evict the least recently used one that does not back this connection
    for (int i = 0; i < PairingRecords::N; i++) {
      if (i == this->psk_record_ && this->psk_kind_ == PSK_LT)
        continue;
      if (slot < 0 || this->recs_.last_used[i] < this->recs_.last_used[slot])
        slot = i;
    }
    this->log_(LogLevel::INFO, "pairing records full: slot %d evicted", slot);
  }
  std::memcpy(this->recs_.server_id[slot], server_id, 32);
  std::memcpy(this->recs_.psk[slot], psk, 32);
  this->recs_.last_used[slot] = top + 1;
  this->save_records_();
}

template<typename Obj> void Session::on_time_(const Obj &p, int64_t rx_us) {
  if (!this->time_waiting_ || !p["client_transmitted"].template is<int64_t>() ||
      p["client_transmitted"].template as<int64_t>() != this->time_t1_)
    return;  // stale reply (e.g. after a timeout)
  if (!p["server_received"].template is<int64_t>() || !p["server_transmitted"].template is<int64_t>()) {
    this->fail_("malformed server/time");
    return;
  }
  int64_t t1 = this->time_t1_, t2 = p["server_received"], t3 = p["server_transmitted"], t4 = rx_us;
  int64_t meas = ((t2 - t1) + (t3 - t4)) / 2;
  int64_t err = ((t4 - t1) - (t3 - t2)) / 2;
  this->time_waiting_ = false;
  if (err > 0 && (this->best_err_ <= 0 || err < this->best_err_)) {
    this->best_err_ = err;
    this->best_meas_ = meas;
    this->best_t4_ = t4;
  }
  if (++this->burst_n_ < BURST_SIZE) {
    this->send_time_request_();
    return;
  }
  int64_t now = this->host_->now_us();
  this->next_burst_us_ = now + (this->filter_.count() < FAST_BURSTS ? BURST_FAST_US : BURST_SLOW_US);
  if (this->best_err_ > 0) {
    this->filter_.update(this->best_meas_, this->best_err_, this->best_t4_);
    this->filter_updated_();
  }
}

void Session::filter_updated_() {
  if (this->stream_active_ && this->have_ref_ && this->pb_ != nullptr) {
    int64_t now_local = this->filter_.compute_client_time(this->ref_server_us_);
    int64_t d = now_local - this->ref_local_us_;
    if (d > SHIFT_MIN_US || d < -SHIFT_MIN_US) {
      this->pb_->shift_time(d);
      this->ref_local_us_ = now_local;
      this->log_(LogLevel::DEBUG, "time mapping moved %lld us: queued audio re-anchored", static_cast<long long>(d));
    }
  }
  if (!this->state_sent_)
    this->maybe_send_state_(true);
}

template<typename Obj> void Session::on_stream_start_(const Obj &p) {
  JsonVariantConst pl = p["player"];
  if (pl.isNull() || !this->act_playback_ || !this->player_role_)
    return;  // spec: ignore the player object without 'playback' or with the role inactive
  if (!pl.is<JsonObjectConst>()) {
    this->fail_("malformed stream/start");
    return;
  }
  const char *codec = pl["codec"];
  int rate = pl["sample_rate"] | 0, ch = pl["channels"] | 0, bits = pl["bit_depth"] | 0;
  uint32_t new_rate = 0;
  if (str_eq(codec, "pcm") && ch == 1 && bits == 16 && (rate == 16000 || (rate == 48000)))
    new_rate = static_cast<uint32_t>(rate);
  else
    this->log_(LogLevel::ERROR, "stream format %s %d Hz %d ch %d bit was not offered: audio discarded",
               codec ? codec : "?", rate, ch, bits);
  if (!this->stream_active_) {
    this->stream_active_ = true;
    this->have_ref_ = false;
    if (this->pb_ != nullptr)
      this->pb_->clear();
    this->dec_.reset();
    this->dec_phase_ = 0;
    this->rate_ = new_rate;
    this->log_(LogLevel::INFO, "stream start: %u Hz", static_cast<unsigned>(new_rate));
    this->host_->on_stream(true, new_rate);
  } else if (new_rate != this->rate_) {
    // format change: queued audio stays, the new format continues the timeline
    if (new_rate == 48000) {
      this->dec_.reset();
      this->dec_phase_ = 0;
    }
    this->rate_ = new_rate;
    this->log_(LogLevel::INFO, "stream format change: %u Hz", static_cast<unsigned>(new_rate));
    this->host_->on_stream(true, new_rate);
  }
  this->update_status_();
}

template<typename Obj> void Session::on_stream_clear_(const Obj &p) {
  bool malformed = false;
  if (!targets_player(p, &malformed)) {
    if (malformed)
      this->fail_("malformed stream/clear");
    return;
  }
  if (!this->stream_active_)
    return;
  JsonVariantConst from = p["from_timestamp"];
  if (!from.isNull()) {
    if (!from.is<int64_t>()) {
      this->fail_("malformed stream/clear");
      return;
    }
    if (this->pb_ != nullptr) {
      if (this->filter_.count() >= 1)
        this->pb_->clear_from(this->filter_.compute_client_time(from.as<int64_t>()));
      else
        this->pb_->clear();
    }
    return;
  }
  if (this->pb_ != nullptr)
    this->pb_->clear();
  this->dec_.reset();
  this->dec_phase_ = 0;
  this->have_ref_ = false;
}

template<typename Obj> void Session::on_stream_end_(const Obj &p) {
  bool malformed = false;
  if (!targets_player(p, &malformed)) {
    if (malformed)
      this->fail_("malformed stream/end");
    return;
  }
  if (!this->stream_active_)
    return;
  this->log_(LogLevel::INFO, "stream end");
  this->end_stream_();
  this->update_status_();
}

template<typename Obj> void Session::on_command_(const Obj &p) {
  JsonVariantConst pl = p["player"];
  if (pl.isNull() || !this->player_role_)
    return;
  if (!pl.is<JsonObjectConst>()) {
    this->fail_("malformed server/command");
    return;
  }
  const char *cmd = pl["command"];
  if (str_eq(cmd, "volume")) {
    JsonVariantConst v = pl["volume"];
    if (!v.is<int>() || v.as<int>() < 0 || v.as<int>() > 100) {
      this->fail_("volume out of range");
      return;
    }
    this->volume_ = v.as<int>();
  } else if (str_eq(cmd, "mute")) {
    JsonVariantConst v = pl["mute"];
    if (!v.is<bool>()) {
      this->fail_("malformed mute command");
      return;
    }
    this->muted_ = v.as<bool>();
  } else {
    return;  // not in our supported_commands: ignored
  }
  this->log_(LogLevel::INFO, "command %s: volume %d, muted %d", cmd, this->volume_, this->muted_);
  this->host_->on_command(this->volume_, this->muted_);
  this->maybe_send_state_(false);
}

// ---------------------------------------------------------------------------------------------------------------
// Audio

void Session::on_audio_(const uint8_t *p, size_t len, int64_t rx_us) {
  (void) rx_us;
  if (!this->stream_active_ || !this->act_playback_ || !this->player_role_ || !this->available_ ||
      this->rate_ == 0 || this->pb_ == nullptr || this->filter_.count() < 1) {
    this->discarded_chunks_++;
    return;
  }
  this->audio_chunks_++;
  int64_t ts = rd_be64(p);
  const uint8_t *pcm = p + AUDIO_HEADER;
  size_t samples = (len - AUDIO_HEADER) / 2;
  int64_t local = this->filter_.compute_client_time(ts);  // output_delay_ms is 0
  this->ref_server_us_ = ts;
  this->ref_local_us_ = local;
  this->have_ref_ = true;
  this->write_pcm_(local, pcm, samples, this->host_->now_us());
}

void Session::write_pcm_(int64_t local_us, const uint8_t *le, size_t samples, int64_t now) {
  if (this->rate_ == 16000) {
    for (size_t k = 0; k < samples;) {
      size_t n = samples - k < 256 ? samples - k : 256;
      for (size_t i = 0; i < n; i++)
        this->pcm_out_[i] = static_cast<int16_t>(le[2 * (k + i)] | (le[2 * (k + i) + 1] << 8));
      this->pb_->write(local_us + static_cast<int64_t>(k) * 125 / 2, this->pcm_out_, n, now);
      k += n;
    }
    return;
  }
  // 48 kHz: the first output of each process() call is due at T + (2 - c) * 125/6 - 1000 us (see ss_audio.h)
  for (size_t k = 0; k < samples;) {
    size_t n = samples - k < 480 ? samples - k : 480;
    for (size_t i = 0; i < n; i++)
      this->pcm_in_[i] = static_cast<int16_t>(le[2 * (k + i)] | (le[2 * (k + i) + 1] << 8));
    int64_t t_block = local_us + (static_cast<int64_t>(k) * 125 + 3) / 6;
    int64_t t_first = t_block + ((2 - static_cast<int64_t>(this->dec_phase_)) * 125 + 3) / 6 -
                      Decimator3::GROUP_DELAY_US;
    size_t m = this->dec_.process(this->pcm_in_, n, this->pcm_out_);
    this->dec_phase_ = (this->dec_phase_ + n) % 3;
    if (m > 0)
      this->pb_->write(t_first, this->pcm_out_, m, now);
    k += n;
  }
}

}  // namespace sendspin
