#include "sendspin_component.h"

#ifdef USE_LIBRETINY

#include <Arduino.h>
#include <FreeRTOS.h>
#include <semphr.h>
#include <task.h>

#include <cerrno>
#include <cstring>

#include "esphome/components/network/util.h"
#include "esphome/core/application.h"
#include "esphome/core/log.h"

#include "ss_crypto.h"

// After every C++ header: lwIP's compatibility macros (connect, send, close, recv, poll, read,
// write) clash with method names.
#include <lwip/netdb.h>
#include <lwip/sockets.h>
#undef connect
#undef send
#undef close
#undef recv
#undef poll
#undef read
#undef write

namespace esphome {
namespace ln882h_sendspin {

static const char *const TAG = "sendspin";

static constexpr size_t RX_BUF = 16384 + 64;   // largest WebSocket message: a 150 ms 48 kHz chunk + headers
static constexpr size_t FRAG_BUF = 4096;        // Sendspin fragment reassembly
static constexpr size_t STORAGE = 24000;        // 1.5 s of 16 kHz samples = buffer_capacity 48000 bytes
static constexpr uint32_t TASK_STACK_WORDS = 1536;  // 6 kB
static constexpr uint32_t RECV_TIMEOUT_MS = 20;
static constexpr uint32_t BACKOFF_MIN_MS = 2000, BACKOFF_MAX_MS = 60000;

struct Blob32 {
  uint8_t b[32];
};

static void trng(uint8_t *out, size_t n) { random_bytes(out, n); }

static void pb_lock(void *m) { xSemaphoreTake((SemaphoreHandle_t) m, portMAX_DELAY); }
static void pb_unlock(void *m) { xSemaphoreGive((SemaphoreHandle_t) m); }

static const char *status_text(sendspin::Status s) {
  switch (s) {
    case sendspin::Status::DISCONNECTED:
      return "Nincs kapcsolat";
    case sendspin::Status::CONNECTING:
      return "Kapcsolódás…";
    case sendspin::Status::WAITING:
      return "Jóváhagyásra vár";
    case sendspin::Status::PAIRING:
      return "Párosítás…";
    case sendspin::Status::READY:
      return "Készenlét";
    case sendspin::Status::STREAMING:
      return "Lejátszás";
  }
  return "?";
}

void Ln882hSendspin::setup() {
  ESP_LOGI(TAG, "Free heap at boot: %u B", (unsigned) lt_heap_get_free());
  sendspin::set_random(trng);
  this->pref_key_ = global_preferences->make_preference<Blob32>(fnv1_hash("sendspin_identity_key"), true);
  this->pref_ppsk_ = global_preferences->make_preference<Blob32>(fnv1_hash("sendspin_pairing_psk"), true);
  this->pref_recs_ =
      global_preferences->make_preference<sendspin::PairingRecords>(fnv1_hash("sendspin_pairing_records"), true);

  auto *rx = static_cast<uint8_t *>(malloc(RX_BUF));
  auto *frag = static_cast<uint8_t *>(malloc(FRAG_BUF));
  SemaphoreHandle_t mtx = xSemaphoreCreateMutex();
  this->storage_mtx_ = xSemaphoreCreateMutex();
  if (rx == nullptr || frag == nullptr || mtx == nullptr || this->storage_mtx_ == nullptr) {
    ESP_LOGE(TAG, "Out of memory");
    this->mark_failed();
    return;
  }
  // the 48 kB sample storage is held only while a stream plays here (update_storage_): a MIDI song needs the heap
  this->pb_ = new sendspin::PlaybackBuffer(nullptr, 0);
  this->pb_->set_lock(pb_lock, pb_unlock, mtx);

  sendspin::SessionConfig cfg;
  cfg.host = this->host_.c_str();
  cfg.port = this->port_;
  cfg.path = this->path_.c_str();
  cfg.name = this->name_.c_str();
  cfg.product_name = "LN-02 (LN882H)";
  cfg.manufacturer = "ESPHome";
  cfg.software_version = ESPHOME_VERSION;
  static char mac[18];
  uint8_t raw[6];
  get_mac_address_raw(raw);
  snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]);
  cfg.mac_address = mac;
  cfg.unpaired_access = this->unpaired_access_;
  this->session_ = new sendspin::Session(this, cfg, rx, RX_BUF, frag, FRAG_BUF, this->pb_);
  this->in_setup_ = true;
  if (!this->session_->init())
    ESP_LOGW(TAG, "Keys could not be stored");
  global_preferences->sync();
  this->in_setup_ = false;
  this->session_->set_volume(this->volume_);

  char token[sendspin::PAIRING_TOKEN_SIZE];
  this->session_->pairing_token(token, sizeof(token));
  ESP_LOGI(TAG, "client_id %s, %d paired server(s)", this->session_->client_id(), this->session_->paired_servers());
  ESP_LOGI(TAG, "Pairing token: %s", token);
  if (this->token_sensor_ != nullptr)
    this->token_sensor_->publish_state(token);
  sendspin::secure_wipe(token, sizeof(token));

#ifdef USE_OTA_STATE_LISTENER
  ota::get_global_ota_callback()->add_global_state_listener(this);
#endif
  xTaskCreate(task_entry_, "sendspin", TASK_STACK_WORDS, this, 3, nullptr);
  ESP_LOGI(TAG, "Free heap after setup: %u B", (unsigned) lt_heap_get_free());
}

void Ln882hSendspin::dump_config() {
  ESP_LOGCONFIG(TAG,
                "Sendspin player:\n"
                "  Server: ws://%s:%u%s\n"
                "  Name: %s\n"
                "  Unpaired access: %s",
                this->host_.c_str(), this->port_, this->path_.c_str(), this->name_.c_str(),
                YESNO(this->unpaired_access_));
}

// ---------------------------------------------------------------------------------------------------------------
// Main loop

void Ln882hSendspin::set_available(bool available) { this->main_on_ = available; }

void Ln882hSendspin::set_volume(int volume) {
  volume = volume < 0 ? 0 : (volume > 100 ? 100 : volume);
  this->volume_ = volume;
  this->req_volume_ = volume;
}

void Ln882hSendspin::forget_pairings() { this->req_forget_ = true; }

void Ln882hSendspin::loop() {
  if (this->session_ == nullptr)
    return;
  // preferences written by the network task
  {
    LockGuard g(this->blob_lock_);
    bool any = this->pending_.key || this->pending_.ppsk || this->pending_.recs;
    if (this->pending_.key)
      this->pref_key_.save(reinterpret_cast<Blob32 *>(this->pending_.key_data));
    if (this->pending_.ppsk)
      this->pref_ppsk_.save(reinterpret_cast<Blob32 *>(this->pending_.ppsk_data));
    if (this->pending_.recs)
      this->pref_recs_.save(&this->pending_.recs_data);
    this->pending_.key = this->pending_.ppsk = this->pending_.recs = false;
    if (any)
      global_preferences->sync();
  }
  // server commands
  uint32_t ver = this->cmd_ver_;
  if (ver != this->seen_cmd_ver_) {
    this->seen_cmd_ver_ = ver;
    int v = this->cmd_volume_;
    this->muted_ = this->cmd_muted_;
    if (this->player_ != nullptr)
      this->player_->set_ext_muted(this->muted_);
    if (v >= 0 && v != this->volume_) {
      this->volume_ = v;
      if (this->volume_number_ != nullptr) {
        auto call = this->volume_number_->make_call();
        call.set_value(v);
        call.perform();  // its on_value sets the player volume (and calls set_volume() with the same value)
      } else if (this->player_ != nullptr) {
        this->player_->set_volume(v / 100.0f);
      }
    }
  }
  // the output (DESIGN.md decision 7)
  uint32_t starts = this->stream_starts_;
  if (starts != this->seen_starts_) {
    this->seen_starts_ = starts;
    if (this->output_lost_ && this->main_on_) {
      this->output_lost_ = false;  // a stream starting while a song plays stops the song
      this->ext_on_ = false;
    }
  }
  bool want = this->stream_active_ && this->main_on_ && !this->output_lost_;
  if (this->player_ != nullptr) {
    if (want && !this->ext_on_)
      this->player_->ext_start(this);
    else if (!want && this->ext_on_)
      this->player_->ext_stop();
  }
  this->ext_on_ = want;
  this->req_available_ = this->main_on_ && !this->output_lost_;
  if (this->paired_.exchange(false))
    ESP_LOGI(TAG, "Paired: %d server(s) stored", this->session_->paired_servers());

  this->publish_status_();
  auto st = static_cast<sendspin::Status>(this->status_.load());
  uint32_t now = millis();
  if (st == sendspin::Status::STREAMING && now - this->last_stats_ms_ >= 5000) {
    this->last_stats_ms_ = now;
    const sendspin::PlayerStats &ps = this->pb_->stats();
    ESP_LOGD(TAG,
             "%u Hz, free heap %u B, chunks %u (discarded %u), buffered %u ms, sync error %d us, late %u, "
             "overflow %u, underruns %u, +/- %u/%u, resyncs %u, clock error %lld us",
             (unsigned) this->stream_rate_.load(), (unsigned) lt_heap_get_free(), (unsigned) this->session_->audio_chunks(),
             (unsigned) this->session_->discarded_chunks(), (unsigned) this->pb_->buffered_ms(), (int) ps.sync_error_us,
             (unsigned) ps.late_dropped, (unsigned) ps.overflow_dropped, (unsigned) ps.underruns, (unsigned) ps.inserted,
             (unsigned) ps.deleted, (unsigned) ps.resyncs, (long long) this->session_->time_filter().get_error());
  }
}

void Ln882hSendspin::publish_status_() {
  auto st = static_cast<sendspin::Status>(this->status_.load());
  std::string text = status_text(st);
  // the server grants the playback activity only while it plays: once a stream ran, "waiting" just means idle
  if (st == sendspin::Status::WAITING && this->seen_starts_ != 0)
    text = status_text(sendspin::Status::READY);
  if (st == sendspin::Status::STREAMING)
    text += this->stream_rate_ == 48000 ? " (48 kHz)" : " (16 kHz)";
  if (st != sendspin::Status::DISCONNECTED && st != sendspin::Status::CONNECTING && !this->req_available_)
    text = "Nem elérhető";
  if (text == this->published_status_)
    return;
  this->published_status_ = text;
  if (st == sendspin::Status::DISCONNECTED || st == sendspin::Status::CONNECTING) {
    this->logged_connected_heap_ = false;
  } else if (!this->logged_connected_heap_) {
    this->logged_connected_heap_ = true;
    ESP_LOGI(TAG, "Connected, free heap %u B", (unsigned) lt_heap_get_free());
  }
  if (this->status_sensor_ != nullptr)
    this->status_sensor_->publish_state(text);
}

void Ln882hSendspin::goodbye_and_wait_(const char *reason) {
  if (this->session_ == nullptr || this->req_goodbye_)
    return;
  this->goodbye_reason_ = reason;
  this->goodbye_done_ = false;
  this->req_goodbye_ = true;
  uint32_t start = millis();
  while (!this->goodbye_done_ && millis() - start < 300)
    delay(10);
}

void Ln882hSendspin::on_shutdown() { this->goodbye_and_wait_("shutdown"); }

#ifdef USE_OTA_STATE_LISTENER
void Ln882hSendspin::on_ota_global_state(ota::OTAState state, float progress, uint8_t error,
                                         ota::OTAComponent *comp) {
  (void) progress;
  (void) error;
  (void) comp;
  if (state == ota::OTA_STARTED) {
    this->goodbye_and_wait_("restart");
  } else if (state == ota::OTA_ERROR && this->req_goodbye_) {
    this->req_goodbye_ = false;  // the update failed: carry on (the task reconnects)
  }
}
#endif

// ---------------------------------------------------------------------------------------------------------------
// Network task

void Ln882hSendspin::task_entry_(void *arg) { static_cast<Ln882hSendspin *>(arg)->task_(); }

void Ln882hSendspin::task_() {
  uint32_t backoff = BACKOFF_MIN_MS;
  for (;;) {
    if (this->req_goodbye_) {
      this->goodbye_done_ = true;  // nothing to say goodbye on; stay offline until reboot
      vTaskDelay(pdMS_TO_TICKS(1000));
      continue;
    }
    if (!network::is_connected()) {
      vTaskDelay(pdMS_TO_TICKS(1000));
      continue;
    }
    this->run_connection_();
    const char *bye = this->session_->last_goodbye();
    if (bye != nullptr && (!strcmp(bye, "unauthorized") || !strcmp(bye, "pairing_required") ||
                           !strcmp(bye, "unpaired"))) {
      // spec: no automatic reconnect after these; a reboot (or a new pairing on the server side) starts over
      ESP_LOGW(TAG, "Disconnected (%s): not reconnecting until restart", bye);
      this->req_goodbye_ = true;
      continue;
    }
    if (this->reached_active_)
      backoff = BACKOFF_MIN_MS;
    ESP_LOGD(TAG, "Reconnecting in %u s", (unsigned) (backoff / 1000));
    uint32_t until = millis() + backoff;
    while ((int32_t) (millis() - until) < 0 && !this->req_goodbye_)
      vTaskDelay(pdMS_TO_TICKS(100));
    backoff = backoff * 2 > BACKOFF_MAX_MS ? BACKOFF_MAX_MS : backoff * 2;
  }
}

void Ln882hSendspin::run_connection_() {
  struct addrinfo hints {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo *res = nullptr;
  char port[8];
  snprintf(port, sizeof(port), "%u", this->port_);
  if (lwip_getaddrinfo(this->host_.c_str(), port, &hints, &res) != 0 || res == nullptr) {
    ESP_LOGW(TAG, "Cannot resolve %s", this->host_.c_str());
    return;
  }
  int s = lwip_socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) {
    lwip_freeaddrinfo(res);
    return;
  }
  int rc = lwip_connect(s, res->ai_addr, res->ai_addrlen);
  lwip_freeaddrinfo(res);
  if (rc != 0) {
    ESP_LOGW(TAG, "Cannot connect to %s:%u", this->host_.c_str(), this->port_);
    lwip_close(s);
    return;
  }
  struct timeval tv;
  tv.tv_sec = 0;
  tv.tv_usec = RECV_TIMEOUT_MS * 1000;
  lwip_setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  lwip_setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  int one = 1;
  lwip_setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  this->sock_ = s;
  this->want_close_ = false;
  this->reached_active_ = false;
  this->session_->connect();
  static uint8_t buf[1536];
  while (!this->want_close_) {
    this->apply_pending_();
    if (this->want_close_)
      break;
    int n = lwip_recv(s, buf, sizeof(buf), 0);
    if (n > 0) {
      this->session_->feed(buf, (size_t) n, this->now_us());
    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
      break;
    }
    this->session_->poll();
  }
  lwip_close(s);
  this->sock_ = -1;
  this->session_->disconnected();
}

void Ln882hSendspin::apply_pending_() {
  if (this->req_goodbye_) {
    this->session_->goodbye(this->goodbye_reason_.load());
    this->goodbye_done_ = true;
    this->want_close_ = true;
    return;
  }
  if (this->req_forget_.exchange(false))
    this->session_->forget_pairings();
  int v = this->req_volume_.exchange(-1);
  if (v >= 0)
    this->session_->set_volume(v);
  this->session_->set_available(this->req_available_);
  this->update_storage_();
}

// The playback storage exists while a stream is active and the output is ours. Called from the network task and,
// through output_lost(), from the music task right before it allocates a song: hence the mutex.
void Ln882hSendspin::update_storage_() {
  xSemaphoreTake((SemaphoreHandle_t) this->storage_mtx_, portMAX_DELAY);
  this->update_storage_locked_();
  xSemaphoreGive((SemaphoreHandle_t) this->storage_mtx_);
}

void Ln882hSendspin::update_storage_locked_() {
  bool need = this->stream_active_ && this->main_on_ && !this->output_lost_;
  if (need && this->storage_ == nullptr) {
    this->storage_ = static_cast<int16_t *>(malloc(STORAGE * sizeof(int16_t)));
    if (this->storage_ == nullptr) {
      if (!this->storage_failed_)
        ESP_LOGW(TAG, "No memory for the playback buffer (free heap %u B)", (unsigned) lt_heap_get_free());
      this->storage_failed_ = true;
      return;
    }
    this->storage_failed_ = false;
    this->pb_->set_storage(this->storage_, STORAGE);
  } else if (!need && this->storage_ != nullptr) {
    this->pb_->set_storage(nullptr, 0);
    free(this->storage_);
    this->storage_ = nullptr;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// SessionHost / PcmSource

int64_t Ln882hSendspin::now_us() { return ln882h_midi_player::clock_us(); }

bool Ln882hSendspin::send(const uint8_t *data, size_t len) {
  while (len > 0) {
    int n = lwip_send(this->sock_, data, len, 0);
    if (n <= 0)
      return false;
    data += n;
    len -= (size_t) n;
  }
  return true;
}

bool Ln882hSendspin::load_blob(sendspin::BlobId id, uint8_t *data, size_t len) {
  switch (id) {
    case sendspin::BlobId::IDENTITY_KEY:
    case sendspin::BlobId::PAIRING_PSK: {
      Blob32 b;
      if (len != sizeof(b) ||
          !(id == sendspin::BlobId::IDENTITY_KEY ? this->pref_key_ : this->pref_ppsk_).load(&b))
        return false;
      memcpy(data, b.b, 32);
      sendspin::secure_wipe(&b, sizeof(b));
      return true;
    }
    case sendspin::BlobId::PAIRING_RECORDS:
      return len == sizeof(sendspin::PairingRecords) &&
             this->pref_recs_.load(reinterpret_cast<sendspin::PairingRecords *>(data));
  }
  return false;
}

bool Ln882hSendspin::save_blob(sendspin::BlobId id, const uint8_t *data, size_t len) {
  if (this->in_setup_) {
    switch (id) {
      case sendspin::BlobId::IDENTITY_KEY:
        return len == 32 && this->pref_key_.save(reinterpret_cast<const Blob32 *>(data));
      case sendspin::BlobId::PAIRING_PSK:
        return len == 32 && this->pref_ppsk_.save(reinterpret_cast<const Blob32 *>(data));
      case sendspin::BlobId::PAIRING_RECORDS:
        return len == sizeof(sendspin::PairingRecords) &&
               this->pref_recs_.save(reinterpret_cast<const sendspin::PairingRecords *>(data));
    }
    return false;
  }
  LockGuard g(this->blob_lock_);  // written by loop()
  switch (id) {
    case sendspin::BlobId::IDENTITY_KEY:
      if (len != 32)
        return false;
      memcpy(this->pending_.key_data, data, 32);
      this->pending_.key = true;
      return true;
    case sendspin::BlobId::PAIRING_PSK:
      if (len != 32)
        return false;
      memcpy(this->pending_.ppsk_data, data, 32);
      this->pending_.ppsk = true;
      return true;
    case sendspin::BlobId::PAIRING_RECORDS:
      if (len != sizeof(sendspin::PairingRecords))
        return false;
      memcpy(&this->pending_.recs_data, data, len);
      this->pending_.recs = true;
      return true;
  }
  return false;
}

void Ln882hSendspin::log(sendspin::LogLevel level, const char *text) {
  switch (level) {
    case sendspin::LogLevel::ERROR:
      ESP_LOGE(TAG, "%s", text);
      break;
    case sendspin::LogLevel::WARN:
      ESP_LOGW(TAG, "%s", text);
      break;
    case sendspin::LogLevel::INFO:
      ESP_LOGI(TAG, "%s", text);
      break;
    case sendspin::LogLevel::DEBUG:
      ESP_LOGD(TAG, "%s", text);
      break;
    default:
      ESP_LOGV(TAG, "%s", text);
      break;
  }
}

void Ln882hSendspin::on_status(sendspin::Status status) {
  this->status_ = (uint8_t) status;
  if (status >= sendspin::Status::WAITING)
    this->reached_active_ = true;
}

void Ln882hSendspin::on_stream(bool active, uint32_t sample_rate) {
  if (active && !this->stream_active_)
    this->stream_starts_++;
  this->stream_rate_ = sample_rate;
  this->stream_active_ = active;
  this->update_storage_();  // before the first chunk of the stream is written
  if (active)
    ESP_LOGI(TAG, "Stream %u Hz, free heap %u B", (unsigned) sample_rate, (unsigned) lt_heap_get_free());
}

void Ln882hSendspin::on_command(int volume, bool muted) {
  this->cmd_volume_ = volume;
  this->cmd_muted_ = muted;
  this->cmd_ver_++;
}

void Ln882hSendspin::on_paired(const char *server_id) {
  (void) server_id;
  this->paired_ = true;
}

size_t Ln882hSendspin::pull(int16_t *out, size_t n, int64_t play_us) { return this->pb_->read(play_us, out, n); }

}  // namespace ln882h_sendspin
}  // namespace esphome

#endif  // USE_LIBRETINY
