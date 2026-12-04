#include "midi_player.h"

#include <Arduino.h>
#include <FreeRTOS.h>
#include <queue.h>
#include <task.h>

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "esphome/core/hal.h"
#include "esphome/core/log.h"
#include "http_fetch.h"

extern "C" {
uint32_t lnap_init(uint32_t pin, uint8_t timer, uint32_t carrier_hz);
void lnap_start(void);
void lnap_stop(void);
uint32_t lnap_free(void);
uint32_t lnap_queued(void);
void lnap_push(const uint16_t *duty, uint32_t n);
uint32_t lnap_underruns(void);
}

namespace esphome {
namespace ln882h_midi_player {

static const char *const TAG = "midi_player";
static constexpr int CHUNK = 256;
static constexpr uint32_t RAMP = 480;           // 30 ms from silence (0 %) to the midpoint (50 %) and back
static constexpr uint32_t FLASH_MAP = 0x10000000;  // the flash is memory-mapped (cached) here
static constexpr size_t MANIFEST_MAX = 16384;
static constexpr uint32_t SONG_MAX = 4u << 20;
static constexpr uint32_t SONG_RING = 8192;       // bytes of song data held in RAM (about 20 s of a dense song)
static constexpr uint32_t SONG_STARVE_MS = 20000;  // a song whose data stopped arriving is ended after this
static constexpr int64_t ISR_LATENCY_US = 60;       // ring sample -> comparator: the next TIMER2 tick plus one carrier period
static constexpr int64_t EXT_RESYNC_US = 2000;      // output clock vs. ring position: larger = the ring stalled
static constexpr float EXT_GAIN_STEP = 1.0f / RAMP;  // gain ramp of the external source: 30 ms for 0 -> 1

int64_t clock_us() {
  static uint32_t last = 0, high = 0;
  taskENTER_CRITICAL();
  uint32_t now = micros();
  if (now < last)
    high++;
  last = now;
  int64_t r = (static_cast<int64_t>(high) << 32) | now;
  taskEXIT_CRITICAL();
  return r;
}

class LtFlash : public lnmusic::FlashIO {
 public:
  bool read(uint32_t addr, void *buf, uint32_t len) override { return lt_flash_read(addr, (uint8_t *) buf, len) == len; }
  bool write(uint32_t addr, const void *buf, uint32_t len) override {
    return lt_flash_write(addr, (const uint8_t *) buf, len) == len;
  }
  bool erase_sector(uint32_t addr) override { return lt_flash_erase_block(addr); }
  const uint8_t *map(uint32_t addr) override { return reinterpret_cast<const uint8_t *>(FLASH_MAP + addr); }
};
static LtFlash flash_io;

void MidiPlayer::setup() {
  this->counts_ = lnap_init(this->pin_, this->timer_, this->carrier_hz_);
  if (this->counts_ == 0) {
    this->mark_failed();
    return;
  }
  // the instrument store: the data partition of the flash layout, plus the unused userdata partition
#if defined(FLASH_DATA_OFFSET) && defined(FLASH_DATA_LENGTH)
  this->store_.add_extent(FLASH_DATA_OFFSET, FLASH_DATA_LENGTH);
#else
#warning "no data partition in the flash layout (esphome.platformio_options custom_flash.data): no instrument store"
#endif
#if defined(FLASH_USERDATA_OFFSET) && defined(FLASH_USERDATA_LENGTH)
  this->store_.add_extent(FLASH_USERDATA_OFFSET, FLASH_USERDATA_LENGTH);
#endif
  this->engine_.set_max_voices(this->voices_);
  this->engine_.set_volume(this->volume_);
  this->store_.set_flash(&flash_io);
  this->queue_ = xQueueCreate(4, sizeof(Cmd));
  this->set_status_("Indul");
  xTaskCreate(task_entry_, "music", 3072, this, 4, nullptr);
}

void MidiPlayer::dump_config() {
  ESP_LOGCONFIG(TAG,
                "MIDI player:\n"
                "  Pin: %u, timer %u, carrier %u Hz (%u steps), 16000 Hz samples\n"
                "  Voices: %d\n"
                "  Files: %s\n"
                "  Store: %u kB",
                (unsigned) this->pin_, this->timer_, (unsigned) this->carrier_hz_, (unsigned) this->counts_, this->voices_,
                this->base_url_.c_str(), (unsigned) (this->store_.capacity() / 1024));
}

void MidiPlayer::send_(CmdType type, const std::string &name, PcmSource *src) {
  if (this->queue_ == nullptr)
    return;
  Cmd c{};
  c.type = type;
  c.src = src;
  strncpy(c.name, name.c_str(), sizeof(c.name) - 1);
  if (xQueueSend((QueueHandle_t) this->queue_, &c, 0) != pdTRUE)
    ESP_LOGW(TAG, "Command queue full");
}

void MidiPlayer::play(const std::string &song) { this->send_(CMD_PLAY, song); }
void MidiPlayer::play_next() { this->send_(CMD_NEXT); }
void MidiPlayer::stop() { this->send_(CMD_STOP); }
void MidiPlayer::sync() { this->send_(CMD_SYNC); }
void MidiPlayer::ext_start(PcmSource *src) { this->send_(CMD_EXT_START, "", src); }
void MidiPlayer::ext_stop() { this->send_(CMD_EXT_STOP); }

void MidiPlayer::set_volume(float v) {
  this->volume_ = v;
  this->engine_.set_volume(v);
}

void MidiPlayer::set_status_(const std::string &s) {
  LockGuard g(this->lock_);
  this->status_ = s;
  this->status_ver_++;
}

void MidiPlayer::loop() {
  std::string s;
  bool changed = false;
  {
    LockGuard g(this->lock_);
    if (this->status_ver_ != this->published_ver_) {
      this->published_ver_ = this->status_ver_;
      s = this->status_;
      changed = true;
    }
  }
  if (changed) {
    ESP_LOGI(TAG, "Status: %s", s.c_str());
    if (this->status_sensor_ != nullptr)
      this->status_sensor_->publish_state(s);
  }
  int32_t f = this->free_kb_;
  if (f != this->published_free_kb_ && f >= 0) {
    this->published_free_kb_ = f;
    if (this->free_sensor_ != nullptr)
      this->free_sensor_->publish_state(f);
  }
  static uint32_t last = 0;
  uint32_t now = millis();
  if (this->audio_ != IDLE && this->ext_mode_ && now - last > 5000) {
    last = now;
    ESP_LOGD(TAG, "external source: volume %.0f %%%s, CPU %.0f %%, underruns %u, output clock resyncs %u",
             this->volume_ * 100.0f, this->ext_muted_ ? " (muted)" : "", this->load_ * 100.0f,
             (unsigned) lnap_underruns(), (unsigned) this->ext_resyncs_);
  } else if (this->audio_ != IDLE && now - last > 5000) {
    last = now;
    ESP_LOGD(TAG, "%u s, voices %d, stolen %u, CPU %.0f %%, underruns %u",
             (unsigned) (this->engine_.position_ms() / 1000), this->engine_.voices_in_use(),
             (unsigned) this->engine_.stolen(), this->load_ * 100.0f, (unsigned) lnap_underruns());
  }
}

void MidiPlayer::task_entry_(void *arg) { static_cast<MidiPlayer *>(arg)->task_(); }

void MidiPlayer::register_instruments_() {
  this->engine_.clear_instruments();
  int bad = 0;
  for (auto &r : this->store_.records())
    if (!this->engine_.add_instrument(this->store_.payload(r), r.len))
      bad++;
  this->engine_.finish_instruments();
  this->free_kb_ = (int32_t) (this->store_.free_bytes() / 1024);
  ESP_LOGI(TAG, "%d instruments in the store (%d rejected), %u kB free", this->engine_.instrument_count(), bad,
           (unsigned) (this->store_.free_bytes() / 1024));
}

void MidiPlayer::task_() {
  this->store_.scan();
  this->register_instruments_();
  char buf[64];
  snprintf(buf, sizeof(buf), "Készenlét (%d hangszer)", this->engine_.instrument_count());
  this->set_status_(buf);
  uint32_t next_sync = millis() + 20000;  // first sync after Wi-Fi has come up
  for (;;) {
    if (this->audio_ != IDLE) {
      this->fill_();
      this->pump_song_();
      if (this->audio_ == IDLE) {
        free(this->song_buf_);
        this->song_buf_ = nullptr;
        this->ext_mode_ = false;
        this->set_idle_status_();
      }
    }
    Cmd c;
    if (xQueueReceive((QueueHandle_t) this->queue_, &c, pdMS_TO_TICKS(this->audio_ != IDLE ? 8 : 100)) == pdTRUE) {
      switch (c.type) {
        case CMD_STOP:
          if (!this->ext_mode_ && (this->audio_ == PLAYING || this->audio_ == STARTING))
            this->engine_.stop();  // fades out, then the ring drains and the output goes off
          break;
        case CMD_EXT_START:
          this->do_ext_start_(c.src);
          break;
        case CMD_EXT_STOP:
          if (this->ext_mode_ && this->audio_ == PLAYING) {
            this->ext_stopping_ = true;  // gain to 0, then the ramp down
          } else if (this->ext_mode_ && this->audio_ == STARTING) {
            this->audio_ = ENDING;  // ramps down from where it got to
            this->ext_ = nullptr;
          }
          break;
        case CMD_SYNC:
          this->silence_();
          this->do_sync_();
          break;
        case CMD_PLAY:
        case CMD_NEXT: {
          if (!this->manifest_ok_ && !this->load_manifest_())
            break;
          int idx;
          if (c.type == CMD_NEXT)
            idx = this->man_songs_.empty() ? -1 : (this->current_ + 1) % (int) this->man_songs_.size();
          else
            idx = this->find_song_(c.name);
          if (idx < 0) {
            ESP_LOGW(TAG, "No song '%s'", c.name);
            this->set_status_(std::string("Nincs ilyen dal: ") + c.name);
            break;
          }
          this->do_play_(idx);
          break;
        }
      }
    }
    if (this->lost_ != nullptr && this->audio_ == IDLE) {
      PcmSource *src = this->lost_;
      this->lost_ = nullptr;
      src->output_free();
    }
    if (next_sync != 0 && (int32_t) (millis() - next_sync) >= 0 && this->audio_ == IDLE) {
      this->do_sync_();
      next_sync = this->manifest_ok_ ? 0 : millis() + 60000;  // retry until the first success
    }
  }
}

int MidiPlayer::find_song_(const std::string &name) const {
  for (size_t i = 0; i < this->man_songs_.size(); i++)
    if (this->man_songs_[i].title == name || this->man_songs_[i].file == name)
      return (int) i;
  return -1;
}

// Manifest lines: "I <m|d> <num> <size> <crc32 hex> <file>" and "S <size> <file> <title>"; '#' comments.
bool MidiPlayer::load_manifest_() {
  std::string text;
  int st = http_get_string(this->base_url_ + "manifest.txt", text, MANIFEST_MAX);
  if (st != 200) {
    ESP_LOGW(TAG, "Manifest download failed (%d)", st);
    this->set_status_("Hiba: a dallista nem tölthető le (" + to_string(st) + ")");
    return false;
  }
  this->man_inst_.clear();
  this->man_songs_.clear();
  size_t pos = 0;
  while (pos < text.size()) {
    size_t eol = text.find('\n', pos);
    std::string line = text.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
    pos = eol == std::string::npos ? text.size() : eol + 1;
    if (!line.empty() && line.back() == '\r')
      line.pop_back();
    char kind, file[64];
    unsigned num, size, crc;
    int off = 0;
    if (line.size() > 2 && line[0] == 'I' &&
        sscanf(line.c_str(), "I %c %u %u %x %63s", &kind, &num, &size, &crc, file) == 5 && num < 128) {
      this->man_inst_.push_back({(uint8_t) (kind == 'd' ? 1 : 0), (uint8_t) num, size, crc, file});
    } else if (line.size() > 2 && line[0] == 'S' && sscanf(line.c_str(), "S %u %63s %n", &size, file, &off) == 2 &&
               off > 0) {
      this->man_songs_.push_back({file, line.substr(off), size});
    }
  }
  this->manifest_ok_ = true;
  ESP_LOGI(TAG, "Manifest: %u instruments, %u songs", (unsigned) this->man_inst_.size(),
           (unsigned) this->man_songs_.size());
  return true;
}

void MidiPlayer::do_sync_() {
  this->set_status_("Szinkronizálás…");
  if (!this->load_manifest_())
    return;
  // drop what the manifest no longer has (or has in another version)
  std::vector<std::pair<uint8_t, uint8_t>> drop;
  for (auto &r : this->store_.records()) {
    bool keep = false;
    for (auto &m : this->man_inst_)
      if (m.kind == r.kind && m.num == r.num && m.crc == r.crc && m.size == r.len)
        keep = true;
    if (!keep)
      drop.push_back({r.kind, r.num});
  }
  for (auto &d : drop)
    this->store_.remove(d.first, d.second);
  std::vector<const ManifestInst *> need;
  for (auto &m : this->man_inst_)
    if (this->store_.find(m.kind, m.num) == nullptr)
      need.push_back(&m);
  int done = 0, failed = 0;
  for (auto *m : need) {
    char buf[64];
    snprintf(buf, sizeof(buf), "Hangszer letöltése %d/%u", done + failed + 1, (unsigned) need.size());
    this->set_status_(buf);
    if (!this->store_.begin_write(m->kind, m->num, m->size)) {
      ESP_LOGW(TAG, "No room for %s (%u B)", m->file.c_str(), (unsigned) m->size);
      failed++;
      continue;
    }
    int st = http_get(
        this->base_url_ + m->file, [&](int32_t len) { return len < 0 || (uint32_t) len == m->size; },
        [&](const uint8_t *d, size_t n) { return this->store_.write_chunk(d, n); });
    bool ok = this->store_.end_write();
    if (st != 200 || !ok) {
      ESP_LOGW(TAG, "%s failed (HTTP %d, store %d)", m->file.c_str(), st, ok);
      failed++;
    } else {
      done++;
    }
  }
  this->register_instruments_();
  char buf[96];
  if (failed > 0)
    snprintf(buf, sizeof(buf), "Hiba: %d hangszer nem került fel (%d hangszer, %u dal)", failed,
             this->engine_.instrument_count(), (unsigned) this->man_songs_.size());
  else
    snprintf(buf, sizeof(buf), "Készenlét (%d hangszer, %u dal)", this->engine_.instrument_count(),
             (unsigned) this->man_songs_.size());
  this->set_status_(buf);
  ESP_LOGI(TAG, "Sync: %u removed, %d added, %d failed, %u compactions", (unsigned) drop.size(), done, failed,
           (unsigned) this->store_.compactions());
}

void MidiPlayer::do_play_(int index) {
  const ManifestSong &s = this->man_songs_[index];
  this->silence_();
  free(this->song_buf_);
  this->song_buf_ = nullptr;
  if (s.size < 9 || s.size > SONG_MAX) {
    this->set_status_("Hiba: hibás dalfájl");
    return;
  }
  this->set_status_("Letöltés: " + s.title);
  // the song is streamed: a ring of SONG_RING bytes, refilled with HTTP range requests while it plays
  uint8_t *buf = static_cast<uint8_t *>(malloc(SONG_RING));
  if (buf == nullptr) {
    this->set_status_("Hiba: nincs elég memória");
    return;
  }
  uint8_t head[8];
  uint32_t have = 0, events = 0;
  bool started = false;
  uint32_t first = s.size < SONG_RING ? s.size : SONG_RING;
  int st = http_get_range(
      this->base_url_ + s.file, 0, first,
      [&](const uint8_t *d, size_t n) {
        for (; n > 0 && have < 8; n--)
          head[have++] = *d++;
        if (have < 8)
          return true;
        if (!started) {
          memcpy(&events, head + 4, 4);
          if (memcmp(head, "LNM2", 4) != 0 || events + 8 > s.size ||
              !this->engine_.play_stream(buf, SONG_RING, events))
            return false;
          started = true;
        }
        this->engine_.feed(d, n);
        have += n;
        return true;
      },
      nullptr);
  if (st != 206 || !started) {
    this->engine_.halt();
    free(buf);
    ESP_LOGW(TAG, "Song %s failed (HTTP %d, %u/%u B)", s.file.c_str(), st, (unsigned) have, (unsigned) s.size);
    this->set_status_("Hiba: a dal nem tölthető le (" + to_string(st) + ")");
    return;
  }
  this->song_off_ = have;
  this->song_retry_ = 0;
  this->song_starved_ = 0;
  this->song_buf_ = buf;
  this->current_ = index;
  this->ramp_ = 0;
  this->audio_ = STARTING;
  this->fill_();
  lnap_start();
  this->set_status_("Lejátszás: " + s.title);
}

// Refills the song ring while a streamed song plays. The output keeps being filled during the request.
void MidiPlayer::pump_song_() {
  if (this->ext_mode_ || this->audio_ != PLAYING || this->current_ < 0)
    return;
  uint32_t now = millis();
  if (this->engine_.starved()) {
    if (this->song_starved_ == 0)
      this->song_starved_ = now | 1;
    else if (now - this->song_starved_ > SONG_STARVE_MS) {
      ESP_LOGW(TAG, "Song data did not arrive for %u s: stopped", (unsigned) (SONG_STARVE_MS / 1000));
      this->engine_.stop();
      return;
    }
  } else {
    this->song_starved_ = 0;
  }
  if (!this->engine_.wants_data() || this->engine_.feed_room() < SONG_RING / 2)
    return;
  if (this->song_retry_ != 0 && (int32_t) (now - this->song_retry_) < 0)
    return;
  const ManifestSong &s = this->man_songs_[this->current_];
  uint32_t room = this->engine_.feed_room(), missing = this->engine_.feed_missing();
  uint32_t n = room < missing ? room : missing, got = 0;
  int st = http_get_range(
      this->base_url_ + s.file, this->song_off_, n,
      [&](const uint8_t *d, size_t k) {
        this->engine_.feed(d, k);
        got += k;
        return true;
      },
      [this]() { this->fill_(); });
  this->song_off_ += got;  // a cut request keeps what arrived
  if (st != 206) {
    ESP_LOGW(TAG, "Song data at %u failed (HTTP %d), retrying", (unsigned) this->song_off_, st);
    this->song_retry_ = (millis() + 1000) | 1;
  } else {
    this->song_retry_ = 0;
  }
}

void MidiPlayer::set_idle_status_() {
  char buf[64];
  snprintf(buf, sizeof(buf), "Készenlét (%d hangszer, %u dal)", this->engine_.instrument_count(),
           (unsigned) this->man_songs_.size());
  this->set_status_(buf);
}

void MidiPlayer::do_ext_start_(PcmSource *src) {
  if (src == nullptr)
    return;
  if (this->ext_mode_ && this->ext_ == src && (this->audio_ == PLAYING || this->audio_ == STARTING)) {
    this->ext_stopping_ = false;
    return;
  }
  this->silence_();  // stops a MIDI song (or waits for the previous external ramp down)
  free(this->song_buf_);
  this->song_buf_ = nullptr;
  this->lost_ = nullptr;
  this->ext_mode_ = true;
  this->ext_ = src;
  this->ext_stopping_ = false;
  this->ext_gain_ = 0;
  this->ext_next_us_ = 0;
  this->ramp_ = 0;
  this->audio_ = STARTING;
  this->fill_();
  lnap_start();
  this->set_status_("Lejátszás: Sendspin");
}

void MidiPlayer::silence_() {
  if (this->audio_ == IDLE)
    return;
  if (this->ext_mode_ && this->ext_ != nullptr) {
    this->lost_ = this->ext_;
    this->ext_ = nullptr;
    this->lost_->output_lost();
  }
  this->engine_.halt();
  if (this->audio_ == PLAYING)
    this->ramp_ = RAMP;  // from the midpoint; STARTING ramps down from where it got to
  this->audio_ = ENDING;
  while (this->audio_ != IDLE) {
    this->fill_();
    vTaskDelay(pdMS_TO_TICKS(5));
  }
  this->ext_mode_ = false;
}

// Renders while the ring has room. Duty: 0 = silence (transistor off), mid = zero signal.
void MidiPlayer::fill_() {
  static int16_t pcm[CHUNK];
  static uint16_t duty[CHUNK];
  const int32_t mid = (int32_t) this->counts_ / 2;
  const int32_t span = mid - 2;
  while (lnap_free() >= CHUNK) {
    uint32_t t0 = micros();
    if (this->audio_ == STARTING) {
      for (int i = 0; i < CHUNK; i++) {
        duty[i] = (uint16_t) (mid * (this->ramp_ < RAMP ? this->ramp_ : RAMP) / RAMP);
        if (this->ramp_ < RAMP)
          this->ramp_++;
      }
      if (this->ramp_ >= RAMP)
        this->audio_ = PLAYING;
    } else if (this->audio_ == PLAYING && this->ext_mode_) {
      this->fill_ext_(pcm, duty, mid, span);
      this->beat_ = this->beat_det_.update(pcm, CHUNK);
    } else if (this->audio_ == PLAYING) {
      this->engine_.render(pcm, CHUNK);
      this->beat_ = this->beat_det_.update(pcm, CHUNK);
      for (int i = 0; i < CHUNK; i++)
        duty[i] = (uint16_t) (mid + ((int32_t) pcm[i] * span >> 15));
      if (!this->engine_.playing()) {
        this->audio_ = ENDING;
        this->ramp_ = RAMP;
      }
    } else if (this->audio_ == ENDING) {
      this->beat_ = 0;
      if (this->ramp_ == 0) {
        if (lnap_queued() == 0) {
          lnap_stop();
          this->audio_ = IDLE;
        }
        return;  // wait for the ring to drain
      }
      for (int i = 0; i < CHUNK; i++) {
        duty[i] = (uint16_t) (mid * this->ramp_ / RAMP);
        if (this->ramp_ > 0)
          this->ramp_--;
      }
    } else {
      return;
    }
    lnap_push(duty, CHUNK);
    this->busy_us_ += micros() - t0;
    uint32_t now = millis();
    if (now - this->window_start_ >= 1000) {
      this->load_ = this->busy_us_ / 1000.0f / (now - this->window_start_);
      this->busy_us_ = 0;
      this->window_start_ = now;
    }
  }
}

// One chunk of the external source. ext_next_us_ runs on with the samples pushed; it is re-derived from the ring
// position when they disagree (an underrun stalls the ring), which the source sees as a jump in its read clock.
void MidiPlayer::fill_ext_(int16_t *pcm, uint16_t *duty, int32_t mid, int32_t span) {
  int64_t est = clock_us() + static_cast<int64_t>(lnap_queued()) * 125 / 2 + ISR_LATENCY_US;
  if (this->ext_next_us_ == 0 || llabs(this->ext_next_us_ - est) > EXT_RESYNC_US) {
    if (this->ext_next_us_ != 0)
      this->ext_resyncs_++;
    this->ext_next_us_ = est;
  }
  this->ext_->pull(pcm, CHUNK, this->ext_next_us_);
  this->ext_next_us_ += CHUNK * 125 / 2;
  const float target = (this->ext_stopping_ || this->ext_muted_) ? 0.0f : powf(this->volume_, 1.5f);
  float g = this->ext_gain_;
  for (int i = 0; i < CHUNK; i++) {
    if (g < target)
      g = g + EXT_GAIN_STEP < target ? g + EXT_GAIN_STEP : target;
    else if (g > target)
      g = g - EXT_GAIN_STEP > target ? g - EXT_GAIN_STEP : target;
    int32_t v = static_cast<int32_t>(lrintf(pcm[i] * g));
    duty[i] = (uint16_t) (mid + (v * span >> 15));
  }
  this->ext_gain_ = g;
  if (this->ext_stopping_ && g == 0.0f) {
    this->audio_ = ENDING;
    this->ramp_ = RAMP;
    this->ext_ = nullptr;
    this->ext_stopping_ = false;
  }
}

}  // namespace ln882h_midi_player
}  // namespace esphome
