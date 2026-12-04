// Sample-based MIDI synthesizer for small MCUs. Instruments 'LNSI' (4-bit IMA ADPCM zones, 16 kHz) and songs 'LNM2'
// (pre-converted MIDI event streams) are produced by tools/mkbank.py. Portable C++ without platform dependencies, so
// the same code runs on the LN882H and in the host test renderer.
#pragma once

#include <cstddef>
#include <cstdint>

namespace lnmusic {

static constexpr uint32_t SAMPLE_RATE = 16000;
static constexpr int MAX_VOICES = 32;

#pragma pack(push, 1)
// One instrument, self-contained: header, zones, ADPCM data. Zone data offsets are relative to the header.
struct InstHeader {
  char magic[4];  // 'LNSI'
  uint8_t version;
  uint8_t kind;  // 0 melodic, 1 drum
  uint8_t num;   // GM program or drum key
  uint8_t n_zones;
  uint16_t gain;  // x4096
  uint16_t reserved;
  uint32_t size;  // whole instrument
};
struct Zone {
  uint8_t key_lo, key_hi, root, flags;  // flags: 1 = loop
  int16_t tune;                         // cents
  int16_t pred0;
  uint8_t idx0;
  uint8_t loop_idx;
  int16_t loop_pred;
  uint32_t data_off, length, loop_start, loop_end;
  uint16_t delay_ms, attack_ms, hold_ms, decay_ms, release_ms;
  uint16_t sustain_db10, atten_db100;
  uint8_t pad[6];
};
#pragma pack(pop)
static_assert(sizeof(InstHeader) == 16, "header");
static_assert(sizeof(Zone) == 48, "zone");

// Checks an instrument image; false if it is malformed.
bool valid_instrument(const uint8_t *data, uint32_t size);

class Engine {
 public:
  // Instruments stay where they are (flash) and must stay readable while registered.
  void clear_instruments();
  bool add_instrument(const uint8_t *data, uint32_t size);
  // Call after adding: programs without an instrument get the nearest one (same GM family first).
  void finish_instruments();
  int instrument_count() const { return this->n_inst_; }

  bool play(const uint8_t *song, uint32_t size);
  // Streamed song: the event bytes (the file after its 8-byte header, event_bytes of them) are fed into a ring the
  // caller owns while the song plays. If the feed falls behind, the song pauses (voices fade) until data arrives.
  bool play_stream(uint8_t *ring, uint32_t capacity, uint32_t event_bytes);
  uint32_t feed_room() const { return this->ring_ == nullptr ? 0 : this->cap_ - (this->wr_ - this->rd_); }
  uint32_t feed_missing() const { return this->ring_ == nullptr ? 0 : this->total_ - this->wr_; }
  void feed(const uint8_t *data, uint32_t n);
  bool wants_data() const { return this->active_ && this->feed_missing() > 0; }
  bool starved() const { return this->active_ && this->starved_; }
  void stop();  // releases every voice and ends the song (150 ms fade)
  void halt();  // silent at once
  bool playing() const { return this->active_ || this->active_count_() > 0; }
  void set_volume(float v) { this->volume_ = v < 0 ? 0 : (v > 1 ? 1 : v); }
  void set_max_voices(int n) { this->max_voices_ = n < 1 ? 1 : (n > MAX_VOICES - 8 ? MAX_VOICES - 8 : n); }
  // Renders n samples (mono, int16).
  void render(int16_t *out, int n);
  int voices_in_use() const { return this->active_count_(); }
  uint32_t stolen() const { return this->stolen_; }
  uint32_t position_ms() const { return this->time_ / (SAMPLE_RATE / 1000); }

 protected:
  enum Stage : uint8_t { OFF, DELAY, ATTACK, HOLD, DECAY, SUSTAIN, RELEASE };
  struct Voice {
    const Zone *z;
    const uint8_t *data;
    Stage stage;
    bool dying;  // stolen: fast release, does not count against max_voices
    uint8_t ch, key;
    uint32_t start;    // song time at note on (for stealing)
    uint32_t release;  // song time at note off
    uint32_t cur;      // index of s1
    uint32_t frac, step;
    int32_t pred;
    int idx;
    int16_t s0, s1;
    uint32_t t;  // samples in the current envelope stage
    float amp;   // amplitude at the end of the last block
    float rel_db, rel_rate;
    float gain;  // velocity x instrument x attenuation
  };
  struct Channel {
    uint8_t program;
    float gain;
  };

  int16_t decode_(Voice &v, uint32_t i);
  float env_advance_(Voice &v, uint32_t n);
  void note_on_(uint8_t ch, uint8_t key, uint8_t vel);
  void note_off_(uint8_t ch, uint8_t key);
  void events_();
  void release_all_();
  void begin_(const uint8_t *buf, uint8_t *ring, uint32_t cap, uint32_t total);
  uint8_t byte_(uint32_t off) const { return off < this->total_ ? this->buf_[off % this->cap_] : 0xFF; }
  int active_count_() const;
  Voice *alloc_voice_();

  const InstHeader *melodic_[128]{};
  const InstHeader *resolved_[128]{};  // melodic_ with fallbacks
  const InstHeader *drum_[128]{};
  int n_inst_{0};

  // event bytes: buf_[offset % cap_] (a whole song in memory: cap_ = total_ = wr_; streamed: ring_ = buf_)
  const uint8_t *buf_{nullptr};
  uint8_t *ring_{nullptr};
  uint32_t cap_{1}, total_{0}, rd_{0}, wr_{0};
  bool active_{false}, need_delta_{false}, starved_{false};
  uint32_t next_event_ms_{0};
  uint32_t time_{0};  // samples
  Channel ch_[16];
  Voice v_[MAX_VOICES];
  int max_voices_{16};
  float volume_{0.6f};
  uint32_t stolen_{0};
};

}  // namespace lnmusic
