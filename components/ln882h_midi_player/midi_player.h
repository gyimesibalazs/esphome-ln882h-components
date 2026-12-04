#pragma once

#include <string>
#include <vector>

#include "esphome/components/sensor/sensor.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/core/component.h"
#include "esphome/core/helpers.h"
#include "beat_detect.h"
#include "inst_store.h"
#include "synth_engine.h"

namespace esphome {
namespace ln882h_midi_player {

// 64-bit local microsecond clock (micros() with wrap extension); the time base of an external PCM source.
int64_t clock_us();

// External PCM source (e.g. a network player). Called from the "music" task only.
class PcmSource {
 public:
  // Fill n 16 kHz samples whose first one leaves the DAC at local time play_us; return the number of real samples.
  virtual size_t pull(int16_t *out, size_t n, int64_t play_us) = 0;
  virtual void output_lost() = 0;  // a MIDI song (or an instrument sync) took the output from this source
  virtual void output_free() = 0;  // the output is free again after output_lost()

 protected:
  ~PcmSource() = default;
};

struct ManifestInst {
  uint8_t kind, num;
  uint32_t size, crc;
  std::string file;
};
struct ManifestSong {
  std::string file, title;
  uint32_t size;
};

// Instruments live in the flash store (synced from <base_url>manifest.txt), a song is streamed while it plays.
class MidiPlayer : public Component {
 public:
  void set_pin(uint32_t pin) { this->pin_ = pin; }
  void set_timer(uint8_t timer) { this->timer_ = timer; }
  // PWM carrier: lower = more duty steps (40 MHz / carrier), higher = less ripple in the speaker coil
  void set_carrier(uint32_t hz) { this->carrier_hz_ = hz; }
  void set_voices(int voices) { this->voices_ = voices; }
  void set_initial_volume(float v) { this->volume_ = v; }
  void set_base_url(const std::string &url) { this->base_url_ = url; }
  void set_status_sensor(text_sensor::TextSensor *s) { this->status_sensor_ = s; }
  void set_free_sensor(sensor::Sensor *s) { this->free_sensor_ = s; }

  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::LATE; }

  // Song by title or file name (from the manifest).
  void play(const std::string &song);
  void play_next();
  void stop();
  void sync();
  void set_volume(float v);  // the master volume (0..1); the external source gets amplitude v^1.5
  float get_volume() const { return this->volume_; }
  bool is_playing() const { return this->audio_ != IDLE && !this->ext_mode_; }  // a MIDI song
  // External source: ext_start stops a MIDI song and plays the source; a MIDI song started later takes the output
  // back (output_lost(), then output_free() when it ends). Both go through the command queue.
  void ext_start(PcmSource *src);
  void ext_stop();
  void set_ext_muted(bool muted) { this->ext_muted_ = muted; }
  // Beat pulse of what is playing (song or external source): jumps towards 1 on an onset, decays in ~150 ms; 0 when
  // nothing plays. It runs up to 128 ms ahead of the speaker (the output ring), which suits a motor's inertia.
  float beat() const { return this->audio_ == PLAYING ? this->beat_ : 0.0f; }
  bool sounding() const { return this->audio_ == PLAYING; }

 protected:
  enum Audio : uint8_t { IDLE, STARTING, PLAYING, ENDING };
  enum CmdType : uint8_t { CMD_PLAY, CMD_NEXT, CMD_STOP, CMD_SYNC, CMD_EXT_START, CMD_EXT_STOP };
  struct Cmd {
    CmdType type;
    PcmSource *src;
    char name[96];
  };
  static void task_entry_(void *arg);
  void task_();
  void send_(CmdType type, const std::string &name = "", PcmSource *src = nullptr);
  void fill_();
  void fill_ext_(int16_t *pcm, uint16_t *duty, int32_t mid, int32_t span);
  void silence_();  // ramps the output down and waits until it is off; an external source is told output_lost()
  void do_ext_start_(PcmSource *src);
  void set_idle_status_();
  bool load_manifest_();
  void do_sync_();
  void do_play_(int index);
  void pump_song_();
  void register_instruments_();
  void set_status_(const std::string &s);
  int find_song_(const std::string &name) const;

  uint32_t pin_{2};
  uint8_t timer_{4};
  uint32_t carrier_hz_{80000};
  int voices_{16};
  float volume_{0.6f};
  std::string base_url_;
  uint32_t counts_{0};
  void *queue_{nullptr};

  lnmusic::InstStore store_;
  lnmusic::Engine engine_;
  std::vector<ManifestInst> man_inst_;
  std::vector<ManifestSong> man_songs_;
  bool manifest_ok_{false};
  int current_{-1};
  uint8_t *song_buf_{nullptr};  // the song ring
  uint32_t song_off_{0};        // file offset of the next byte to request
  uint32_t song_retry_{0};      // millis() of the next request after a failure (0: now)
  uint32_t song_starved_{0};    // millis() when the song ran out of data (0: it has data)
  volatile Audio audio_{IDLE};
  uint32_t ramp_{0};

  // external source (music task only, except the flags)
  volatile bool ext_mode_{false};  // the output belongs to ext_ (STARTING / PLAYING / ENDING apply to it)
  PcmSource *ext_{nullptr};
  PcmSource *lost_{nullptr};      // source that lost the output to a song, told output_free() when it ends
  bool ext_stopping_{false};      // fading the gain to 0 before the ramp down
  volatile bool ext_muted_{false};
  float ext_gain_{0};
  int64_t ext_next_us_{0};        // output time of the next sample pushed to the ring (0: not set)
  uint32_t ext_resyncs_{0};
  lnmusic::BeatDetector beat_det_;
  volatile float beat_{0};

  // shared with loop()
  Mutex lock_;
  std::string status_;
  uint32_t status_ver_{0}, published_ver_{0};
  volatile int32_t free_kb_{-1};
  int32_t published_free_kb_{-2};
  text_sensor::TextSensor *status_sensor_{nullptr};
  sensor::Sensor *free_sensor_{nullptr};
  // load measurement
  uint32_t busy_us_{0};
  uint32_t window_start_{0};
  float load_{0};
};

}  // namespace ln882h_midi_player
}  // namespace esphome
