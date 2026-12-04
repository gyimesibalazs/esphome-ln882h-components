#pragma once

#include "esphome/core/defines.h"

#ifdef USE_LIBRETINY

#include <atomic>
#include <string>

#include "esphome/components/ln882h_midi_player/midi_player.h"
#include "esphome/components/number/number.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/core/component.h"
#include "esphome/core/helpers.h"
#include "esphome/core/preferences.h"
#ifdef USE_OTA_STATE_LISTENER
#include "esphome/components/ota/ota_backend.h"
#endif

#include "ss_audio.h"
#include "ss_session.h"

namespace esphome {
namespace ln882h_sendspin {

// Sendspin player: the Session runs in its own task ("sendspin") on an lwIP socket; audio goes through a
// PlaybackBuffer into the MIDI player's external source mode. Everything the main loop and the network task share
// goes through the atomics / the mutex below; preferences are written from loop() only.
class Ln882hSendspin : public Component,
                       public sendspin::SessionHost,
                       public ln882h_midi_player::PcmSource
#ifdef USE_OTA_STATE_LISTENER
    ,
                       public ota::OTAGlobalStateListener
#endif
{
 public:
  void set_player(ln882h_midi_player::MidiPlayer *p) { this->player_ = p; }
  void set_server(const std::string &host, uint16_t port, const std::string &path) {
    this->host_ = host;
    this->port_ = port;
    this->path_ = path;
  }
  void set_name(const std::string &name) { this->name_ = name; }
  void set_unpaired_access(bool on) { this->unpaired_access_ = on; }
  void set_status_sensor(text_sensor::TextSensor *s) { this->status_sensor_ = s; }
  void set_token_sensor(text_sensor::TextSensor *s) { this->token_sensor_ = s; }
  void set_volume_number(number::Number *n) { this->volume_number_ = n; }

  void setup() override;
  void loop() override;
  void dump_config() override;
  void on_shutdown() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }
#ifdef USE_OTA_STATE_LISTENER
  void on_ota_global_state(ota::OTAState state, float progress, uint8_t error, ota::OTAComponent *comp) override;
#endif

  // From YAML (main loop).
  void set_available(bool available);  // the box's main switch
  void set_volume(int volume);          // 0..100, the "Hangerő" number
  void forget_pairings();

  // SessionHost (network task)
  int64_t now_us() override;
  bool send(const uint8_t *data, size_t len) override;
  void close() override { this->want_close_ = true; }
  bool load_blob(sendspin::BlobId id, uint8_t *data, size_t len) override;
  bool save_blob(sendspin::BlobId id, const uint8_t *data, size_t len) override;
  void log(sendspin::LogLevel level, const char *text) override;
  void on_status(sendspin::Status status) override;
  void on_stream(bool active, uint32_t sample_rate) override;
  void on_command(int volume, bool muted) override;
  void on_paired(const char *server_id) override;

  // PcmSource (music task)
  size_t pull(int16_t *out, size_t n, int64_t play_us) override;
  void output_lost() override {
    this->output_lost_ = true;
    this->update_storage_();  // frees the playback storage before the song is allocated
  }
  void output_free() override { this->output_lost_ = false; }

 protected:
  static void task_entry_(void *arg);
  void task_();
  void run_connection_();
  void apply_pending_();  // network task: main-loop requests -> session
  void goodbye_and_wait_(const char *reason);
  void publish_status_();

  ln882h_midi_player::MidiPlayer *player_{nullptr};
  std::string host_, path_, name_;
  uint16_t port_{8927};
  bool unpaired_access_{true};
  text_sensor::TextSensor *status_sensor_{nullptr};
  text_sensor::TextSensor *token_sensor_{nullptr};
  number::Number *volume_number_{nullptr};

  sendspin::Session *session_{nullptr};
  sendspin::PlaybackBuffer *pb_{nullptr};
  int16_t *storage_{nullptr};  // guarded by storage_mtx_
  void *storage_mtx_{nullptr};
  bool storage_failed_{false};
  void update_storage_();
  void update_storage_locked_();
  int sock_{-1};
  bool want_close_{false};
  bool reached_active_{false};  // this connection got as far as server/activate (resets the back-off)
  bool in_setup_{false};
  ESPPreferenceObject pref_key_, pref_ppsk_, pref_recs_;

  // main loop -> network task
  std::atomic<int> req_volume_{-1};
  std::atomic<bool> req_available_{true};
  std::atomic<bool> req_goodbye_{false};
  std::atomic<bool> req_forget_{false};
  std::atomic<bool> goodbye_done_{false};
  std::atomic<const char *> goodbye_reason_{"shutdown"};
  // network / music task -> main loop
  std::atomic<uint8_t> status_{0};
  std::atomic<bool> stream_active_{false};
  std::atomic<uint32_t> stream_rate_{0};
  std::atomic<uint32_t> stream_starts_{0};
  std::atomic<int> cmd_volume_{-1};
  std::atomic<bool> cmd_muted_{false};
  std::atomic<uint32_t> cmd_ver_{0};
  std::atomic<bool> output_lost_{false};
  std::atomic<bool> paired_{false};
  Mutex blob_lock_;
  struct PendingBlobs {
    bool key, ppsk, recs;
    uint8_t key_data[32], ppsk_data[32];
    sendspin::PairingRecords recs_data;
  } pending_{};

  // main loop state
  bool main_on_{true};
  bool ext_on_{false};
  uint32_t seen_starts_{0}, seen_cmd_ver_{0};
  int volume_{60};
  bool muted_{false};
  std::string published_status_;
  uint32_t last_stats_ms_{0};
  bool logged_connected_heap_{false};
};

}  // namespace ln882h_sendspin
}  // namespace esphome

#endif  // USE_LIBRETINY
