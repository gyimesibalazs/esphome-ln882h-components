// Audio path of the Sendspin player: 48 kHz -> 16 kHz decimator and the timestamped playback buffer with sync
// correction. Plain C++17, no heap, integer arithmetic per sample.
#pragma once

#include <cstddef>
#include <cstdint>

namespace sendspin {

// 48 kHz -> 16 kHz, mono int16. 97-tap linear-phase FIR (Parks-McClellan, Q15, designed by
// tests/sendspin/a2_design_decimator.py): pass band 0..7 kHz within +/-0.32 dB, >= 52 dB from 8 kHz up.
// Only every third FIR output is computed (one 49-multiply symmetric FIR per OUTPUT sample).
// process() returns floor((carry + n) / 3) samples, carry = inputs since reset() modulo 3. in and out may be the
// same buffer.
//
// Timing: output sample m (counted from reset()) is computed when input sample 3m+2 arrives and represents input
// sample 3m+2-48, i.e. it is GROUP_DELAY_US late. For a chunk whose first 48 kHz sample is due at T, with
// c = (inputs before this call) % 3, the first output of the call is due at
//   T + (2 - c) * 1e6 / 48000 - GROUP_DELAY_US     (the integer form: T + (2 - c) * 125 / 6 - 1000).
class Decimator3 {
 public:
  static constexpr int TAPS = 97;
  static constexpr int32_t GROUP_DELAY_US = 1000;  // (TAPS - 1) / 2 = 48 input samples at 48 kHz

  Decimator3() { this->reset(); }
  void reset();
  size_t process(const int16_t *in, size_t n, int16_t *out);

 private:
  int16_t hist_[2 * TAPS];  // delay line stored twice so the window is always contiguous
  uint16_t pos_;            // newest sample at hist_[pos_] (and hist_[pos_ + TAPS])
  uint8_t phase_;           // inputs since the last output (the carry)
};

struct PlayerStats {
  uint32_t chunks;            // write() calls
  uint32_t late_dropped;      // chunks dropped whole: late, or entirely overlapping queued audio
  uint32_t overflow_dropped;  // chunks dropped because the ring (or the segment list) was full
  uint32_t underruns;         // episodes: the queue ran dry while playing (clear() is not one)
  uint32_t inserted, deleted;  // single-sample sync corrections
  uint32_t resyncs;           // one-shot resyncs beyond the hard limit
  int32_t sync_error_us;      // last measured error: due time of the next sample - its output time (+: audio early)
  uint32_t buffered_ms;
};

// Timestamped mono 16 kHz PCM between the network task (write side) and the audio task (read side).
// All times are LOCAL microseconds (already converted with the time filter, output delay subtracted).
// One writer, one reader; every public method except the const accessors takes the lock set with set_lock().
class PlaybackBuffer {
 public:
  PlaybackBuffer(int16_t *storage, size_t capacity_samples);  // caller-owned storage
  void set_lock(void (*lock)(void *), void (*unlock)(void *), void *arg);  // optional (host tests run unlocked)
  // Writer. Appends a chunk whose first sample is due at local_play_us. Late chunks (ending before
  // max(now_us, end of the last read)) are dropped, a late head is cut off. Against the queued tail: within
  // +/-CONTIG_TOL the chunk is appended (the small difference is left to the reader's soft correction); a larger gap
  // starts a new segment that plays exactly at its timestamp; a larger overlap drops the overlapping head.
  // A chunk that does not fit is dropped whole (stats.overflow_dropped).
  void write(int64_t local_play_us, const int16_t *pcm, size_t n, int64_t now_us);
  void clear();                             // stream/clear without from_timestamp, stream/end
  // Swap the sample storage (nullptr / 0: none, written audio is dropped and reads give silence). Drops everything
  // queued. Lets the owner hold the storage only while a stream plays; the old storage may be freed on return.
  void set_storage(int16_t *storage, size_t capacity_samples);
  void clear_from(int64_t local_play_us);   // stream/clear with from_timestamp: drops queued samples due at or after
  // Reader. Fills exactly n samples that will leave the output starting at out_play_us (silence where nothing is
  // due). Inside +/-DEADBAND nothing is corrected; outside it one sample is inserted / deleted at most once per
  // 200 output samples (0.5 %); beyond +/-HARD_LIMIT a one-shot resync (skip or silence). A segment start (first
  // audio, after an underrun, a clear or a gap) is placed exactly at its timestamp. Returns the number of real
  // (non-silence) samples.
  size_t read(int64_t out_play_us, int16_t *out, size_t n);
  bool empty() const { return this->count_ == 0; }
  uint32_t buffered_ms() const { return this->count_ / 16; }
  const PlayerStats &stats() const { return this->stats_; }
  // Re-anchor every queued timestamp by delta (the time filter moved).
  void shift_time(int64_t delta_us);

  static constexpr int MAX_SEGMENTS = 8;
  static constexpr int MAX_ANCHORS = 32;

 private:
  // A timestamp taken from a written chunk: sample `seq` is due at play_us, later samples every 62.5 µs until the
  // next anchor. An anchor with new_segment set starts a segment (placed exactly; nothing before it is contiguous).
  struct Anchor {
    int64_t play_us;
    uint32_t seq;
    bool new_segment;
  };

  int64_t due_(const Anchor &a, uint32_t seq) const;
  uint32_t ring_pos_(uint32_t offset) const;  // ring index of sample rd_seq_ + offset
  int16_t at_(uint32_t offset) const { return this->buf_[this->ring_pos_(offset)]; }
  void consume_(uint32_t k);
  void drop_all_();
  void pop_anchor_();
  void count_since_corr_(uint32_t k) {
    this->since_corr_ = this->since_corr_ + k < (1u << 30) ? this->since_corr_ + k : (1u << 30);
  }
  void lock_() const {
    if (this->lock_fn_)
      this->lock_fn_(this->lock_arg_);
  }
  void unlock_() const {
    if (this->unlock_fn_)
      this->unlock_fn_(this->lock_arg_);
  }

  int16_t *buf_;
  uint32_t cap_;
  uint32_t rd_idx_ = 0;  // ring index of the next sample to read
  uint32_t rd_seq_ = 0;  // sequence number of the next sample to read (wraps; queue = rd_seq_ .. rd_seq_ + count_)
  volatile uint32_t count_ = 0;
  Anchor anchors_[MAX_ANCHORS];
  uint8_t n_anchors_ = 0;  // anchors_[0] covers rd_seq_ whenever count_ > 0
  uint8_t n_segments_ = 0;
  bool started_ = false;   // head segment has been aligned and is playing
  bool playing_ = false;   // real audio was output since the last underrun / clear
  bool have_horizon_ = false;
  uint32_t since_corr_ = 0;  // output samples since the last correction
  int64_t horizon_us_ = 0;   // output time just past the last read
  PlayerStats stats_{};
  void (*lock_fn_)(void *) = nullptr;
  void (*unlock_fn_)(void *) = nullptr;
  void *lock_arg_ = nullptr;
};

}  // namespace sendspin
