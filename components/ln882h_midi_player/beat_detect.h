// Beat pulse from the audio that is being played (songs and external streams alike): a value that jumps towards 1 on
// a note onset / drum hit and decays in ~150 ms, for moving something to the music. Portable, no allocation.
#pragma once

#include <cstdint>

namespace lnmusic {

class BeatDetector {
 public:
  static constexpr int MIN_GAP = 11;  // chunks between two onsets (176 ms at 256 samples of 16 kHz)

  void reset() { *this = BeatDetector(); }
  // One chunk of 16 kHz samples (about 16 ms); returns the pulse (0..1).
  float update(const int16_t *pcm, int n) {
    uint32_t full = 0, low = 0;
    for (int i = 0; i < n; i++) {
      int32_t x = pcm[i];
      this->lp_ += (x * 256 - this->lp_) >> 4;  // one pole at ~165 Hz: the bass and the drums
      int32_t l = this->lp_ >> 8;
      full += (uint32_t) (x < 0 ? -x : x);
      low += (uint32_t) (l < 0 ? -l : l);
    }
    float e = ((float) full + 3.0f * (float) low) / (float) n;
    float flux = e - this->prev_;
    this->prev_ = e;
    this->avg_ += (e - this->avg_) * (1.0f / 64.0f);  // ~1 s
    this->since_++;
    this->pulse_ *= 0.90f;
    if (this->since_ >= MIN_GAP && e > 60.0f && flux > 0.30f * this->avg_ + 20.0f) {
      float s = 0.5f + flux / (this->avg_ + 1.0f);
      this->pulse_ = s > 1.0f ? 1.0f : (s > this->pulse_ ? s : this->pulse_);
      this->since_ = 0;
      this->onsets_++;
    }
    return this->pulse_;
  }
  uint32_t onsets() const { return this->onsets_; }

 protected:
  int32_t lp_{0};
  float prev_{0}, avg_{0}, pulse_{0};
  int since_{MIN_GAP};
  uint32_t onsets_{0};
};

}  // namespace lnmusic
