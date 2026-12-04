#include "ln882h_bipolar_pwm.h"
#include "esphome/core/log.h"

#include <cmath>

extern "C" {
uint32_t lnbp_timer_init(uint8_t timer, uint32_t freq_hz);
void lnbp_pin_init(uint32_t pin, uint8_t timer, int b);
void lnbp_pin_steady(uint32_t pin, int level);
void lnbp_pin_timer(uint32_t pin);
void lnbp_compare(uint8_t timer, int b, uint16_t value);
uint32_t lnbp_apb0_hz(void);
}

namespace esphome::ln882h_bipolar_pwm {

static const char *const TAG = "ln882h_bipolar_pwm";

void BipolarPWM::setup() {
  // both pins low before anything else
  for (uint8_t ch = 0; ch < 2; ch++)
    lnbp_pin_init(this->pin_[ch]->get_pin(), this->timer_, ch);
  this->counts_ = lnbp_timer_init(this->timer_, static_cast<uint32_t>(lroundf(this->frequency_)));
  if (this->counts_ == 0) {
    ESP_LOGE(TAG, "Cannot make %.1f Hz on timer %u", this->frequency_, this->timer_);
    this->mark_failed();
    return;
  }
  // timer clock = APB0 / divider; the gap in counts follows from the period
  const float clocks_per_us = this->counts_ * this->frequency_ / 1e6f;
  this->gap_counts_ = static_cast<uint32_t>(ceilf(this->gap_us_ * clocks_per_us));
  if (this->gap_counts_ >= this->counts_)
    this->gap_counts_ = this->counts_ - 1;
  this->cur_[0] = this->cur_[1] = 0;
  this->ready_ = true;
  this->apply_();
}

void BipolarPWM::dump_config() {
  ESP_LOGCONFIG(TAG,
                "LN882H bipolar PWM:\n"
                "  Timer: %u (outputs A, B)\n"
                "  Frequency: %.1f Hz, %u counts per period (APB0 %u Hz)\n"
                "  Gap: %u us (%u counts)",
                this->timer_, this->frequency_, (unsigned) this->counts_, (unsigned) lnbp_apb0_hz(),
                (unsigned) this->gap_us_, (unsigned) this->gap_counts_);
  LOG_PIN("  Channel 1 (A) pin: ", this->pin_[0]);
  LOG_PIN("  Channel 2 (B) pin: ", this->pin_[1]);
}

void BipolarPWM::write(uint8_t channel, float state) {
  if (channel > 1)
    return;
  if (!std::isfinite(state) || state < 0.0f)
    state = 0.0f;
  if (state > 1.0f)
    state = 1.0f;
  this->want_[channel] = state;
  if (this->ready_)
    this->apply_();  // before setup() the value is kept and applied there
}

void BipolarPWM::apply_() {
  const uint32_t n = this->counts_;
  uint32_t c[2];
  for (uint8_t ch = 0; ch < 2; ch++)
    c[ch] = static_cast<uint32_t>(lroundf(this->want_[ch] * n));
  if (c[0] > 0 && c[1] > 0) {
    // both active: they share the period, minus the gap between them
    const uint32_t room = n - this->gap_counts_;
    if (c[0] + c[1] > room) {
      const uint64_t sum = static_cast<uint64_t>(c[0]) + c[1];
      c[0] = static_cast<uint32_t>((static_cast<uint64_t>(c[0]) * room + sum / 2) / sum);
      c[1] = room - c[0];
    }
  }
  // Write the channel that shrinks first: every state in between then also has c[0] + c[1] <= the larger of the
  // old and the new sum, so the outputs never overlap, whenever the hardware takes each compare value.
  if (c[0] < this->cur_[0]) {
    this->set_channel_(0, c[0]);
    this->set_channel_(1, c[1]);
  } else {
    this->set_channel_(1, c[1]);
    this->set_channel_(0, c[0]);
  }
}

void BipolarPWM::set_channel_(uint8_t channel, uint32_t count) {
  if (count == this->cur_[channel])
    return;
  const uint32_t n = this->counts_;
  const uint32_t pin = this->pin_[channel]->get_pin();
  if (count == 0 || count >= n) {
    // 0 % / 100 %: steady level, timer output disconnected (100 % only happens with the other channel at 0)
    lnbp_pin_steady(pin, count >= n);
  } else {
    // A is high for the first `count` clocks, B for the last `count` clocks of the period
    lnbp_compare(this->timer_, channel, static_cast<uint16_t>(channel == 0 ? count : n - count));
    if (this->cur_[channel] == 0 || this->cur_[channel] >= n)
      lnbp_pin_timer(pin);
  }
  this->cur_[channel] = count;
}

}  // namespace esphome::ln882h_bipolar_pwm
