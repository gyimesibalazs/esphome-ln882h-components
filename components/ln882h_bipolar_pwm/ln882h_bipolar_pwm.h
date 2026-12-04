#pragma once

#include "esphome/core/component.h"
#include "esphome/core/hal.h"
#include "esphome/components/output/float_output.h"

namespace esphome::ln882h_bipolar_pwm {

// Two outputs of one LN882H advanced timer that drive the same LED string from its two ends (an H-bridge or two
// push-pull legs): only one of them may be active at any time. They share each PWM period: channel 1 (output A) is
// high at the start of the period, channel 2 (output B) at its end, so they never overlap while
// duty 1 + duty 2 <= 100 %. A larger sum is scaled down to fit. `gap` keeps a minimum time between the end of
// channel 1 and the start of channel 2 (only there: at the period boundary channel 2 ends exactly where channel 1
// starts).
class BipolarPWM : public Component {
 public:
  void set_pins(InternalGPIOPin *pin_a, InternalGPIOPin *pin_b) {
    this->pin_[0] = pin_a;
    this->pin_[1] = pin_b;
  }
  void set_timer(uint8_t timer) { this->timer_ = timer; }
  void set_frequency(float frequency) { this->frequency_ = frequency; }
  void set_gap_us(uint32_t gap_us) { this->gap_us_ = gap_us; }

  void setup() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::HARDWARE; }

  // channel 0 = output A (channel 1 in the YAML), 1 = output B (channel 2)
  void write(uint8_t channel, float state);

 protected:
  void apply_();
  void set_channel_(uint8_t channel, uint32_t count);

  InternalGPIOPin *pin_[2]{nullptr, nullptr};
  uint8_t timer_{5};
  float frequency_{1000.0f};
  uint32_t gap_us_{0};

  bool ready_{false};
  uint32_t counts_{0};      // timer counts per period
  uint32_t gap_counts_{0};
  float want_[2]{0.0f, 0.0f};
  uint32_t cur_[2]{0, 0};   // counts high per period now on the pins
};

class BipolarPWMChannel : public output::FloatOutput {
 public:
  void set_parent(BipolarPWM *parent) { this->parent_ = parent; }
  void set_channel(uint8_t channel) { this->channel_ = channel; }

 protected:
  void write_state(float state) override { this->parent_->write(this->channel_, state); }

  BipolarPWM *parent_{nullptr};
  uint8_t channel_{0};
};

}  // namespace esphome::ln882h_bipolar_pwm
