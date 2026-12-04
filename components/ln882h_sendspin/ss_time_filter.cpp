// Copyright 2025 Sendspin Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Origin: https://github.com/Sendspin/time-filter, cpp/sendspin_time_filter.cpp at commit
// 531e2707a6e82f30efe335b0f87eaa4b29390021. Changes: namespace, no mutex, get_error()/get_covariance() guard
// (see ss_time_filter.h).

#include "ss_time_filter.h"

#include <cmath>
#include <cstdint>
#include <limits>

namespace sendspin {

SendspinTimeFilter::SendspinTimeFilter() : SendspinTimeFilter(Config{}) {}

SendspinTimeFilter::SendspinTimeFilter(const Config &config)
    : process_variance_(config.process_std_dev * config.process_std_dev),
      drift_process_variance_(config.drift_process_std_dev * config.drift_process_std_dev),
      forget_variance_factor_(config.forget_factor * config.forget_factor),
      adaptive_forgetting_cutoff_(config.adaptive_cutoff),
      drift_significance_threshold_squared_(config.drift_significance_threshold *
                                            config.drift_significance_threshold),
      max_error_scale_(config.max_error_scale),
      min_samples_for_forgetting_(config.min_samples) {
  this->reset();
}

void SendspinTimeFilter::update(int64_t measurement, int64_t max_error, int64_t time_added) {
  if (time_added <= this->last_update_) {
    // Non-monotonic timestamps (duplicates or out-of-order packets).
    return;
  }

  if (max_error <= 0) {
    // A zero max_error would collapse the measurement variance; a negative one is not a valid half-RTT.
    return;
  }

  const double dt = time_added - this->last_update_;
  const double dt_squared = dt * dt;
  this->last_update_ = time_added;

  const double update_std_dev = max_error * this->max_error_scale_;
  const double measurement_variance = update_std_dev * update_std_dev;

  // First measurement establishes the offset baseline.
  if (this->count_ <= 0) {
    ++this->count_;

    this->offset_ = measurement;
    this->offset_covariance_ = measurement_variance;
    this->drift_ = 0;

    return;
  }

  // Second measurement: initial drift from finite differences.
  if (this->count_ == 1) {
    ++this->count_;

    this->drift_ = (measurement - this->offset_) / dt;
    this->offset_ = measurement;

    this->drift_covariance_ = (this->offset_covariance_ + measurement_variance) / dt_squared;
    this->offset_covariance_ = measurement_variance;

    return;
  }

  // Prediction: F = [1, dt; 0, 1].
  double offset = this->offset_ + this->drift_ * dt;

  const double drift_process_variance = dt * this->drift_process_variance_;
  double new_drift_covariance = this->drift_covariance_ + drift_process_variance;

  double new_offset_drift_covariance = this->offset_drift_covariance_ + this->drift_covariance_ * dt;

  const double offset_process_variance = dt * this->process_variance_;
  double new_offset_covariance = this->offset_covariance_ + 2 * this->offset_drift_covariance_ * dt +
                                 this->drift_covariance_ * dt_squared + offset_process_variance;

  // Innovation and adaptive forgetting.
  const double residual = measurement - offset;
  const double max_residual_cutoff = max_error * this->adaptive_forgetting_cutoff_;

  if (this->count_ < this->min_samples_for_forgetting_) {
    ++this->count_;
  } else if (std::abs(residual) > max_residual_cutoff) {
    new_drift_covariance *= this->forget_variance_factor_;
    new_offset_drift_covariance *= this->forget_variance_factor_;
    new_offset_covariance *= this->forget_variance_factor_;
  }

  // Update, H = [1, 0].
  const double uncertainty = 1.0 / (new_offset_covariance + measurement_variance);

  const double offset_gain = new_offset_covariance * uncertainty;
  const double drift_gain = new_offset_drift_covariance * uncertainty;

  this->offset_ = offset + offset_gain * residual;
  this->drift_ += drift_gain * residual;

  this->drift_covariance_ = new_drift_covariance - drift_gain * new_offset_drift_covariance;
  this->offset_drift_covariance_ = new_offset_drift_covariance - drift_gain * new_offset_covariance;
  this->offset_covariance_ = new_offset_covariance - offset_gain * new_offset_covariance;

  // Apply drift in conversions only when it is statistically significant.
  const double drift_squared = this->drift_ * this->drift_;
  this->use_drift_ = drift_squared > this->drift_significance_threshold_squared_ * this->drift_covariance_;
}

int64_t SendspinTimeFilter::compute_server_time(int64_t client_time) const {
  // T_server = T_client + offset + drift * (T_client - T_last_update)
  const double dt = client_time - this->last_update_;
  const double effective_drift = this->use_drift_ ? this->drift_ : 0.0;

  const int64_t offset = std::round(this->offset_ + effective_drift * dt);
  return client_time + offset;
}

int64_t SendspinTimeFilter::compute_client_time(int64_t server_time) const {
  // T_client = (T_server - offset + drift * T_last_update) / (1 + drift)
  const double effective_drift = this->use_drift_ ? this->drift_ : 0.0;

  return std::round((static_cast<double>(server_time) - this->offset_ + effective_drift * this->last_update_) /
                    (1.0 + effective_drift));
}

void SendspinTimeFilter::reset() {
  this->count_ = 0;
  this->offset_ = 0.0;
  this->drift_ = 0.0;
  this->offset_covariance_ = std::numeric_limits<double>::infinity();
  this->offset_drift_covariance_ = 0.0;
  this->drift_covariance_ = 0.0;
  this->last_update_ = 0;
  this->use_drift_ = false;
}

int64_t SendspinTimeFilter::get_error() const {
  // Converting infinity to an integer is undefined behaviour (the reference does it before the first measurement).
  if (!std::isfinite(this->offset_covariance_))
    return std::numeric_limits<int64_t>::max();
  return std::round(std::sqrt(this->offset_covariance_));
}

int64_t SendspinTimeFilter::get_covariance() const {
  if (!std::isfinite(this->offset_covariance_))
    return std::numeric_limits<int64_t>::max();
  return std::round(this->offset_covariance_);
}

}  // namespace sendspin
