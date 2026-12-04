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

// Origin: https://github.com/Sendspin/time-filter, cpp/sendspin_time_filter.h at commit
// 531e2707a6e82f30efe335b0f87eaa4b29390021 (2026-10-14).
// Modified for ln882h_sendspin (2026-12-03): wrapped in namespace `sendspin`; std::mutex removed (not available on
// the bare-metal toolchain; see "Threading" below); count() accessor added; get_error() guarded against the infinite
// covariance of an empty filter. The arithmetic is unchanged and bit-identical to the reference (tested by
// tests/sendspin/test_time_filter.cpp against the unmodified reference).
//
// What the session needs:
//   update(measurement, max_error, time_added)  feed the lowest-max_error sample of a valid client/time burst:
//                                               measurement = ((T2-T1)+(T3-T4))/2, max_error = ((T4-T1)-(T3-T2))/2,
//                                               time_added = T4 (all integer microseconds, / 2 truncating).
//   compute_client_time(server_us)              server timestamp -> local microseconds (audio chunks).
//   compute_server_time(client_us)              local -> server microseconds.
//   count()                                     number of accepted measurements, saturating at min_samples (100);
//                                               conversions are meaningful once count() >= 1, and the first
//                                               client/state must wait for it.
//   get_error()                                 standard deviation of the offset estimate in microseconds.
//   reset()                                     forget everything (new connection).
//
// Threading: no internal lock. Call every method from one task, or serialise the calls yourself.
// Cost: double precision soft-float on the Cortex-M4F (a few hundred cycles per call); call it per chunk or per
// burst, never per sample.
#pragma once

#include <cstdint>

namespace sendspin {

/// Two-dimensional Kalman filter for NTP-style time synchronization between client and server.
///
/// Tracks the timestamp offset and the clock drift rate between a client and a server from round-trip measurements.
/// The state is [offset, drift] with a covariance matrix; an adaptive forgetting factor lets the filter recover from
/// network disruptions or server clock adjustments. All computations use double precision.
class SendspinTimeFilter {
 public:
  /// Configuration parameters (defaults = the values the spec says clients SHOULD use).
  struct Config {
    /// Diffusion coefficient for offset random walk, in µs / sqrt(µs), modeling clock jitter.
    double process_std_dev = 0.0;
    /// Diffusion coefficient for drift random walk, in 1 / sqrt(µs), modeling frequency wander.
    double drift_process_std_dev = 1e-11;
    /// Forgetting factor (>1) applied to covariances when large residuals are detected.
    double forget_factor = 2.0;
    /// Multiple of max_error that triggers adaptive forgetting.
    double adaptive_cutoff = 3.0;
    /// Minimum number of samples before adaptive forgetting is enabled.
    uint8_t min_samples = 100;
    /// Drift is used in conversions only when drift² > threshold² * drift_covariance.
    double drift_significance_threshold = 2.0;
    /// Scale from max_error to the measurement standard deviation.
    double max_error_scale = 0.5;
  };

  explicit SendspinTimeFilter(const Config &config);
  SendspinTimeFilter();

  /// Processes one measurement (offset in µs, half round trip in µs, client time of the measurement in µs).
  /// Samples with max_error <= 0 or a time_added not later than the previous accepted one are ignored.
  void update(int64_t measurement, int64_t max_error, int64_t time_added);

  /// Client timestamp (µs) -> server timestamp (µs).
  int64_t compute_server_time(int64_t client_time) const;

  /// Server timestamp (µs) -> client timestamp (µs).
  int64_t compute_client_time(int64_t server_time) const;

  /// Resets the filter to its initial uninitialized state.
  void reset();

  /// Standard deviation of the offset estimate in µs (INT64_MAX before the first measurement).
  int64_t get_error() const;

  /// Offset variance in µs² (INT64_MAX before the first measurement).
  int64_t get_covariance() const;

  /// Number of accepted measurements, saturating at Config::min_samples (the reference's `count_`).
  uint8_t count() const { return this->count_; }

 protected:
  int64_t last_update_;

  double offset_;
  double drift_;

  double offset_covariance_;
  double offset_drift_covariance_;
  double drift_covariance_;

  const double process_variance_;
  const double drift_process_variance_;
  const double forget_variance_factor_;
  const double adaptive_forgetting_cutoff_;
  const double drift_significance_threshold_squared_;
  const double max_error_scale_;

  bool use_drift_;
  uint8_t count_;
  const uint8_t min_samples_for_forgetting_;
};

}  // namespace sendspin
