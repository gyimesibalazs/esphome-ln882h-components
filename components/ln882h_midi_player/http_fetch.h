// Minimal blocking HTTP/1.0 GET over lwIP sockets (plain HTTP on the local network). Runs in the player task.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace esphome {
namespace ln882h_midi_player {

// Calls begin(content_length or -1) once the headers are in, then data() for each piece of the body; returning
// false from either aborts. Returns the HTTP status, or a negative error.
int http_get(const std::string &url, const std::function<bool(int32_t)> &begin,
             const std::function<bool(const uint8_t *, size_t)> &data, uint32_t timeout_ms = 10000);

// One piece of a file (HTTP Range, the server must answer 206): bytes offset .. offset + length - 1 go to data().
// The call never blocks for more than ~20 ms at a time: idle() runs in between (connect, waiting for data), so a
// caller that feeds an audio output can keep doing so. Returns 206, or another status / a negative error.
int http_get_range(const std::string &url, uint32_t offset, uint32_t length,
                   const std::function<bool(const uint8_t *, size_t)> &data, const std::function<void()> &idle,
                   uint32_t timeout_ms = 8000);

// Whole body into a std::string (small files: the manifest).
int http_get_string(const std::string &url, std::string &out, size_t max_len);

}  // namespace ln882h_midi_player
}  // namespace esphome
