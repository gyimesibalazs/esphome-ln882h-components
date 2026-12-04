#include "http_fetch.h"

#ifdef USE_LIBRETINY

#include <lwip/netdb.h>
#include <lwip/sockets.h>

#include <FreeRTOS.h>
#include <task.h>

#include <cerrno>
#include <cstdio>

#include <cstdlib>
#include <cstring>

namespace esphome {
namespace ln882h_midi_player {

static bool parse_url(const std::string &url, std::string &host, std::string &port, std::string &path) {
  if (url.compare(0, 7, "http://") != 0)
    return false;
  size_t h = 7, slash = url.find('/', h);
  std::string hostport = url.substr(h, slash == std::string::npos ? std::string::npos : slash - h);
  path = slash == std::string::npos ? "/" : url.substr(slash);
  size_t colon = hostport.find(':');
  host = hostport.substr(0, colon);
  port = colon == std::string::npos ? "80" : hostport.substr(colon + 1);
  return !host.empty();
}

int http_get(const std::string &url, const std::function<bool(int32_t)> &begin,
             const std::function<bool(const uint8_t *, size_t)> &data, uint32_t timeout_ms) {
  std::string host, port, path;
  if (!parse_url(url, host, port, path))
    return -1;
  struct addrinfo hints {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo *res = nullptr;
  if (lwip_getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || res == nullptr)
    return -2;
  int s = lwip_socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) {
    lwip_freeaddrinfo(res);
    return -3;
  }
  struct timeval tv;
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  lwip_setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  lwip_setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  int rc = lwip_connect(s, res->ai_addr, res->ai_addrlen);
  lwip_freeaddrinfo(res);
  if (rc != 0) {
    lwip_close(s);
    return -4;
  }
  std::string req = "GET " + path + " HTTP/1.0\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
  if (lwip_send(s, req.data(), req.size(), 0) != (int) req.size()) {
    lwip_close(s);
    return -5;
  }
  // headers
  static constexpr size_t BUF = 1024;
  char *buf = static_cast<char *>(malloc(BUF));
  if (buf == nullptr) {
    lwip_close(s);
    return -6;
  }
  size_t have = 0;
  int status = -7;
  char *body = nullptr;
  while (have < BUF - 1) {
    int n = lwip_recv(s, buf + have, BUF - 1 - have, 0);
    if (n <= 0)
      break;
    have += n;
    buf[have] = 0;
    body = strstr(buf, "\r\n\r\n");
    if (body != nullptr)
      break;
  }
  int32_t clen = -1;
  bool ok = body != nullptr;
  if (ok) {
    *body = 0;
    body += 4;
    if (sscanf(buf, "HTTP/%*d.%*d %d", &status) != 1)
      status = -8;
    for (char *p = buf; (p = strchr(p, '\n')) != nullptr;) {
      p++;
      if (strncasecmp(p, "Content-Length:", 15) == 0)
        clen = atol(p + 15);
    }
    ok = status == 200;
  }
  if (ok)
    ok = begin(clen);
  if (ok) {
    size_t first = have - (body - buf);
    if (first > 0)
      ok = data(reinterpret_cast<uint8_t *>(body), first);
    size_t total = first;
    // HTTP/1.0 with Connection: close, yet Home Assistant sometimes keeps the socket open: stop at Content-Length
    while (ok && (clen < 0 || total < (size_t) clen)) {
      int n = lwip_recv(s, buf, BUF, 0);
      if (n < 0) {
        status = -9;  // timeout / reset
        break;
      }
      if (n == 0)
        break;
      ok = data(reinterpret_cast<uint8_t *>(buf), n);
      total += n;
    }
    if (status == 200 && clen >= 0 && total != (size_t) clen)
      status = -10;  // cut short
  }
  free(buf);
  lwip_close(s);
  if (status == 200 && !ok)
    status = -11;  // aborted by the caller
  return status;
}

static uint32_t now_ms() { return (uint32_t) (xTaskGetTickCount() * portTICK_PERIOD_MS); }

// waits until the socket is readable / writable, calling idle() every 20 ms; false on timeout
static bool wait_socket(int s, bool write, uint32_t deadline, const std::function<void()> &idle) {
  for (;;) {
    fd_set set;
    FD_ZERO(&set);
    FD_SET(s, &set);
    struct timeval tv = {0, 20000};
    int n = lwip_select(s + 1, write ? nullptr : &set, write ? &set : nullptr, nullptr, &tv);
    if (n > 0)
      return true;
    if (n < 0 || (int32_t) (now_ms() - deadline) >= 0)
      return false;
    if (idle)
      idle();
  }
}

int http_get_range(const std::string &url, uint32_t offset, uint32_t length,
                   const std::function<bool(const uint8_t *, size_t)> &data, const std::function<void()> &idle,
                   uint32_t timeout_ms) {
  std::string host, port, path;
  if (length == 0 || !parse_url(url, host, port, path))
    return -1;
  struct addrinfo hints {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo *res = nullptr;
  if (lwip_getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || res == nullptr)
    return -2;
  int s = lwip_socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) {
    lwip_freeaddrinfo(res);
    return -3;
  }
  uint32_t deadline = now_ms() + timeout_ms;
  lwip_fcntl(s, F_SETFL, lwip_fcntl(s, F_GETFL, 0) | O_NONBLOCK);
  int rc = lwip_connect(s, res->ai_addr, res->ai_addrlen);
  lwip_freeaddrinfo(res);
  if (rc != 0) {
    int err = 0;
    socklen_t el = sizeof(err);
    if (errno != EINPROGRESS || !wait_socket(s, true, deadline, idle) ||
        lwip_getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
      lwip_close(s);
      return -4;
    }
  }
  char rng[64];
  snprintf(rng, sizeof(rng), "Range: bytes=%u-%u\r\n", (unsigned) offset, (unsigned) (offset + length - 1));
  std::string req = "GET " + path + " HTTP/1.0\r\nHost: " + host + "\r\n" + rng + "Connection: close\r\n\r\n";
  if (lwip_send(s, req.data(), req.size(), 0) != (int) req.size()) {  // small: fits the empty send buffer
    lwip_close(s);
    return -5;
  }
  static constexpr size_t BUF = 1024;
  char *buf = static_cast<char *>(malloc(BUF));
  if (buf == nullptr) {
    lwip_close(s);
    return -6;
  }
  int status = -7;
  size_t have = 0;
  char *body = nullptr;
  uint32_t total = 0;
  bool ok = true;
  while (ok && total < length) {
    if (!wait_socket(s, false, deadline, idle)) {
      status = -9;
      break;
    }
    if (body == nullptr) {  // headers
      int n = lwip_recv(s, buf + have, BUF - 1 - have, 0);
      if (n <= 0)
        break;
      have += n;
      buf[have] = 0;
      body = strstr(buf, "\r\n\r\n");
      if (body == nullptr) {
        if (have >= BUF - 1)
          break;
        continue;
      }
      body += 4;
      if (sscanf(buf, "HTTP/%*d.%*d %d", &status) != 1)
        status = -8;
      if (status != 206)
        break;
      size_t first = have - (body - buf);
      if (first > length)
        first = length;
      if (first > 0)
        ok = data(reinterpret_cast<uint8_t *>(body), first);
      total = first;
    } else {
      size_t want = length - total < BUF ? length - total : BUF;
      int n = lwip_recv(s, buf, want, 0);
      if (n <= 0)
        break;
      ok = data(reinterpret_cast<uint8_t *>(buf), n);
      total += n;
    }
  }
  free(buf);
  lwip_close(s);
  if (status == 206 && !ok)
    return -11;
  if (status == 206 && total != length)
    return -10;
  return status;
}

int http_get_string(const std::string &url, std::string &out, size_t max_len) {
  out.clear();
  return http_get(
      url, [&](int32_t len) { return len < 0 || (size_t) len <= max_len; },
      [&](const uint8_t *d, size_t n) {
        if (out.size() + n > max_len)
          return false;
        out.append(reinterpret_cast<const char *>(d), n);
        return true;
      });
}

}  // namespace ln882h_midi_player
}  // namespace esphome

#endif  // USE_LIBRETINY
