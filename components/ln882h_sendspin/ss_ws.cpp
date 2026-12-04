#include "ss_ws.h"

#include <cstdio>
#include <cstring>

#include "ss_crypto.h"

namespace sendspin {

namespace {

// SHA-1 is only needed for Sec-WebSocket-Accept, so it lives here (one-shot, input <= 119 bytes).
inline uint32_t rol(uint32_t x, unsigned r) { return (x << r) | (x >> (32 - r)); }

void sha1_block(uint32_t h[5], const uint8_t *p) {
  uint32_t w[16];
  for (int i = 0; i < 16; i++)
    w[i] = (uint32_t) p[4 * i] << 24 | (uint32_t) p[4 * i + 1] << 16 | (uint32_t) p[4 * i + 2] << 8 | p[4 * i + 3];
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
  for (int i = 0; i < 80; i++) {
    if (i >= 16) w[i & 15] = rol(w[(i + 13) & 15] ^ w[(i + 8) & 15] ^ w[(i + 2) & 15] ^ w[i & 15], 1);
    uint32_t f, k;
    if (i < 20) {
      f = (b & c) | (~b & d);
      k = 0x5a827999;
    } else if (i < 40) {
      f = b ^ c ^ d;
      k = 0x6ed9eba1;
    } else if (i < 60) {
      f = (b & c) | (b & d) | (c & d);
      k = 0x8f1bbcdc;
    } else {
      f = b ^ c ^ d;
      k = 0xca62c1d6;
    }
    uint32_t t = rol(a, 5) + f + e + k + w[i & 15];
    e = d;
    d = c;
    c = rol(b, 30);
    b = a;
    a = t;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
}

void sha1(const uint8_t *d, size_t n, uint8_t out[20]) {
  uint32_t h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
  uint8_t blk[64];
  size_t i = 0;
  for (; i + 64 <= n; i += 64) sha1_block(h, d + i);
  size_t r = n - i;
  memcpy(blk, d + i, r);
  blk[r++] = 0x80;
  if (r > 56) {
    memset(blk + r, 0, 64 - r);
    sha1_block(h, blk);
    r = 0;
  }
  memset(blk + r, 0, 56 - r);
  uint64_t bits = (uint64_t) n * 8;
  for (int j = 0; j < 8; j++) blk[56 + j] = (uint8_t) (bits >> (56 - 8 * j));
  sha1_block(h, blk);
  for (int j = 0; j < 5; j++) {
    out[4 * j] = (uint8_t) (h[j] >> 24);
    out[4 * j + 1] = (uint8_t) (h[j] >> 16);
    out[4 * j + 2] = (uint8_t) (h[j] >> 8);
    out[4 * j + 3] = (uint8_t) h[j];
  }
}

// Standard base64 with padding (the handshake headers do not use the url alphabet).
size_t b64std_encode(const uint8_t *in, size_t n, char *out) {
  size_t o = b64url_encode(in, n, out);
  for (size_t i = 0; i < o; i++) {
    if (out[i] == '-') out[i] = '+';
    if (out[i] == '_') out[i] = '/';
  }
  while (o % 4) out[o++] = '=';
  out[o] = '\0';
  return o;
}

char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char) (c - 'A' + 'a') : c; }

bool ieq(const char *a, size_t alen, const char *b) {
  size_t blen = strlen(b);
  if (alen != blen) return false;
  for (size_t i = 0; i < alen; i++)
    if (lower(a[i]) != lower(b[i])) return false;
  return true;
}

// True if the comma-separated header value contains token (case-insensitive).
bool has_token(const char *v, size_t len, const char *token) {
  size_t i = 0;
  while (i < len) {
    while (i < len && (v[i] == ' ' || v[i] == '\t' || v[i] == ',')) i++;
    size_t s = i;
    while (i < len && v[i] != ',') i++;
    size_t e = i;
    while (e > s && (v[e - 1] == ' ' || v[e - 1] == '\t')) e--;
    if (ieq(v + s, e - s, token)) return true;
  }
  return false;
}

}  // namespace

WsClient::WsClient(uint8_t *rx_buf, size_t rx_cap) : rx_buf_(rx_buf), rx_cap_(rx_cap) { reset(); }

void WsClient::reset() {
  error_ = false;
  hs_done_ = false;
  hs_len_ = 0;
  accept_[0] = '\0';
  hdr_len_ = 0;
  hdr_need_ = 2;
  in_payload_ = false;
  frame_fin_ = false;
  frame_op_ = 0;
  frame_left_ = 0;
  msg_op_ = 0;
  msg_reset_ = false;
  msg_len_ = 0;
  ctrl_len_ = 0;
}

size_t WsClient::build_request(const char *host, uint16_t port, const char *path, char *out, size_t cap) {
  uint8_t nonce[16];
  random_bytes(nonce, sizeof(nonce));
  char key[25];
  b64std_encode(nonce, sizeof(nonce), key);
  static const char GUID[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  uint8_t cat[24 + sizeof(GUID) - 1];
  memcpy(cat, key, 24);
  memcpy(cat + 24, GUID, sizeof(GUID) - 1);
  uint8_t digest[20];
  sha1(cat, sizeof(cat), digest);
  b64std_encode(digest, 20, accept_);
  int r = snprintf(out, cap,
                   "GET %s HTTP/1.1\r\n"
                   "Host: %s:%u\r\n"
                   "Upgrade: websocket\r\n"
                   "Connection: Upgrade\r\n"
                   "Sec-WebSocket-Key: %s\r\n"
                   "Sec-WebSocket-Version: 13\r\n"
                   "\r\n",
                   (path && path[0]) ? path : "/", host, (unsigned) port, key);
  if (r < 0 || (size_t) r >= cap) return 0;
  hs_len_ = 0;
  hs_done_ = false;
  return (size_t) r;
}

size_t WsClient::feed_handshake(const uint8_t *in, size_t n, bool *done) {
  *done = hs_done_;
  if (error_ || hs_done_) return 0;
  size_t i = 0;
  while (i < n) {
    if (hs_len_ >= rx_cap_) {
      error_ = true;
      return i;
    }
    rx_buf_[hs_len_++] = in[i++];
    if (hs_len_ >= 4 && memcmp(rx_buf_ + hs_len_ - 4, "\r\n\r\n", 4) == 0) {
      if (!check_response_()) {
        error_ = true;
        return i;
      }
      hs_done_ = true;
      *done = true;
      return i;
    }
  }
  return i;
}

bool WsClient::check_response_() {
  const char *p = reinterpret_cast<const char *>(rx_buf_);
  const char *end = p + hs_len_ - 2;  // up to and including the last header's CRLF
  if (accept_[0] == '\0') return false;
  if (hs_len_ < 12 || (memcmp(p, "HTTP/1.1 101", 12) != 0)) return false;
  bool upgrade = false, connection = false, accept = false;
  const char *line = static_cast<const char *>(memchr(p, '\n', end - p));
  while (line != nullptr && line + 1 < end) {
    line++;
    const char *eol = static_cast<const char *>(memchr(line, '\n', end - line));
    if (eol == nullptr) break;
    const char *le = eol;
    if (le > line && le[-1] == '\r') le--;
    const char *colon = static_cast<const char *>(memchr(line, ':', le - line));
    if (colon != nullptr) {
      const char *v = colon + 1;
      while (v < le && (*v == ' ' || *v == '\t')) v++;
      const char *ve = le;
      while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
      size_t nlen = colon - line, vlen = ve - v;
      if (ieq(line, nlen, "upgrade")) {
        upgrade = ieq(v, vlen, "websocket");
      } else if (ieq(line, nlen, "connection")) {
        connection = has_token(v, vlen, "upgrade");
      } else if (ieq(line, nlen, "sec-websocket-accept")) {
        accept = vlen == strlen(accept_) && memcmp(v, accept_, vlen) == 0;
      } else if (ieq(line, nlen, "sec-websocket-extensions") || ieq(line, nlen, "sec-websocket-protocol")) {
        return false;  // nothing was offered, so nothing may be selected
      }
    }
    line = eol;
  }
  return upgrade && connection && accept;
}

// Validates a complete frame header. False: protocol error.
bool WsClient::header_done_() {
  uint8_t b0 = hdr_[0], b1 = hdr_[1];
  if (b0 & 0x70) return false;  // RSV bits: no extension negotiated
  if (b1 & 0x80) return false;  // a server must not mask
  uint64_t len = b1 & 0x7f;
  if (len == 126) {
    len = (uint64_t) hdr_[2] << 8 | hdr_[3];
  } else if (len == 127) {
    len = 0;
    for (int i = 0; i < 8; i++) len = len << 8 | hdr_[2 + i];
    if (len >> 63) return false;
  }
  frame_fin_ = (b0 & 0x80) != 0;
  frame_op_ = b0 & 0x0f;
  frame_left_ = len;
  switch (frame_op_) {
    case OP_CONT:
      if (msg_op_ == 0) return false;
      break;
    case OP_TEXT:
    case OP_BINARY:
      if (msg_op_ != 0) return false;  // a new data message inside a fragmented one
      msg_op_ = frame_op_;
      msg_len_ = 0;
      break;
    case OP_CLOSE:
    case OP_PING:
    case OP_PONG:
      if (!frame_fin_ || len > 125) return false;
      ctrl_len_ = 0;
      return true;
    default:
      return false;
  }
  return len <= rx_cap_ - msg_len_;  // oversize message
}

size_t WsClient::feed(const uint8_t *in, size_t n, WsMessage *msg) {
  msg->kind = WsMessage::NONE;
  msg->data = nullptr;
  msg->len = 0;
  if (error_) return 0;
  if (msg_reset_) {
    msg_reset_ = false;
    msg_op_ = 0;
    msg_len_ = 0;
  }
  size_t i = 0;
  while (i < n || (in_payload_ && frame_left_ == 0)) {
    if (!in_payload_) {
      hdr_[hdr_len_++] = in[i++];
      if (hdr_len_ == 2) {
        uint8_t l7 = hdr_[1] & 0x7f;
        hdr_need_ = 2 + (l7 == 126 ? 2 : l7 == 127 ? 8 : 0) + ((hdr_[1] & 0x80) ? 4 : 0);
      }
      if (hdr_len_ < 2 || hdr_len_ < hdr_need_) continue;
      hdr_len_ = 0;
      hdr_need_ = 2;
      if (!header_done_()) {
        error_ = true;
        return i;
      }
      in_payload_ = true;
    } else if (frame_left_ > 0) {
      size_t take = n - i;
      if ((uint64_t) take > frame_left_) take = (size_t) frame_left_;
      if (frame_op_ >= OP_CLOSE) {
        memcpy(ctrl_buf_ + ctrl_len_, in + i, take);
        ctrl_len_ += take;
      } else {
        memcpy(rx_buf_ + msg_len_, in + i, take);
        msg_len_ += take;
      }
      i += take;
      frame_left_ -= take;
    }
    if (in_payload_ && frame_left_ == 0) {
      in_payload_ = false;
      if (frame_op_ >= OP_CLOSE) {
        msg->kind = frame_op_ == OP_CLOSE ? WsMessage::CLOSE : frame_op_ == OP_PING ? WsMessage::PING : WsMessage::PONG;
        msg->data = ctrl_buf_;
        msg->len = ctrl_len_;
        return i;
      }
      if (frame_fin_) {
        msg->kind = msg_op_ == OP_TEXT ? WsMessage::TEXT : WsMessage::BINARY;
        msg->data = rx_buf_;
        msg->len = msg_len_;
        msg_reset_ = true;
        return i;
      }
    }
  }
  return i;
}

size_t WsClient::build_header(uint8_t opcode, size_t payload_len, uint8_t header[14], uint8_t mask[4]) {
  size_t h = 0;
  header[h++] = (uint8_t) (0x80 | (opcode & 0x0f));
  if (payload_len < 126) {
    header[h++] = (uint8_t) (0x80 | payload_len);
  } else if (payload_len <= 0xffff) {
    header[h++] = 0x80 | 126;
    header[h++] = (uint8_t) (payload_len >> 8);
    header[h++] = (uint8_t) payload_len;
  } else {
    header[h++] = 0x80 | 127;
    uint64_t l = payload_len;
    for (int i = 7; i >= 0; i--) header[h++] = (uint8_t) (l >> (8 * i));
  }
  random_bytes(mask, 4);
  memcpy(header + h, mask, 4);
  return h + 4;
}

void WsClient::mask_payload(uint8_t *data, size_t len, const uint8_t mask[4]) {
  for (size_t i = 0; i < len; i++) data[i] ^= mask[i & 3];
}

}  // namespace sendspin
