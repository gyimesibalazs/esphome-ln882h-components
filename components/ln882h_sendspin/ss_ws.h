// Sans-IO WebSocket client codec (RFC 6455): opening handshake, masked frame headers out, frame parser and
// message reassembly in. No sockets: the caller moves the bytes. No extensions, no subprotocols.
#pragma once

#include <cstddef>
#include <cstdint>

namespace sendspin {

struct WsMessage {
  enum Kind : uint8_t { NONE, TEXT, BINARY, PING, PONG, CLOSE } kind;
  uint8_t *data;
  size_t len;
};

class WsClient {
 public:
  WsClient(uint8_t *rx_buf, size_t rx_cap);  // caller-owned receive / reassembly buffer
  void reset();                               // back to the state right after construction (same buffer)
  // GET request with a fresh Sec-WebSocket-Key (from random_bytes). 0: out too small.
  size_t build_request(const char *host, uint16_t port, const char *path, char *out, size_t cap);
  // Feed received bytes. Returns bytes consumed; *done true once the 101 response has been checked.
  // error() becomes true on a bad response (not 101, wrong Sec-WebSocket-Accept, ...). Bytes after the
  // response header are not consumed: pass them to feed().
  size_t feed_handshake(const uint8_t *in, size_t n, bool *done);
  // Feed received bytes after the handshake. Returns bytes consumed; when a complete message (continuation frames
  // joined, control frames delivered on their own) is available *msg is filled and stays valid until the next call.
  // Call again with the unconsumed rest. Control payloads live in an internal 125-byte buffer, data messages in
  // rx_buf.
  size_t feed(const uint8_t *in, size_t n, WsMessage *msg);
  // Frame header for one unfragmented masked client frame of payload_len bytes; the caller then sends the payload
  // XORed with mask (mask_payload does it in place). Returns the header length (<= 14).
  size_t build_header(uint8_t opcode, size_t payload_len, uint8_t header[14], uint8_t mask[4]);
  static void mask_payload(uint8_t *data, size_t len, const uint8_t mask[4]);
  bool error() const { return error_; }  // protocol error or message > rx_cap: close

  enum Opcode : uint8_t { OP_CONT = 0, OP_TEXT = 1, OP_BINARY = 2, OP_CLOSE = 8, OP_PING = 9, OP_PONG = 10 };

 private:
  bool check_response_();
  bool header_done_();

  uint8_t *rx_buf_;
  size_t rx_cap_;
  bool error_;
  bool hs_done_;
  size_t hs_len_;
  char accept_[29];
  uint8_t hdr_[14];
  uint8_t hdr_len_;
  uint8_t hdr_need_;
  bool in_payload_;
  bool frame_fin_;
  uint8_t frame_op_;
  uint64_t frame_left_;
  uint8_t msg_op_;  // opcode of the data message being reassembled, 0: none
  bool msg_reset_;  // the last call delivered a data message: drop it on the next call
  size_t msg_len_;
  uint8_t ctrl_len_;
  uint8_t ctrl_buf_[125];
};

}  // namespace sendspin
