// Instrument store: a log of records in one or more flash extents. Each record is one instrument file; adding
// appends, deleting marks the record dead, compaction slides the live records down. The store is a cache of the
// files served by Home Assistant: anything that fails its CRC is dropped and fetched again by the next sync.
// Portable: the flash is reached through FlashIO, so the host test can run it on a simulated NOR flash.
//
// Record: 16-byte header + payload padded to 4 bytes.
//   u32 magic 'LNR1' | u32 payload length | u32 crc32 (programmed after the payload) |
//   u8 state (FF writing, 7F valid, 3F deleted) | u8 kind | u8 num | u8 FF
// NOR flash can only clear bits, so crc and state are programmed into the erased header later.
#pragma once

#include <cstdint>
#include <vector>

namespace lnmusic {

class FlashIO {
 public:
  virtual ~FlashIO() = default;
  virtual bool read(uint32_t addr, void *buf, uint32_t len) = 0;
  virtual bool write(uint32_t addr, const void *buf, uint32_t len) = 0;
  virtual bool erase_sector(uint32_t addr) = 0;     // 4 KiB, aligned
  virtual const uint8_t *map(uint32_t addr) = 0;    // memory-mapped read
};

uint32_t crc32_update(uint32_t crc, const uint8_t *data, uint32_t len);  // start with 0, zlib compatible

struct StoreRecord {
  uint32_t addr;  // header
  uint32_t len;   // payload
  uint32_t crc;
  uint8_t kind, num, ext;
};

class InstStore {
 public:
  static constexpr uint32_t SECTOR = 4096;
  static constexpr uint32_t HDR = 16;

  void add_extent(uint32_t start, uint32_t size);
  void set_flash(FlashIO *io) { this->io_ = io; }
  void scan();

  const std::vector<StoreRecord> &records() const { return this->live_; }
  const StoreRecord *find(uint8_t kind, uint8_t num) const;
  const uint8_t *payload(const StoreRecord &r) const { return this->io_->map(r.addr + HDR); }
  uint32_t live_bytes() const;
  uint32_t capacity() const;
  uint32_t free_bytes() const { return this->capacity() - this->live_bytes(); }  // after compaction

  bool remove(uint8_t kind, uint8_t num);
  // Streaming write of one record; begin_write() may compact an extent to make room (records move!).
  bool begin_write(uint8_t kind, uint8_t num, uint32_t len);
  bool write_chunk(const uint8_t *data, uint32_t len);
  bool end_write();  // false (record dropped) on a length or CRC mismatch
  void erase_all();
  uint32_t compactions() const { return this->compactions_; }

 protected:
  struct Extent {
    uint32_t start, size;
    uint32_t tail;  // first byte after the last record
    bool dirty;     // garbage after tail: compaction needed before writing there
  };
  struct Entry {
    StoreRecord r;
    bool live;
  };
  static uint32_t rec_size(uint32_t len) { return HDR + ((len + 3) & ~3u); }
  void scan_extent_(uint8_t e);
  bool compact_(uint8_t e);
  bool erased_(uint32_t addr, uint32_t len);
  bool set_state_(uint32_t addr, uint8_t state);
  void rebuild_live_();

  FlashIO *io_{nullptr};
  std::vector<Extent> ext_;
  std::vector<Entry> all_;
  std::vector<StoreRecord> live_;
  // record being written
  bool writing_{false};
  uint32_t w_addr_{0}, w_len_{0}, w_done_{0}, w_crc_{0};
  uint8_t w_kind_{0}, w_num_{0}, w_ext_{0};
  uint32_t compactions_{0};
};

}  // namespace lnmusic
