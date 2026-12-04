#include "inst_store.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <new>

namespace lnmusic {

static constexpr uint32_t MAGIC = 0x31524E4C;  // "LNR1"
static constexpr uint8_t ST_VALID = 0x7F, ST_DELETED = 0x3F;

uint32_t crc32_update(uint32_t crc, const uint8_t *data, uint32_t len) {
  crc = ~crc;
  while (len--) {
    crc ^= *data++;
    for (int k = 0; k < 8; k++)
      crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1)));
  }
  return ~crc;
}

void InstStore::add_extent(uint32_t start, uint32_t size) {
  this->ext_.push_back({start, size & ~(SECTOR - 1), start, false});
}

void InstStore::scan() {
  this->all_.clear();
  for (uint8_t e = 0; e < this->ext_.size(); e++)
    this->scan_extent_(e);
  this->rebuild_live_();
}

void InstStore::scan_extent_(uint8_t e) {
  Extent &x = this->ext_[e];
  uint32_t end = x.start + x.size, pos = x.start;
  x.dirty = false;
  for (;;) {
    if (pos + HDR > end) {
      x.tail = pos > end ? end : pos;
      break;
    }
    uint8_t h[HDR];
    this->io_->read(pos, h, HDR);
    uint32_t magic, len, crc;
    memcpy(&magic, h, 4);
    memcpy(&len, h + 4, 4);
    memcpy(&crc, h + 8, 4);
    if (magic == 0xFFFFFFFF) {
      x.tail = pos;
      break;
    }
    if (magic != MAGIC || len == 0 || len > end - pos - HDR) {
      x.tail = pos;
      x.dirty = true;  // broken log (interrupted compaction?): everything after pos is garbage
      break;
    }
    bool live = h[12] == ST_VALID && crc32_update(0, this->io_->map(pos + HDR), len) == crc;
    if (live) {
      // a newer copy of the same instrument replaces an older one
      for (auto &a : this->all_)
        if (a.live && a.r.kind == h[13] && a.r.num == h[14]) {
          a.live = false;
          this->set_state_(a.r.addr, ST_DELETED);
        }
    }
    this->all_.push_back({{pos, len, crc, h[13], h[14], e}, live});
    pos += rec_size(len);
  }
}

void InstStore::rebuild_live_() {
  this->live_.clear();
  for (auto &a : this->all_)
    if (a.live)
      this->live_.push_back(a.r);
}

const StoreRecord *InstStore::find(uint8_t kind, uint8_t num) const {
  for (auto &r : this->live_)
    if (r.kind == kind && r.num == num)
      return &r;
  return nullptr;
}

uint32_t InstStore::live_bytes() const {
  uint32_t n = 0;
  for (auto &r : this->live_)
    n += rec_size(r.len);
  return n;
}

uint32_t InstStore::capacity() const {
  uint32_t n = 0;
  for (auto &x : this->ext_)
    n += x.size;
  return n;
}

bool InstStore::set_state_(uint32_t addr, uint8_t state) { return this->io_->write(addr + 12, &state, 1); }

bool InstStore::remove(uint8_t kind, uint8_t num) {
  bool any = false;
  for (auto &a : this->all_)
    if (a.live && a.r.kind == kind && a.r.num == num) {
      this->set_state_(a.r.addr, ST_DELETED);
      a.live = false;
      any = true;
    }
  this->rebuild_live_();
  return any;
}

bool InstStore::erased_(uint32_t addr, uint32_t len) {
  const uint8_t *p = this->io_->map(addr);
  for (uint32_t i = 0; i < len; i++)
    if (p[i] != 0xFF)
      return false;
  return true;
}

// Slides the live records of extent e to its start, one 4 KiB destination sector at a time. A destination byte's
// source is never before it, so every source byte is read before its sector is erased. Power loss in the middle
// leaves a broken log that the next scan cuts off (those instruments are fetched again).
bool InstStore::compact_(uint8_t e) {
  Extent &x = this->ext_[e];
  std::vector<StoreRecord> recs;
  for (auto &a : this->all_)
    if (a.live && a.r.ext == e)
      recs.push_back(a.r);
  std::sort(recs.begin(), recs.end(), [](const StoreRecord &a, const StoreRecord &b) { return a.addr < b.addr; });
  std::unique_ptr<uint8_t[]> holder(new (std::nothrow) uint8_t[SECTOR]);
  uint8_t *buf = holder.get();
  if (buf == nullptr)
    return false;
  uint32_t sec = x.start, fill = 0;
  bool ok = true;
  auto flush = [&](uint32_t n) {
    if (!this->erased_(sec, SECTOR))
      ok &= this->io_->erase_sector(sec);
    ok &= this->io_->write(sec, buf, n);
    sec += SECTOR;
    fill = 0;
  };
  for (auto &r : recs) {
    uint32_t src = r.addr, n = rec_size(r.len);
    while (n > 0) {
      uint32_t k = std::min(n, SECTOR - fill);
      this->io_->read(src, buf + fill, k);
      fill += k;
      src += k;
      n -= k;
      if (fill == SECTOR)
        flush(SECTOR);
    }
  }
  if (fill > 0) {
    memset(buf + fill, 0xFF, SECTOR - fill);
    flush(fill);
  }
  for (uint32_t a = sec; a < x.start + x.size; a += SECTOR)
    if (!this->erased_(a, SECTOR))
      ok &= this->io_->erase_sector(a);
  this->compactions_++;
  // records moved: rebuild everything from flash
  this->scan();
  return ok;
}

bool InstStore::begin_write(uint8_t kind, uint8_t num, uint32_t len) {
  if (this->writing_ || len == 0)
    return false;
  uint32_t need = rec_size(len);
  int target = -1;
  for (uint8_t e = 0; e < this->ext_.size() && target < 0; e++) {
    Extent &x = this->ext_[e];
    if (!x.dirty && x.start + x.size - x.tail >= need)
      target = e;
  }
  if (target < 0) {
    // compact the extent that gains enough room, the one with the most garbage first
    std::vector<uint8_t> order;
    for (uint8_t e = 0; e < this->ext_.size(); e++)
      order.push_back(e);
    auto live_in = [&](uint8_t e) {
      uint32_t n = 0;
      for (auto &r : this->live_)
        if (r.ext == e)
          n += rec_size(r.len);
      return n;
    };
    std::sort(order.begin(), order.end(), [&](uint8_t a, uint8_t b) {
      return (this->ext_[a].tail - this->ext_[a].start - live_in(a)) >
             (this->ext_[b].tail - this->ext_[b].start - live_in(b));
    });
    for (uint8_t e : order) {
      if (this->ext_[e].size - live_in(e) >= need) {
        this->compact_(e);
        Extent &x = this->ext_[e];
        if (!x.dirty && x.start + x.size - x.tail >= need)
          target = e;
        break;
      }
    }
  }
  if (target < 0)
    return false;
  Extent &x = this->ext_[target];
  if (!this->erased_(x.tail, need)) {
    // something left behind after the tail: clean it up first
    this->compact_(target);
    if (x.dirty || x.start + x.size - x.tail < need || !this->erased_(x.tail, need))
      return false;
  }
  uint8_t h[HDR];
  memset(h, 0xFF, HDR);
  memcpy(h, &MAGIC, 4);
  memcpy(h + 4, &len, 4);
  h[13] = kind;
  h[14] = num;
  if (!this->io_->write(x.tail, h, HDR))
    return false;
  this->writing_ = true;
  this->w_addr_ = x.tail;
  this->w_len_ = len;
  this->w_done_ = 0;
  this->w_crc_ = 0;
  this->w_kind_ = kind;
  this->w_num_ = num;
  this->w_ext_ = target;
  x.tail += need;  // the space is used even if the write fails
  this->all_.push_back({{this->w_addr_, len, 0, kind, num, (uint8_t) target}, false});
  return true;
}

bool InstStore::write_chunk(const uint8_t *data, uint32_t len) {
  if (!this->writing_ || this->w_done_ + len > this->w_len_)
    return false;
  if (!this->io_->write(this->w_addr_ + HDR + this->w_done_, data, len))
    return false;
  this->w_crc_ = crc32_update(this->w_crc_, data, len);
  this->w_done_ += len;
  return true;
}

bool InstStore::end_write() {
  if (!this->writing_)
    return false;
  this->writing_ = false;
  bool ok = this->w_done_ == this->w_len_ &&
            crc32_update(0, this->io_->map(this->w_addr_ + HDR), this->w_len_) == this->w_crc_;
  if (ok) {
    this->io_->write(this->w_addr_ + 8, &this->w_crc_, 4);
    ok = this->set_state_(this->w_addr_, ST_VALID);
  }
  if (!ok) {
    this->set_state_(this->w_addr_, ST_DELETED);
    return false;
  }
  // replace an older copy
  for (auto &a : this->all_)
    if (a.live && a.r.kind == this->w_kind_ && a.r.num == this->w_num_) {
      this->set_state_(a.r.addr, ST_DELETED);
      a.live = false;
    }
  Entry &n = this->all_.back();
  n.r.crc = this->w_crc_;
  n.live = true;
  this->rebuild_live_();
  return true;
}

void InstStore::erase_all() {
  for (auto &x : this->ext_)
    for (uint32_t a = x.start; a < x.start + x.size; a += SECTOR)
      if (!this->erased_(a, SECTOR))
        this->io_->erase_sector(a);
  this->scan();
}

}  // namespace lnmusic
