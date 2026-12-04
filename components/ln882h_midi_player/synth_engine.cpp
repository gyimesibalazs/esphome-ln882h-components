#include "synth_engine.h"

#include <cmath>
#include <cstring>

namespace lnmusic {

static const int16_t STEPS[89] = {
    7,     8,     9,     10,    11,    12,    13,    14,    16,    17,    19,    21,    23,    25,    28,
    31,    34,    37,    41,    45,    50,    55,    60,    66,    73,    80,    88,    97,    107,   118,
    130,   143,   157,   173,   190,   209,   230,   253,   279,   307,   337,   371,   408,   449,   494,
    544,   598,   658,   724,   796,   876,   963,   1060,  1166,  1282,  1411,  1552,  1707,  1878,  2066,
    2272,  2499,  2749,  3024,  3327,  3660,  4026,  4428,  4871,  5358,  5894,  6484,  7132,  7845,  8630,
    9493,  10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767};
static const int8_t IDX_ADJ[8] = {-1, -1, -1, -1, 2, 4, 6, 8};
static constexpr uint32_t BLOCK = 32;  // envelope / event granularity (2 ms)

static inline float db_to_amp(float db) { return powf(10.0f, -db / 20.0f); }

bool valid_instrument(const uint8_t *data, uint32_t size) {
  if (size < sizeof(InstHeader))
    return false;
  const InstHeader *h = reinterpret_cast<const InstHeader *>(data);
  if (memcmp(h->magic, "LNSI", 4) != 0 || h->version != 1 || h->size != size || h->n_zones == 0 || h->kind > 1)
    return false;
  if (sizeof(InstHeader) + h->n_zones * sizeof(Zone) > size)
    return false;
  const Zone *z = reinterpret_cast<const Zone *>(data + sizeof(InstHeader));
  for (int i = 0; i < h->n_zones; i++) {
    if (z[i].length == 0 || z[i].data_off + (z[i].length + 1) / 2 > size)
      return false;
    if ((z[i].flags & 1) && (z[i].loop_start >= z[i].loop_end || z[i].loop_end > z[i].length))
      return false;
  }
  return true;
}

void Engine::clear_instruments() {
  this->halt();
  for (int i = 0; i < 128; i++)
    this->melodic_[i] = this->resolved_[i] = this->drum_[i] = nullptr;
  this->n_inst_ = 0;
}

bool Engine::add_instrument(const uint8_t *data, uint32_t size) {
  if (!valid_instrument(data, size))
    return false;
  const InstHeader *h = reinterpret_cast<const InstHeader *>(data);
  if (h->kind == 1)
    this->drum_[h->num & 0x7F] = h;
  else
    this->melodic_[h->num & 0x7F] = h;
  this->n_inst_++;
  return true;
}

void Engine::finish_instruments() {
  for (int p = 0; p < 128; p++) {
    const InstHeader *best = this->melodic_[p];
    // nearest program of the same GM family (8 programs), then piano, then anything
    for (int d = 1; best == nullptr && d < 8; d++) {
      int lo = p - d, hi = p + d;
      if (lo >= (p & ~7) && this->melodic_[lo] != nullptr)
        best = this->melodic_[lo];
      else if (hi <= (p | 7) && this->melodic_[hi] != nullptr)
        best = this->melodic_[hi];
    }
    if (best == nullptr)
      best = this->melodic_[0];
    for (int q = 0; best == nullptr && q < 128; q++)
      best = this->melodic_[q];
    this->resolved_[p] = best;
  }
}

bool Engine::play(const uint8_t *song, uint32_t size) {
  if (size < 8 || memcmp(song, "LNM2", 4) != 0)
    return false;
  uint32_t n;
  memcpy(&n, song + 4, 4);
  if (n == 0 || n + 8 > size)
    return false;
  this->begin_(song + 8, nullptr, n, n);
  this->wr_ = n;
  return true;
}

bool Engine::play_stream(uint8_t *ring, uint32_t capacity, uint32_t event_bytes) {
  if (ring == nullptr || capacity < 64 || event_bytes == 0)
    return false;
  this->begin_(ring, ring, capacity, event_bytes);
  return true;
}

void Engine::begin_(const uint8_t *buf, uint8_t *ring, uint32_t cap, uint32_t total) {
  this->halt();
  for (auto &c : this->ch_) {
    c.program = 0;
    c.gain = (100.0f / 127.0f) * (100.0f / 127.0f);
  }
  this->time_ = 0;
  this->next_event_ms_ = 0;
  this->stolen_ = 0;
  this->buf_ = buf;
  this->ring_ = ring;
  this->cap_ = cap;
  this->total_ = total;
  this->rd_ = this->wr_ = 0;
  this->need_delta_ = true;
  this->starved_ = false;
  this->active_ = true;
}

void Engine::feed(const uint8_t *data, uint32_t n) {
  if (this->ring_ == nullptr)
    return;
  uint32_t room = this->feed_room(), missing = this->feed_missing();
  n = n < room ? n : room;
  n = n < missing ? n : missing;
  for (uint32_t i = 0; i < n; i++)
    this->ring_[(this->wr_ + i) % this->cap_] = data[i];
  this->wr_ += n;
}

void Engine::halt() {
  this->active_ = false;
  for (auto &v : this->v_) {
    v.stage = OFF;
    v.dying = false;
  }
}

void Engine::stop() {
  this->active_ = false;
  this->release_all_();
}

void Engine::release_all_() {
  for (auto &v : this->v_) {
    if (v.stage != OFF && v.stage != RELEASE) {
      v.stage = RELEASE;
      v.t = 0;
      v.rel_db = v.amp > 1e-5f ? -20.0f * log10f(v.amp) : 100.0f;
      v.rel_rate = 100.0f / (0.15f * SAMPLE_RATE);  // 150 ms fade
    }
  }
}

int Engine::active_count_() const {
  int n = 0;
  for (const auto &v : this->v_)
    if (v.stage != OFF && !v.dying)
      n++;
  return n;
}

Engine::Voice *Engine::alloc_voice_() {
  Voice *free_v = nullptr;
  for (auto &v : this->v_)
    if (v.stage == OFF) {
      free_v = &v;
      break;
    }
  if (this->active_count_() < this->max_voices_ && free_v != nullptr)
    return free_v;
  // steal: a released voice (released first), else the oldest; it fades out in 5 ms in its own slot
  Voice *victim = nullptr;
  for (auto &v : this->v_) {
    if (v.stage == OFF || v.dying)
      continue;
    if (victim == nullptr) {
      victim = &v;
      continue;
    }
    bool vr = v.stage == RELEASE, cr = victim->stage == RELEASE;
    if (vr != cr ? vr : (vr ? v.release < victim->release : v.start < victim->start))
      victim = &v;
  }
  if (victim != nullptr) {
    if (victim->stage != RELEASE)
      this->stolen_++;
    victim->dying = true;
    victim->rel_db = victim->amp > 1e-5f ? -20.0f * log10f(victim->amp) : 100.0f;
    victim->stage = RELEASE;
    victim->t = 0;
    victim->rel_rate = 100.0f / (0.005f * SAMPLE_RATE);
  }
  if (free_v != nullptr)
    return free_v;
  // no slot at all: cut the oldest dying voice
  Voice *oldest = nullptr;
  for (auto &v : this->v_)
    if (v.dying && (oldest == nullptr || v.start < oldest->start))
      oldest = &v;
  return oldest;
}

void Engine::note_on_(uint8_t ch, uint8_t key, uint8_t vel) {
  const InstHeader *in = ch == 9 ? this->drum_[key & 0x7F] : this->resolved_[this->ch_[ch].program & 0x7F];
  if (in == nullptr)
    return;
  const Zone *zones = reinterpret_cast<const Zone *>(reinterpret_cast<const uint8_t *>(in) + sizeof(InstHeader));
  const Zone *z = &zones[in->n_zones - 1];
  for (int i = 0; i < in->n_zones; i++) {
    if (key >= zones[i].key_lo && key <= zones[i].key_hi) {
      z = &zones[i];
      break;
    }
  }
  if (ch != 9)
    this->note_off_(ch, key);  // retrigger
  Voice *v = this->alloc_voice_();
  if (v == nullptr)
    return;
  memset(v, 0, sizeof(*v));
  v->z = z;
  v->data = reinterpret_cast<const uint8_t *>(in) + z->data_off;
  v->ch = ch;
  v->key = key;
  v->start = this->time_;
  v->pred = z->pred0;
  v->idx = z->idx0;
  v->s0 = this->decode_(*v, 0);
  v->s1 = z->length > 1 ? this->decode_(*v, 1) : v->s0;
  v->cur = 1;
  float cents = ch == 9 ? 0.0f : (float) ((int) key - (int) z->root) * 100.0f + (float) z->tune;
  v->step = (uint32_t) (powf(2.0f, cents / 1200.0f) * 65536.0f);
  float vg = (float) vel / 127.0f;
  v->gain = vg * vg * ((float) in->gain / 4096.0f) * db_to_amp((float) z->atten_db100 / 100.0f);
  v->stage = z->delay_ms ? DELAY : (z->attack_ms ? ATTACK : HOLD);
  v->amp = v->stage == HOLD ? 1.0f : 0.0f;
}

void Engine::note_off_(uint8_t ch, uint8_t key) {
  for (auto &v : this->v_) {
    if (v.stage == OFF || v.stage == RELEASE || v.ch != ch || v.key != key)
      continue;
    v.stage = RELEASE;
    v.t = 0;
    v.release = this->time_;
    v.rel_db = v.amp > 1e-5f ? -20.0f * log10f(v.amp) : 100.0f;
    float rel_s = v.z->release_ms / 1000.0f;
    if (rel_s < 0.02f)
      rel_s = 0.02f;
    v.rel_rate = 100.0f / (rel_s * SAMPLE_RATE);
  }
}

void Engine::events_() {
  while (this->active_) {
    // an event and the delta after it are at most 8 bytes: wait for them unless the feed is complete
    if (this->wr_ < this->total_ && this->wr_ - this->rd_ < 8) {
      if (!this->starved_) {
        this->starved_ = true;
        this->release_all_();
      }
      return;
    }
    this->starved_ = false;
    if (this->need_delta_) {
      uint32_t d = 0;
      for (int shift = 0; shift <= 28; shift += 7) {
        uint8_t b = this->byte_(this->rd_);
        if (this->rd_ < this->total_)
          this->rd_++;
        else
          b = 0;
        d |= (uint32_t) (b & 0x7F) << shift;
        if (!(b & 0x80))
          break;
      }
      this->next_event_ms_ += d;
      this->need_delta_ = false;
    }
    if (this->next_event_ms_ * (SAMPLE_RATE / 1000) > this->time_)
      return;
    uint8_t op = this->byte_(this->rd_);
    uint8_t a = this->byte_(this->rd_ + 1), b = this->byte_(this->rd_ + 2);
    uint8_t ch = op & 0x0F;
    uint32_t len;
    switch (op & 0xF0) {
      case 0x00:
        len = 2;
        break;
      case 0x10:
        len = 3;
        break;
      case 0x20:
      case 0x30:
        len = 2;
        break;
      default:
        len = 0;  // 0xFF: end; anything else: corrupt song
        break;
    }
    if (op == 0xFF || len == 0 || this->rd_ + len > this->total_) {
      this->active_ = false;
      return;
    }
    this->rd_ += len;
    switch (op & 0xF0) {
      case 0x00:
        this->note_off_(ch, a);
        break;
      case 0x10:
        this->note_on_(ch, a, b);
        break;
      case 0x20:
        this->ch_[ch].program = a & 0x7F;
        break;
      default:
        this->ch_[ch].gain = a / 255.0f;
        break;
    }
    this->need_delta_ = true;
  }
}

int16_t Engine::decode_(Voice &v, uint32_t i) {
  uint8_t b = v.data[i >> 1];
  int code = (i & 1) ? (b >> 4) : (b & 0x0F);
  int step = STEPS[v.idx];
  int delta = step >> 3;
  if (code & 4)
    delta += step;
  if (code & 2)
    delta += step >> 1;
  if (code & 1)
    delta += step >> 2;
  v.pred += (code & 8) ? -delta : delta;
  if (v.pred > 32767)
    v.pred = 32767;
  else if (v.pred < -32768)
    v.pred = -32768;
  v.idx += IDX_ADJ[code & 7];
  if (v.idx < 0)
    v.idx = 0;
  else if (v.idx > 88)
    v.idx = 88;
  return (int16_t) v.pred;
}

// Advances the envelope by n samples and returns the amplitude at the end; stage OFF when finished.
float Engine::env_advance_(Voice &v, uint32_t n) {
  const Zone *z = v.z;
  v.t += n;
  for (;;) {
    switch (v.stage) {
      case DELAY:
        if (v.t * 1000 >= (uint32_t) z->delay_ms * SAMPLE_RATE) {
          v.t -= z->delay_ms * SAMPLE_RATE / 1000;
          v.stage = z->attack_ms ? ATTACK : HOLD;
          continue;
        }
        return 0.0f;
      case ATTACK: {
        uint32_t len = z->attack_ms * SAMPLE_RATE / 1000;
        if (v.t >= len) {
          v.t -= len;
          v.stage = HOLD;
          continue;
        }
        return (float) v.t / (float) len;
      }
      case HOLD: {
        uint32_t len = z->hold_ms * SAMPLE_RATE / 1000;
        if (v.t >= len) {
          v.t -= len;
          v.stage = DECAY;
          continue;
        }
        return 1.0f;
      }
      case DECAY: {
        float sus = z->sustain_db10 / 10.0f;
        float dec = z->decay_ms ? z->decay_ms * (SAMPLE_RATE / 1000.0f) : 1.0f;
        float db = (float) v.t / dec * 100.0f;
        if (db >= sus) {
          v.stage = SUSTAIN;
          continue;
        }
        return db_to_amp(db);
      }
      case SUSTAIN: {
        float sus = z->sustain_db10 / 10.0f;
        if (sus >= 96.0f) {
          v.stage = OFF;
          return 0.0f;
        }
        return db_to_amp(sus);
      }
      case RELEASE: {
        float db = v.rel_db + v.t * v.rel_rate;
        if (db >= 90.0f) {
          v.stage = OFF;
          return 0.0f;
        }
        return db_to_amp(db);
      }
      default:
        return 0.0f;
    }
  }
}

void Engine::render(int16_t *out, int n) {
  static float mix[BLOCK];
  while (n > 0) {
    int m = n < (int) BLOCK ? n : (int) BLOCK;
    this->events_();
    for (int i = 0; i < m; i++)
      mix[i] = 0.0f;
    for (auto &v : this->v_) {
      if (v.stage == OFF)
        continue;
      float a0 = v.amp;
      float a1 = this->env_advance_(v, m);
      v.amp = a1;
      float g = v.gain * (v.ch < 16 ? this->ch_[v.ch].gain : 1.0f) * (1.0f / 32768.0f);
      float a = a0 * g, da = (a1 - a0) * g / m;
      const Zone *z = v.z;
      bool ended = false;
      for (int i = 0; i < m; i++) {
        float s = v.s0 + (float) (v.s1 - v.s0) * (float) v.frac * (1.0f / 65536.0f);
        mix[i] += s * a;
        a += da;
        v.frac += v.step;
        while (v.frac >= 65536) {
          v.frac -= 65536;
          v.s0 = v.s1;
          v.cur++;
          if ((z->flags & 1) && v.cur >= z->loop_end) {
            v.cur = z->loop_start;
            v.pred = z->loop_pred;
            v.idx = z->loop_idx;
          } else if (v.cur >= z->length) {
            ended = true;
            break;
          }
          v.s1 = this->decode_(v, v.cur);
        }
        if (ended)
          break;
      }
      if (ended)
        v.stage = OFF;
      if (v.stage == OFF)
        v.dying = false;
    }
    float vol = this->volume_ * 1.6f;
    for (int i = 0; i < m; i++) {
      float x = mix[i] * vol;
      // soft limiter
      if (x > 3.0f)
        x = 1.0f;
      else if (x < -3.0f)
        x = -1.0f;
      else
        x = x * (27.0f + x * x) / (27.0f + 9.0f * x * x);
      out[i] = (int16_t) (x * 32000.0f);
    }
    out += m;
    n -= m;
    if (!this->starved())
      this->time_ += m;  // a starved song waits for its data
  }
}

}  // namespace lnmusic
