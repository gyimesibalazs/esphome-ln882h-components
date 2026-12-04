// LN882H audio output: PWM DAC on one advanced timer output (carrier set by the caller: 80 kHz = 500 steps of the
// 40 MHz timer clock, 39 kHz = 1026 steps) fed at 16 kHz from a ring
// buffer by the TIMER2 interrupt (TIMER3 belongs to the Wi-Fi library). The SDK headers do not compile as C++, so
// this part is C. LibreTiny pin number = GPIO number (PAn = n, PBn = 16 + n).
#include <stdint.h>
#include <string.h>

#include <hal/hal_adv_timer.h>
#include <hal/hal_clock.h>
#include <hal/hal_gpio.h>
#include <hal/hal_timer.h>

#define RING_SIZE 2048  // samples, power of two (128 ms at 16 kHz)

static const uint32_t ap_timer_base[6] = {
    ADV_TIMER_0_BASE, ADV_TIMER_1_BASE, ADV_TIMER_2_BASE, ADV_TIMER_3_BASE, ADV_TIMER_4_BASE, ADV_TIMER_5_BASE,
};

static uint32_t ap_pin;
static uint8_t ap_timer;
static uint16_t ap_ring[RING_SIZE];
static volatile uint32_t ap_rd, ap_wr;
static volatile uint32_t ap_underruns;
static volatile int ap_running;

static uint32_t gpio_base(uint32_t pin) { return (pin >> 4) ? GPIOB_BASE : GPIOA_BASE; }
static gpio_pin_t gpio_pin(uint32_t pin) { return (gpio_pin_t) (1u << (pin & 0xF)); }

// Carrier: up-counting, output A inverted (high for the first comp counts), period = counts timer clocks.
uint32_t lnap_init(uint32_t pin, uint8_t timer, uint32_t carrier_hz) {
  if (timer > 5)
    return 0;
  ap_pin = pin;
  ap_timer = timer;
  uint32_t counts = (hal_clock_get_apb0_clk() + carrier_hz / 2) / carrier_hz;
  if (counts < 16 || counts > 65536)
    return 0;
  adv_tim_init_t_def init;
  memset(&init, 0, sizeof(init));
  init.adv_tim_cnt_mode = ADV_TIMER_CNT_MODE_INC;
  init.adv_tim_cha_inv_en = ADV_TIMER_CHA_INV_EN;
  init.adv_tim_chb_inv_en = ADV_TIMER_CHB_INV_DIS;
  init.adv_tim_clk_div = 0;
  init.adv_tim_load_value = (uint16_t) (counts - 2);
  init.adv_tim_cmp_a_value = 0;
  hal_adv_tim_init(ap_timer_base[timer], &init);
  hal_adv_tim_a_en(ap_timer_base[timer], HAL_ENABLE);

  uint32_t base = gpio_base(pin);
  gpio_pin_t gp = gpio_pin(pin);
  gpio_init_t_def gpio;
  memset(&gpio, 0, sizeof(gpio));
  gpio.pin = gp;
  gpio.pull = GPIO_PULL_NONE;
  gpio.speed = GPIO_NORMAL_SPEED;
  gpio.mode = GPIO_MODE_DIGITAL;
  gpio.dir = GPIO_OUTPUT;
  hal_gpio_pin_reset(base, gp);
  hal_gpio_init(base, &gpio);
  hal_gpio_pin_afio_en(base, gp, HAL_DISABLE);
  hal_gpio_pin_afio_select(base, gp, (afio_function_t) (ADV_TIMER_PWM0 + timer * 2));

  // sample clock: TIMER2, 40 MHz / 2500 = 16 kHz
  tim_init_t_def tim;
  memset(&tim, 0, sizeof(tim));
  tim.tim_mode = TIM_USER_DEF_CNT_MODE;
  tim.tim_div = 0;
  tim.tim_load_value = hal_clock_get_apb0_clk() / 16000 - 1;
  hal_tim_init(TIMER2_BASE, &tim);
  hal_tim_it_cfg(TIMER2_BASE, TIM_IT_FLAG_ACTIVE, HAL_ENABLE);
  NVIC_SetPriority(TIMER2_IRQn, 3);
  return counts;
}

void TIMER2_IRQHandler(void) {
  if (hal_tim_get_it_flag(TIMER2_BASE, TIM_IT_FLAG_ACTIVE)) {
    hal_tim_clr_it_flag(TIMER2_BASE, TIM_IT_FLAG_ACTIVE);
    uint32_t rd = ap_rd;
    if (rd != ap_wr) {
      hal_adv_tim_set_comp_a(ap_timer_base[ap_timer], ap_ring[rd & (RING_SIZE - 1)]);
      ap_rd = rd + 1;
    } else {
      ap_underruns++;
    }
  }
}

// Start: route the carrier to the pin and run the sample clock (the caller fills the ring first).
void lnap_start(void) {
  if (ap_running)
    return;
  hal_adv_tim_set_comp_a(ap_timer_base[ap_timer], 0);
  hal_gpio_pin_afio_en(gpio_base(ap_pin), gpio_pin(ap_pin), HAL_ENABLE);
  NVIC_EnableIRQ(TIMER2_IRQn);
  hal_tim_en(TIMER2_BASE, HAL_ENABLE);
  ap_running = 1;
}

// Stop: sample clock off, pin a steady low GPIO (transistor off, no current through the speaker).
void lnap_stop(void) {
  hal_tim_en(TIMER2_BASE, HAL_DISABLE);
  NVIC_DisableIRQ(TIMER2_IRQn);
  hal_gpio_pin_reset(gpio_base(ap_pin), gpio_pin(ap_pin));
  hal_gpio_pin_afio_en(gpio_base(ap_pin), gpio_pin(ap_pin), HAL_DISABLE);
  ap_rd = ap_wr;
  ap_running = 0;
}

uint32_t lnap_free(void) { return RING_SIZE - (ap_wr - ap_rd); }
uint32_t lnap_queued(void) { return ap_wr - ap_rd; }

void lnap_push(const uint16_t *duty, uint32_t n) {
  uint32_t wr = ap_wr;
  for (uint32_t i = 0; i < n; i++)
    ap_ring[(wr + i) & (RING_SIZE - 1)] = duty[i];
  ap_wr = wr + n;
}

uint32_t lnap_underruns(void) { return ap_underruns; }
