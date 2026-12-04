// SDK HAL calls for the bipolar PWM pair: the SDK's register headers do not compile as C++, so they stay in this C
// file. LibreTiny pin number = GPIO number (PAn = n, PBn = 16 + n).
#include <stdint.h>
#include <string.h>

#include <hal/hal_adv_timer.h>
#include <hal/hal_clock.h>
#include <hal/hal_gpio.h>

#define BP_DIV_MAX	  64	// divider is (div + 1), div is a 6-bit field
#define BP_COUNTS_MIN 2		// period of load = 0
#define BP_COUNTS_MAX 65536 // load = 65534, keeps compare (< counts) within 16 bits

static const uint32_t bp_timer_base[6] = {
	ADV_TIMER_0_BASE, ADV_TIMER_1_BASE, ADV_TIMER_2_BASE, ADV_TIMER_3_BASE, ADV_TIMER_4_BASE, ADV_TIMER_5_BASE,
};

static uint32_t bp_gpio_base(uint32_t pin) {
	return (pin >> 4) ? GPIOB_BASE : GPIOA_BASE;
}

static gpio_pin_t bp_gpio_pin(uint32_t pin) {
	return (gpio_pin_t)(1u << (pin & 0xF));
}

// Up-counting timer, period = counts timer clocks. Output A inverted: high for the first comp_a counts of the
// period. Output B not inverted: high from comp_b to the end of the period. Both start low (comp_a 0, comp_b at the
// end). Returns the counts per period, 0 if the frequency cannot be made.
uint32_t lnbp_timer_init(uint8_t timer, uint32_t freq_hz) {
	if (timer > 5 || freq_hz == 0)
		return 0;
	uint64_t total = (uint64_t)hal_clock_get_apb0_clk() / freq_hz;
	uint32_t div   = (uint32_t)((total + BP_COUNTS_MAX - 1) / BP_COUNTS_MAX);
	if (div < 1)
		div = 1;
	if (div > BP_DIV_MAX)
		div = BP_DIV_MAX;
	uint64_t counts = (total + div / 2) / div;
	if (counts > BP_COUNTS_MAX)
		counts = BP_COUNTS_MAX;
	if (counts < BP_COUNTS_MIN)
		return 0;

	adv_tim_init_t_def init;
	memset(&init, 0, sizeof(init));
	init.adv_tim_cnt_mode	= ADV_TIMER_CNT_MODE_INC;
	init.adv_tim_cha_inv_en = ADV_TIMER_CHA_INV_EN;
	init.adv_tim_chb_inv_en = ADV_TIMER_CHB_INV_DIS;
	init.adv_tim_clk_div	= div - 1;
	init.adv_tim_load_value = (uint16_t)(counts - 2);
	init.adv_tim_cmp_a_value = 0;
	init.adv_tim_cmp_b_value = (uint16_t)(counts > 0xFFFF ? 0xFFFF : counts);
	hal_adv_tim_init(bp_timer_base[timer], &init);
	hal_adv_tim_a_en(bp_timer_base[timer], HAL_ENABLE);
	hal_adv_tim_b_en(bp_timer_base[timer], HAL_ENABLE);
	return (uint32_t)counts;
}

// Pin as a steady low GPIO output, with the timer output (2 * timer + b) selected in the AFIO matrix but not routed.
void lnbp_pin_init(uint32_t pin, uint8_t timer, int b) {
	uint32_t base = bp_gpio_base(pin);
	gpio_pin_t gp = bp_gpio_pin(pin);
	gpio_init_t_def gpio;
	memset(&gpio, 0, sizeof(gpio));
	gpio.pin   = gp;
	gpio.pull  = GPIO_PULL_NONE;
	gpio.speed = GPIO_NORMAL_SPEED;
	gpio.mode  = GPIO_MODE_DIGITAL;
	gpio.dir   = GPIO_OUTPUT;
	hal_gpio_pin_reset(base, gp);
	hal_gpio_init(base, &gpio);
	hal_gpio_pin_afio_en(base, gp, HAL_DISABLE);
	hal_gpio_pin_afio_select(base, gp, (afio_function_t)(ADV_TIMER_PWM0 + timer * 2 + (b ? 1 : 0)));
}

// Steady level: the GPIO latch takes the level first, then the timer output is disconnected.
void lnbp_pin_steady(uint32_t pin, int level) {
	uint32_t base = bp_gpio_base(pin);
	gpio_pin_t gp = bp_gpio_pin(pin);
	if (level)
		hal_gpio_pin_set(base, gp);
	else
		hal_gpio_pin_reset(base, gp);
	hal_gpio_pin_direction_set(base, gp, GPIO_OUTPUT);
	hal_gpio_pin_afio_en(base, gp, HAL_DISABLE);
}

// Route the timer output to the pin.
void lnbp_pin_timer(uint32_t pin) {
	hal_gpio_pin_afio_en(bp_gpio_base(pin), bp_gpio_pin(pin), HAL_ENABLE);
}

void lnbp_compare(uint8_t timer, int b, uint16_t value) {
	if (b)
		hal_adv_tim_set_comp_b(bp_timer_base[timer], value);
	else
		hal_adv_tim_set_comp_a(bp_timer_base[timer], value);
}

uint32_t lnbp_apb0_hz(void) {
	return hal_clock_get_apb0_clk();
}
