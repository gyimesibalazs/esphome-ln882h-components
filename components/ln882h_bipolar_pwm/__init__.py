"""Two PWM outputs of one LN882H advanced timer that share each period without overlapping (an LED string driven
from both ends). Channel 1 = timer output A, channel 2 = output B; duty 1 + duty 2 is limited to 100 %."""

from esphome import pins
import esphome.codegen as cg
from esphome.components import libretiny
from esphome.components.libretiny.const import FAMILY_LN882H
import esphome.config_validation as cv
from esphome.const import CONF_FREQUENCY, CONF_ID

CODEOWNERS = []
DEPENDENCIES = ["libretiny"]
MULTI_CONF = True

CONF_PIN_A = "pin_a"
CONF_PIN_B = "pin_b"
CONF_TIMER = "timer"
CONF_GAP = "gap"

ln882h_bipolar_pwm_ns = cg.esphome_ns.namespace("ln882h_bipolar_pwm")
BipolarPWM = ln882h_bipolar_pwm_ns.class_("BipolarPWM", cg.Component)


def _validate_family(config):
    if libretiny.get_libretiny_family() != FAMILY_LN882H:
        raise cv.Invalid("ln882h_bipolar_pwm only works on LN882H")
    return config


def _validate_pins(config):
    for key in (CONF_PIN_A, CONF_PIN_B):
        if config[key].get("inverted"):
            raise cv.Invalid("inverted pins are not supported", path=[key])
    if config[CONF_PIN_A]["number"] == config[CONF_PIN_B]["number"]:
        raise cv.Invalid("pin_a and pin_b must differ")
    return config


CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(BipolarPWM),
            cv.Required(CONF_PIN_A): pins.internal_gpio_output_pin_schema,
            cv.Required(CONF_PIN_B): pins.internal_gpio_output_pin_schema,
            # 10 Hz .. 400 kHz: at least 100 counts per period at the 40 MHz timer clock
            cv.Optional(CONF_FREQUENCY, default="1kHz"): cv.All(cv.frequency, cv.float_range(min=10, max=400000)),
            # LibreTiny's analogWrite() takes free timers from 0 up: the default keeps this pair out of its way
            cv.Optional(CONF_TIMER, default=5): cv.int_range(min=0, max=5),
            cv.Optional(CONF_GAP, default="0us"): cv.All(
                cv.positive_time_period_microseconds, cv.Range(max=cv.TimePeriod(microseconds=10000))
            ),
        }
    ).extend(cv.COMPONENT_SCHEMA),
    _validate_family,
    _validate_pins,
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    pin_a = await cg.gpio_pin_expression(config[CONF_PIN_A])
    pin_b = await cg.gpio_pin_expression(config[CONF_PIN_B])
    cg.add(var.set_pins(pin_a, pin_b))
    cg.add(var.set_timer(config[CONF_TIMER]))
    cg.add(var.set_frequency(config[CONF_FREQUENCY]))
    cg.add(var.set_gap_us(config[CONF_GAP].total_microseconds))
