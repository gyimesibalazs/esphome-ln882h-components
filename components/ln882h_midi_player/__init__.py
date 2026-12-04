"""Sample-based MIDI player on LN882H: PWM DAC on one advanced timer output, 16 kHz, polyphonic ADPCM sample synth.
Instruments are kept in a flash store (the 'data' and 'userdata' partitions) synced from a folder served over HTTP
(Home Assistant's /local); songs are downloaded into RAM to play. The folder is produced by tools/mkbank.py."""

from esphome import pins
import esphome.codegen as cg
from esphome.components import libretiny, sensor, text_sensor
from esphome.components.libretiny.const import FAMILY_LN882H
import esphome.config_validation as cv
from esphome.const import (
    CONF_ID,
    CONF_PIN,
    CONF_STATUS,
    DEVICE_CLASS_DATA_SIZE,
    ENTITY_CATEGORY_DIAGNOSTIC,
    STATE_CLASS_MEASUREMENT,
)

DEPENDENCIES = ["libretiny", "network"]
AUTO_LOAD = ["sensor", "text_sensor"]

CONF_TIMER = "timer"
CONF_CARRIER_FREQUENCY = "carrier_frequency"
CONF_VOICES = "voices"
CONF_VOLUME = "volume"
CONF_BASE_URL = "base_url"
CONF_STORE_FREE = "store_free"

ns = cg.esphome_ns.namespace("ln882h_midi_player")
MidiPlayer = ns.class_("MidiPlayer", cg.Component)


def _validate_family(config):
    if libretiny.get_libretiny_family() != FAMILY_LN882H:
        raise cv.Invalid("ln882h_midi_player only works on LN882H")
    return config


def _base_url(value):
    value = cv.string_strict(value)
    if not value.startswith("http://"):
        raise cv.Invalid("only plain http:// URLs are supported")
    return value if value.endswith("/") else value + "/"


CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(MidiPlayer),
            cv.Required(CONF_PIN): pins.internal_gpio_output_pin_schema,
            cv.Required(CONF_BASE_URL): _base_url,
            cv.Optional(CONF_TIMER, default=4): cv.int_range(min=0, max=5),
            # 40 MHz timer clock: 80 kHz = 500 duty steps (~9 bit), 39 kHz = 1026 steps (~10 bit)
            cv.Optional(CONF_CARRIER_FREQUENCY, default="80kHz"): cv.All(
                cv.frequency, cv.Range(min=24000, max=200000)
            ),
            cv.Optional(CONF_VOICES, default=16): cv.int_range(min=1, max=24),
            cv.Optional(CONF_VOLUME, default=0.6): cv.percentage,
            cv.Optional(CONF_STATUS): text_sensor.text_sensor_schema(icon="mdi:music"),
            cv.Optional(CONF_STORE_FREE): sensor.sensor_schema(
                unit_of_measurement="kB",
                device_class=DEVICE_CLASS_DATA_SIZE,
                state_class=STATE_CLASS_MEASUREMENT,
                entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
                accuracy_decimals=0,
            ),
        }
    ).extend(cv.COMPONENT_SCHEMA),
    _validate_family,
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add(var.set_pin(config[CONF_PIN]["number"]))
    cg.add(var.set_timer(config[CONF_TIMER]))
    cg.add(var.set_carrier(int(round(config[CONF_CARRIER_FREQUENCY]))))
    cg.add(var.set_voices(config[CONF_VOICES]))
    cg.add(var.set_initial_volume(config[CONF_VOLUME]))
    cg.add(var.set_base_url(config[CONF_BASE_URL]))
    if CONF_STATUS in config:
        cg.add(var.set_status_sensor(await text_sensor.new_text_sensor(config[CONF_STATUS])))
    if CONF_STORE_FREE in config:
        cg.add(var.set_free_sensor(await sensor.new_sensor(config[CONF_STORE_FREE])))
