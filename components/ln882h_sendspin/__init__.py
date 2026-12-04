"""Minimal Sendspin player (player@v1, PCM 16 / 48 kHz mono) for LN882H. Connects to a Sendspin server (Music
Assistant), plays through the ln882h_midi_player's PWM DAC. See DESIGN.md."""

from urllib.parse import urlparse

import esphome.codegen as cg
from esphome.components import libretiny, number, text_sensor
from esphome.components.ln882h_midi_player import MidiPlayer
from esphome.components.libretiny.const import FAMILY_LN882H
import esphome.config_validation as cv
from esphome.const import CONF_ID, CONF_NAME, CONF_STATUS, CONF_URL, ENTITY_CATEGORY_DIAGNOSTIC
from esphome.core import CORE

DEPENDENCIES = ["libretiny", "network", "ln882h_midi_player"]
AUTO_LOAD = ["json", "text_sensor"]

CONF_PLAYER_ID = "player_id"
CONF_UNPAIRED_ACCESS = "unpaired_access"
CONF_PAIRING_TOKEN = "pairing_token"
CONF_VOLUME_NUMBER = "volume_number"

ns = cg.esphome_ns.namespace("ln882h_sendspin")
Ln882hSendspin = ns.class_("Ln882hSendspin", cg.Component)


def _validate_family(config):
    if libretiny.get_libretiny_family() != FAMILY_LN882H:
        raise cv.Invalid("ln882h_sendspin only works on LN882H")
    return config


def _ws_url(value):
    value = cv.string_strict(value)
    u = urlparse(value)
    if u.scheme != "ws" or not u.hostname:
        raise cv.Invalid("expected ws://host[:port]/path (no TLS)")
    return value


CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(Ln882hSendspin),
            cv.Required(CONF_PLAYER_ID): cv.use_id(MidiPlayer),
            cv.Required(CONF_URL): _ws_url,
            cv.Optional(CONF_NAME, default="LN-02"): cv.All(cv.string_strict, cv.Length(max=64)),
            cv.Optional(CONF_UNPAIRED_ACCESS, default=True): cv.boolean,
            cv.Optional(CONF_STATUS): text_sensor.text_sensor_schema(icon="mdi:speaker-wireless"),
            # the token is a credential: diagnostic, and the YAML should keep it disabled by default
            cv.Optional(CONF_PAIRING_TOKEN): text_sensor.text_sensor_schema(
                icon="mdi:key-variant", entity_category=ENTITY_CATEGORY_DIAGNOSTIC
            ),
            cv.Optional(CONF_VOLUME_NUMBER): cv.use_id(number.Number),
        }
    ).extend(cv.COMPONENT_SCHEMA),
    _validate_family,
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add(var.set_player(await cg.get_variable(config[CONF_PLAYER_ID])))
    u = urlparse(config[CONF_URL])
    cg.add(var.set_server(u.hostname, u.port or 80, u.path or "/"))
    cg.add(var.set_name(config[CONF_NAME]))
    cg.add(var.set_unpaired_access(config[CONF_UNPAIRED_ACCESS]))
    if CONF_STATUS in config:
        cg.add(var.set_status_sensor(await text_sensor.new_text_sensor(config[CONF_STATUS])))
    if CONF_PAIRING_TOKEN in config:
        cg.add(var.set_token_sensor(await text_sensor.new_text_sensor(config[CONF_PAIRING_TOKEN])))
    if CONF_VOLUME_NUMBER in config:
        cg.add(var.set_volume_number(await cg.get_variable(config[CONF_VOLUME_NUMBER])))
    if "ota" in CORE.loaded_integrations:
        from esphome.components import ota

        ota.request_ota_state_listeners()
    cg.add_build_flag("-DARDUINOJSON_USE_LONG_LONG=1")
