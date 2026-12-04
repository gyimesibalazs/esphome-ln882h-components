import esphome.codegen as cg
from esphome.components import output
import esphome.config_validation as cv
from esphome.const import CONF_CHANNEL, CONF_ID

from . import BipolarPWM, ln882h_bipolar_pwm_ns

DEPENDENCIES = ["ln882h_bipolar_pwm"]

CONF_BIPOLAR_ID = "bipolar_id"

BipolarPWMChannel = ln882h_bipolar_pwm_ns.class_("BipolarPWMChannel", output.FloatOutput)

CONFIG_SCHEMA = output.FLOAT_OUTPUT_SCHEMA.extend(
    {
        cv.Required(CONF_ID): cv.declare_id(BipolarPWMChannel),
        cv.GenerateID(CONF_BIPOLAR_ID): cv.use_id(BipolarPWM),
        cv.Required(CONF_CHANNEL): cv.one_of(1, 2, int=True),
    }
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await output.register_output(var, config)
    parent = await cg.get_variable(config[CONF_BIPOLAR_ID])
    cg.add(var.set_parent(parent))
    cg.add(var.set_channel(config[CONF_CHANNEL] - 1))
