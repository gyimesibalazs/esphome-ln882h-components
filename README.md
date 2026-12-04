# ESPHome components for the LN882H (LibreTiny)

Three external components written for an LN-02 module (Lightning LN882H) that drives a decoration with LED strings,
a DC motor and a small speaker. They are specific to the LN882H: they use its advanced timers and SDK directly.

| Component | What it does |
|---|---|
| `ln882h_bipolar_pwm` | Two PWM outputs on one advanced timer that are never high at the same time, for an LED string driven from both ends. Their sum is limited to 100 %. |
| `ln882h_midi_player` | Music player on a PWM DAC (one GPIO, transistor, speaker): sampled instruments kept in a flash store, songs streamed over HTTP while they play, a beat pulse for light / motor effects. |
| `ln882h_sendspin` | Minimal [Sendspin](https://github.com/Sendspin/spec) player (for Music Assistant): player role, PCM 16 / 48 kHz mono, plays through `ln882h_midi_player`. Includes [Monocypher](https://monocypher.org) (BSD-2-Clause OR CC0-1.0) and the time filter of the Sendspin project (Apache-2.0). |

## Use

```yaml
external_components:
  - source: github://gyimesibalazs/esphome-ln882h-components
    components: [ln882h_bipolar_pwm, ln882h_midi_player, ln882h_sendspin]
```

They need LN882H support that is not in the upstream releases yet: the `ln882h` branch of
[gyimesibalazs/libretiny](https://github.com/gyimesibalazs/libretiny/tree/ln882h) as the framework source, and PWM
outputs on the LN882H (`libretiny_pwm`).

The status texts the components publish are Hungarian.

## Status

Written for one device and tested on it; not a general-purpose library. The Sendspin player implements only what
that device needs (no FLAC / Opus, no stereo, no metadata), and its pairing flow has not been tried against a
server yet.
