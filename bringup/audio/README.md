# Native PICO 4 audio

Pass `--overlay bringup/audio/overlay` to the [full root builder](../full/README.md)
alongside the [persist overlay](../tracking/README.md), the private firmware
stage and the complete PICO board layer. Use the Frame root with PipeWire 1.6.8.
Preserve symlinks. The board supplies the matching SPA ALSA plugin, UCM HiFi
profile, FastRPC daemon and audio helpers. The overlay selects the plugin for
PipeWire and WirePlumber without replacing the distribution library.

`frico-pico4-adsp.service` waits for persist, then exports calibration to
`/run/pico4/audio-calibration.bin` before starting an offline ADSP. With no
`picoconfig/audiotype`, the board exporter selects its default SAMI profile.
`frico-pico4-audiopd.service` serves the audio process over FastRPC.
`frico-pico4-audio.service` retries the VA macro probe while the DSP starts,
checks playback PCM 0 and capture PCM 1 and retries Q6 calibration binding.
The [DSP inspector](../../target/docs/pico4-dsp-runtime.md) remains manual.

SteamVR pulls in PipeWire and Frico's wear-based mic helper. While
`pico4-worn` reports off-head, the helper mutes each new default source
through PipeWire-Pulse. Unknown wear leaves mute unchanged. On return
or clean stop it restores only sources it muted in this process, matching
server cookie, source serial and name. A restart never claims an existing
mute, so after a crash the user may need to unmute manually. The source
reports one mute bit: another mute request while already auto-muted
cannot be distinguished from no change.

PipeWire pulls in WirePlumber and the SAMI volume listener. The overlay masks
Frame's codec setup and proximity mixer, leaves the mono microphone to UCM
and names the speakers separately from Frame's hidden spatial endpoint.

Frame's codec setup also creates the LADSPA links used by WirePlumber.
With that unit masked, systemd-tmpfiles seeds `/run/ladspa` from the
packaged `/opt/steamvr` before user sessions start. The rules leave
existing links alone. SteamVR can replace them on a runtime switch;
the boot defaults cover only the packaged runtime. No user service
needs to wait for these links or for board calibration. Loading the
compositor does not enable Frame's hidden speaker route on PICO 4.

On the headset inspect the three system units and run `wpctl status` in the
`steamos` session. Check for PICO 4 Speakers and the HiFi microphone. Card
registration and driver binding alone cannot establish audible stereo,
microphone capture, correct per-unit gain or wear transitions.
