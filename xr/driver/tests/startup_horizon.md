# Bounded startup translation lookup

Use the [combined native history](combined_handover.md) and the same
private storage and input rules. After verifying the combined sources,
the launcher measures native type sizes, applies `bounded_lookup.patch`
inside private scratch, checks both candidate digests and rebuilds all
consumers together. The additional `OutputPose` field changes the C++
contract even if the compiler fits it into padding. Never mix objects
from the two builds. The C wrapper and original scorer stay unchanged.

```bash
bash xr/driver/tests/startup_horizon.sh "$packages" "$archive" "$controllers"
```

At each scored, eligible IMU publication, let `L` be the lead of the
published timestamp over the IMU source. For the ordinary moving branch,
the translation sent **into** the smoother advances by
`A = min(ramp / 50, 1) * min(L, kV * |v_unpredicted|)` seconds. The
published position also depends on the smoother's previous state. `A`
describes the input advance; it does not establish an exact effective
timestamp for the filtered position.

The normal lookup advances the published position by velocity times
`query - publication`. Set `r = min(ramp / 50, 1)` and
`C = min(L, kV * |v_unpredicted|)`. Add `L - reference` to that signed
interval only for translation. The references are `L` (actual), `rL`
(ramp only), `C` (cap only), `rC` (both), and `L - (1-r)C` (bounded).
The bounded correction restores the lost ramp advance inside the cap.
It vanishes at full ramp or zero speed and joins ramp-only continuously
at the cap boundary. All arms use the same filtered state, velocity,
angular lookup, lever and float precision. No reference trajectory enters
the calculation. The observer checks ordinary float replay, zero lead,
speed limiting, the ramp plateau and predecessor semantics.

The moving publisher captures `(1-r)C` on the pose while the original
speed coefficient is available. Require a consumed, current optical
update and a contiguous IMU step. Runner copies the field with the pose
under its existing lock. Prediction consumes the term on its local copy
only, leaving repeated reads independent. Loss, reset, missing bodies,
rejected or dropped inputs and fallback replacements clear the term.
The existing signed query interval and prediction cutoff still govern
lookup; the term never extends tracking validity.

The bounded column uses the actual wrapper result. Before scoring, compare
that result against the independent calculation above. Reconstruct the
full-stamp reference from the same publication with the field zeroed.
`horizon replay mismatches` must be zero independently of the original
qualification exit.

Query at the source and 2, 4, 20 and 41 ms later before supplying another
sample. The runner predicts from a single state even between sample times.
Compare the +4 ms result with the next publication queried at its source
time to measure revision at a common target. Count only consecutive
eligible sources. Omit targets beyond the history or crossing into the
right blackout. Phase groups use the source index, with sources 90–110
and the remaining startup ramp reported separately. The moving left peer
continues through the right blackout.

`mm` and `misses` give full-stamp then comparison values. `worse` counts
every increase in position error at matched precision; `penalty` gives
the largest increase and its one-based source. `introduced` counts new
strict failures. Offset `-1` labels common-target revision in mm, independently
of truth; only distance and change statistics apply to these rows.
`enter` and `leave` mark adjacent moving publications crossing the cap;
`overlap` means capped during startup. Step groups identify ramp increments,
arrival at full ramp and entry into quiet bypass. These groups overlap
the phase rows. Interaction reports the nonzero count and overall range
of `(both - cap) - (ramp - full)` on paired error or revision norms.
The signed interval interaction itself is `-(1-r)(L-C)`. The analytical
comparison never earns qualification credit.
