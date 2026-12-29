# Initial ordering on generated files

The `boot_first::` cases in `return_order` run the original
[#983 comparison](../../test_stock_transition.py) and a separate
one-replacement counterfactual. Counts are logical boot write attempts,
including attempts with no surviving bytes. Fixture creation, injected
damage and writes to userdata are separate.

| Order | Boot attempts on completion | Ordinary startup during a partial stage |
| --- | ---: | --- |
| Direct (#983) | 1 | Stock remains selected against mixed data. |
| Intermediate (#983) | 2 | The model assumes a complete `STOP` image starts without storage. |
| Final guarded image first | 1 | A complete paired image can exclude the volume while its guard is withheld. |

The production installer refuses the third order on the generated stock
state. The test injects the hypothetical boot bytes directly into its
own regular file. It checks the complete padded result and three companions.
A torn image or changed padding gets no credit for exclusion. No image
executes and the fixtures contain no installer, key or signed input.

The real guarded `Plan::check_state` calls installed init's `check_guard`.
The test assumes the intended partition was discovered. Admission means
init could **attempt** the writable ext4 mount; the synthetic header is
insufficient to mount a filesystem. Journal replay can precede the Frame
check (see [guard controls](../GUARD.md)). A reused identity and existing
`G` page can admit a partial header. An intact `X` page excludes even a
complete header. The simulated commit compares every byte after substituting
the withheld page in memory, including the local zero chunk and original
tail. Each cut represents surviving bytes, never a resume offset.

**Counterexample:** after successful body comparison and guard commitment,
replace one 512-byte sector in the local zero chunk with its old bytes.
The committed guard and header still admit a mount attempt. Whole-content
comparison fails. The guarded boot-return target check can also pass on
those bytes. Reopening files demonstrates neither UFS persistence nor write
ordering. This fault is injected, not a claim about observed controller behavior.

**Recovery gap:** even with a hypothetical boot receipt and independent
entry, the unchanged #465 target rejects untouched stock and the excluded
body. After commitment the target check alone cannot establish the host
receipt, access, full contents or safe Android startup. Receipt and ACK
histories are external model inputs. A lost receipt leaves completion
unknown; losing the final ACK can leave a valid readback record.

Ordinary selection of that exact image, exclusive custody and independent
entry after a cold start, hang or charging event remain assumptions. A
failed mount check or poweroff request provides no recovery access. This
comparison supplies no device procedure, retry decision or physical test
requirement.
