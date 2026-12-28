# Client lifetime across a display restart

This offline control runs under Frame's ARM64 systemd 257.7 user manager.
Use Python 3.11 or newer and the [repair fixture's boot prerequisites](../steam-repair/tests/README.md).
In a private disposable build directory run
`python3 -IB /absolute/path/to/run.py /absolute/path/to/rootfs-A /absolute/path/to/kernel`.
The kernel tree must also contain Debian's static ARM64 `usr/bin/busybox`.
The launcher checks the system image, BusyBox and kernel pins. Use the
matching trusted module tree. The OS disk is read-only and the home disk
is generated. Never run the guest script separately.

The [Frico login](../full/frame-session.md) goes through SDDM and
`start-gamescope-session gamescope-session.target`. The guest inspects the
installed units while inactive. Only `life-` units model the session.
The projection excludes unrelated dependencies, desktop startup, PAM
logout, user-manager exit and graphical resources. The health check and
preparer are ordered inert commands, with a pipe barrier inside preparation.
The display publishes its invocation ID and waits for permission to notify
readiness. The client records that ID at launch and starts a helper.
The compositor is a child of a waiter; a child-start event stands in for
usable launch. No graphics or application readiness is measured.

[systemd 257.7](https://github.com/systemd/systemd/blob/v257.7/src/core/service.c#L2651-L2664)
propagates a normal automatic retry to dependencies. The
[transaction](https://github.com/systemd/systemd/blob/v257.7/src/core/transaction.c#L1084-L1103)
uses a conditional restart for the inverse of `PartOf`. Steam wants and
starts after SteamVR; those edges do not tie an existing client to the
replacement display.

Keep `graphical-session.target` in the projection. The Gamescope target
binds to both that target and the display service, and propagates stop to
the graphical target. All three services are part of the graphical target.
Only the display is also part of SteamVR. The fixture records `remaining`
before explicit cleanup and fails after cleanup if any unit survived.
The test observes the user-manager
transaction, not SDDM relogin.

During preparation the controller holds the same invocation across loss
and replacement, then releases the barrier once the display is ready.
This does not cover an extractor that finishes before replacement.
The separate startup control rejects VR pre-start once with status 23
and allows the manager to retry without a client. It exercises the VR
dependency chain alone, not admission of Steam after startup failure.
The verdict checks the entire event sequence through teardown, including
records consumed between milestones. Separate negative controls omit a
stop and replay an intervening client event through the same FIFO.

Kill only the generated compositor child. The waiter deliberately exits
zero and the simulated shutdown fails with 255. This combines two
independently observed possibilities from [#710](https://github.com/DeandreT/frico/issues/710).
The health observer records the resulting failure. A successful waiter
alone cannot distinguish a clean quit from a lost compositor.

The controller tests one `try-restart` with conflicting jobs refused. It
requires a recorded client launch against the replaced display, the same
running client invocation and active replacement services. The old main
and helper PIDs must be absent when synchronous `try-restart` returns.
This check cannot establish when they exited relative to the new launch.
The replacement must repeat the client gates.
The controller knows when it injected the loss. A real session would need
independent evidence of usable launch, unexpected loss and replacement
readiness. Reading state and submitting a job are separate operations;
`--job-mode=fail` does not make the check atomic. This is a controlled
intervention, not a deployable crash detector.
