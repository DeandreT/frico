# Generated host handback timing

This reconstructs the pipe reader, separate event socket and reserve writer
described in the retained #1178 source excerpts. The private launcher was
removed. Nothing here starts an emulator or changes an installed launch.

On Linux with CPython 3.12 or newer, from this directory:

```sh
timeout -k 2 45 python3 -B -m unittest -v test_timing
```

Each case uses its own child, pipes and socket pair. Acknowledgments keep
the writer quiet while the reader delivers buffered lines, allow a simulated
STOP through before a split line completes, and hold the reader until a
nonblocking pipe write encounters backpressure. The event names describe
generated messages, with `SHUTDOWN` value 1 standing for guest reset.
The socket implements only this test protocol.

The wake case confirms empty stdin, arms an immediate timer and accepts
one arbitrary byte. This tests a dependency on input; it does not prove
the child was asleep when the write arrived. Other cases arm a long timer
and cancel it on observed exit. Always join the timer before checking
`reserve_failed()`. Callback entry remains a failure even after reset.

`Timeline` records monotonic nanoseconds relative to construction, fixed
labels and integers. Use `TimedPipe` below one buffered reader and leave
ownership of the raw pipe with the launcher. A raw stamp follows read
return; a line stamp follows iteration. Neither measures producer time.
Event stamps follow decoding. Write and flush returns do not establish
consumption. The separate waiter timestamps observed exit; each join
records when the joining thread returned. Independent readers may observe
events in different orders. The report omits bulk read and line timestamps
for the capacity case; assertions use the in-memory trace.

These controls cannot identify the cause of the #1178 gap, measure virtual
time, or establish guest interrupt, device or reboot behavior.
