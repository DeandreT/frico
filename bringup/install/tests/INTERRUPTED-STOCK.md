# A new decision after an interrupted stock-selected transfer

Use the [known-trial setup](USED-STOCK.md), selecting
`test(stock_prefix::interrupted::)` with `--run-ignored all`. This
regular-file exercise has no device entry point.

The previous [trial](USED-STOCK.md) still ends with a failed transfer,
no receipt and refusal of the mixed image on rescan. The test retains the
result after the peer exits. A separate case interrupts the guarded plan
decoder on a short final file write after a locally generated zero chunk.
These cases exercise different surviving bytes under original boot.

## What permits a new session

The owner selects one independently retained source: the verified fresh
stage or the second closed ext4 edit. The owner already holds its digest,
the original digest, placement, specification and stock request context
before creating the candidate. A new peer rechecks the saved images and
stage, then obtains a new protected MSR1 report with that context. The
peer checks a separate full capture of the later state against that report.
Even an incompatible hole can pass this comparison. The later capture
never replaces the earlier checkpoint. For a used trial the reader takes
the exact-length prefix already checked against the earlier full backup;
its EOF falls before the tail. The owner compares all eight fields with
the current file. A separate streaming
comparison hashes the saved, observed and selected inputs against their
respective pins and requires the entire original tail.

The comparison implements the [possible cut rule](../test_stock_bounds.py)
with three chunk buffers and four offsets. Every difference from the
original must match the selected source. An original-only byte between
differences rules out a single surviving interval. Equal bytes at either
edge leave a range of possible cuts. The first and last differences bound
the smallest continuous span to replace; the exact interruption offset
and history remain unknown. No differences yield no write authority.
The injected cuts appear only in fixture setup and assertions.

Only a positive decision starts a separate authenticated transfer with a
fresh key. There is no resume offset on the wire. `FRICOS01` still verifies
the **entire prefix** in ordinary chunks; this saves no wire bandwidth.
The regular-file adapter clips writes to the locally derived span, which
can include equal bytes inside it. The unchanged receiver checks complete
stock references, placement and live measurement across claims and verifies
the whole reopened original. The owner checks actual write offsets and
reopens independently for byte equality.

## Limits

The fixture has read access to all three byte streams. A summary report
alone cannot locate the cuts. The small fixture oracle keeps copies for
fault injection and detached assertions; only the comparison is designed
to stream at full geometry. The test assumes stable private custody and
an explicit decision to discard the selected generated Linux changes.
It cannot identify a real device or prove the history of matching bytes.
Byte-granular regular-file writes establish no physical sector semantics,
confidential transport, independent entry, durability or Android usability.
There is no automatic retry or change to existing admission policies.
