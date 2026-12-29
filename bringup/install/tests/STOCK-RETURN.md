# Generated userdata return with stock boot selected

Use the absolute `PYTHONPATH` from [MEASURE.md](../../ufs/MEASURE.md),
the [verified staging](../README.md#optional-verified-userdata-staging)
host tools and a private, physical `TMPDIR`. From the checkout root:

```sh
python3 -B -m unittest -v test_stock_return
```

The test creates its own regular files. It accepts no images, target or
endpoint. It reuses the guarded ext4 fixture, five-image verification,
inspected stage plan and original stock references. The range oracle
stands in for RAM acquisition and produces a local MSR1 record. The
protected exchange is exercised separately by `stock_interop`.

For each of zero, 4 MiB, the start of the guard and the end of the
prefix, reconstruct the fresh bytes up to that boundary followed by
the saved bytes to the end of userdata. Check all eight fields against
each reconstruction. Only one match is acceptable. Original equality
requires no write. Unlisted mixtures, including an otherwise plausible
second complete chunk, do not establish a return boundary.

The operation assumes independent entry, exclusive fixture custody and
a surviving observer. It rechecks the report, target identity, current
volume, placement, geometry, complete boot including padding, companions
and source stability before opening userdata for writing. It copies
only differing runs inside the matched interval. No exclusion page is
installed. Stock Android remains selected and the Linux guard cannot
prevent Android startup.

After sync and close, compare the entire reopened file with the saved
original through EOF. The 12 MiB prefix includes a locally zeroed
chunk and a 4096-byte guard. The nonzero tail exercises the real
1,908,736-byte final remainder. A regular file simulates a terminal
reply and ACK with a disposable sentinel. Neither byte equality nor
reply loss supplies an installation receipt. An interrupted return
consumes its observation; the exercise does not resume mixed states.

This is a test of byte comparisons and host decisions. It grants no
write permission and establishes no cold entry, physical write order,
sector atomicity, durability or Android usability. The paired return
and boot-only restore retain their existing requirements.
