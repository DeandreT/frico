# Authenticated stock-prefix return on private generated files

Use the absolute Python import roots in [MEASURE.md](../../ufs/MEASURE.md),
the verified staging host tools and a private physical `TMPDIR`. From the
checkout root:

```bash
cargo +nightly nextest run --manifest-path bringup/ufs/Cargo.toml \
  --target-dir "$WORK/target" --locked --offline --features measure-target \
  --test measure_source --run-ignored all -E 'test(=stock_prefix::authenticated_return)'
```

The Rust test and Python peer create all inputs. `measurement::Request`
and `measure.exchange` use a private socket for the protected stock
observation. A separate AF_UNIX connection carries the return. No RAM
image, device selector, guest or change to ordinary installer dispatch is
involved. The approved observation, endpoint, table and key are local
fixture inputs. The detached oracle uses the small generated files in RAM.

## Admission and transfer

The host verifies the five saved images, inspected guarded pair and stage
kit. It checks all eight MSR1 hashes against each [candidate](STOCK-RETURN.md).
Exactly one must match. The receiver has independent local expectations for
the original digest, exact capacity, links, measurement and bounded table.
The test reconstructs the expected table from the generated original and
checks both sides of the selected boundary independently of the host.

`FRICOS01` uses a role-zero chunk table with a zero identity field and
the endpoint as length. The MSR1 request binds the actual stage identity
and plan. The authenticated input is the purpose, table SHA-256, retained
request-and-report SHA-256, original whole SHA-256, six placement bytes
and little-endian u64 capacity and endpoint. Subsequent installer challenges
append the first receiver nonce and the phase name. Only the stock receiver
translates an approved nonempty table for the existing chunk decoder.

Both before `claim` and on the new writable claim, the receiver verifies
the complete current measurement, original boot including padding, companions
and placement. Fresh `body` contact precedes the first verified chunk.
The host bounds reads against the larger original, including a 4,190,208-byte
pre-guard fragment. Zero entries can cover a whole chunk or that fragment.
Writes cover the approved interval in complete aligned chunks, including
any equal bytes within them. No exclusion page, suffix or boot write occurs
outside that interval. Original equality skips both writable phases.

After sync, the fixture's invalidation hook and close, reopen and verify
the full original and references. `verify` supplies the terminal verified
tag. Only a verified reply and successful host ACK send return an operation
identifier for a nonempty transfer. A discarded ACK can leave that host
record while the receiver reports failure. Reopened equality cannot replace
missing delivery evidence. No interrupted operation restarts automatically.

## Limits

Private fixture custody spans claim changes. File identity and change times
are test witnesses, not physical exclusion. The hook does not flush a device
cache. No power-loss durability, independent entry or Android usability is
established. Stock Android remains selected; interruption can leave original
bytes followed by a staged middle and original suffix outside this policy.
The authenticated return sends unencrypted data over a private local socket.
It supplies no confidential physical return transport or access authorization.
