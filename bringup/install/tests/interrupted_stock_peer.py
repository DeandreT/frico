# SPDX-License-Identifier: MIT
"""New generated peer, invoked separately from the failed trial transfer."""

from argparse import Namespace
import os
from pathlib import Path
from unittest.mock import patch

import measure
import measure_peer as p
import preserve
import stock_measure
import stock_measure_peer as fixture
from stock_peer import LINKS
from used_stock_peer import SAVED, inputs, prefix_transfer
from whole_peer import ready


def run() -> None:
    args = inputs()
    geometry, context, prefix, unchanged = stock_measure.reference(args)
    plan = os.urandom(16) + context
    # Evidence of the later state only. Never replace the retained source.
    capture, pin = fixture.capture(p.CURRENT, p.ROOT / plan[:16].hex())
    Path("rescan").write_bytes(plan)
    with ready() as reader:
        report = measure.exchange(reader.fileno(), p.ROOT, plan, geometry)
    observation = p.ROOT / "new-observation"
    observation.write_bytes(plan + report)
    fields = measure.retained(observation, p.pin(observation), geometry, context)
    assert fields["links"] == LINKS
    comparison = Namespace(
        **vars(args),
        report=observation,
        report_sha256=p.pin(observation),
        capture=capture,
        capture_manifest_sha256=pin,
    )
    assert stock_measure.compare(comparison, geometry, context, prefix) == "unknown"
    try:
        stock_measure.compare_capture(comparison, geometry, context, prefix)
    except ValueError:
        assert fields["tail"] != measure.original(SAVED, prefix, measure.BLOCK)["tail"]
        os.write(1, b"TAIL!")
        return
    unchanged()
    # Test process coordination only. The owner compares the three files,
    # validates this observation and independently decides whether to proceed.
    os.write(1, b"CHECK")
    if not os.read(0, 1):
        return
    prepared = prefix_transfer(
        geometry, plan + report, bytes.fromhex(p.pin(SAVED)), prefix, unchanged
    )
    Path("new-table").write_bytes(prepared.table)
    with ready() as peer:
        try:
            receipt = prepared.send(peer, Path("new-key").read_bytes())
        except (EOFError, ConnectionError):
            return  # The owner checks the exact receiver failure and writes.
    assert receipt is not None
    Path("new-receipt").write_bytes(receipt)


if __name__ == "__main__":
    assert __debug__ and Path("generated-only").is_file()
    os.umask(0o077)
    with patch.object(preserve, "CAPACITY", p.TOTAL):
        run()
