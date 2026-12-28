# SPDX-License-Identifier: MIT
import unittest

from seat_memory import cohort, drained, shared_pair


class SeatMemoryTest(unittest.TestCase):
    def test_mapping_history(self) -> None:
        first = {(3, n) for n in range(20)}
        pair = {(3, 0), (3, 1)}
        self.assertEqual(shared_pair(pair, first), pair)
        self.assertEqual(shared_pair(first, pair), pair)
        self.assertFalse(shared_pair(first, first))
        self.assertFalse(shared_pair(pair, {(4, 0), (4, 1)}))
        self.assertFalse(shared_pair(pair, {(3, 1)}))
        interrupted = {(3, 1)}
        for key, label in (
            ((3, 0), "original-pair"),
            ((3, 1), "ambiguous"),
            ((3, 2), "first-other"),
            ((4, 0), "new"),
        ):
            self.assertEqual(cohort(key, pair, first, interrupted), label)

    def test_stop_command_is_insufficient(self) -> None:
        unit = {
            "MainPID": "0",
            "ExecMainCode": "1",
            "ExecMainStatus": "0",
            "Result": "success",
            "ActiveState": "inactive",
            "SubState": "dead",
        }
        self.assertTrue(
            drained(0, unit, helper_status=0, remaining=0, cgroup_empty=True)
        )
        for rc, fields, helper, live, empty in (
            (1, unit, 0, 0, True),
            (0, {**unit, "Result": "timeout"}, 0, 0, True),
            (0, {**unit, "ExecMainStatus": "9"}, 0, 0, True),
            (0, {**unit, "MainPID": "1"}, 0, 0, True),
            (0, {}, 0, 0, True),
            (0, unit, None, 0, True),
            (0, unit, 9, 0, True),
            (0, unit, 0, 1, True),
            (0, unit, 0, 0, False),
        ):
            self.assertFalse(
                drained(
                    rc, fields, helper_status=helper, remaining=live, cgroup_empty=empty
                )
            )
