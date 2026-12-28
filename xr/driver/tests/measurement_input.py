# SPDX-License-Identifier: MIT
"""Generate synthetic VIT measurements offline, independent of query results."""

if __name__ == "__main__":
    for start, stop in ((750, 5000), (6500, 8500), (10000, 12500)):
        for ms in range(start, stop + 1, 250):
            # Invert the fixed PICO body/world rotations for a level HMD.
            # Negative world Y maps to positive raw Z in the driver.
            y = -0.03 * max(0, ms - 6500) / 1000
            vy = -0.03 if ms > 6500 else 0
            print(ms * 1_000_000, 0, y, 0, 0.5, -0.5, 0.5, 0.5, 0, vy, 0)
