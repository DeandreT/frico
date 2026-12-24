# SPDX-License-Identifier: MIT
"""Public size and SHA-256 facts for PICO 4 global stock component sets."""

from dataclasses import dataclass

from containers import ImageReference


@dataclass(frozen=True)
class ComponentSet:
    archive_size: int
    modem: ImageReference
    bluetooth: ImageReference
    vendor: ImageReference


# Size and SHA-256 fields from the Overpressure Phoenix public firmware catalog:
# https://github.com/overpressure/phoenix/blob/169450331e82f1b1ace576a5bbea493fa1e5df18/tooling/stock/firmware.json
COMPONENT_SETS = {
    "b10102": ComponentSet(
        archive_size=3723661327,
        modem=ImageReference(61173760, "e8a2eb5b3de55485bed7f898904a26d0819fde4ac1caeca0d2642cc20af5e2e0"),
        bluetooth=ImageReference(913408, "c881abc97dd3a6afdb54f38e85e51fd71d870fba03987060096deb85442ff562"),
        vendor=ImageReference(931987456, "30e11feac50fe0c19cc68cb962987daa68197b51081fad3d0cf5c38ab110005e"),
    ),
    "b10113": ComponentSet(
        archive_size=3723728178,
        modem=ImageReference(61173760, "90aeaf5e25deae62e7d4911aeabb1b14cf9dc4c8b9c219ef8409a0a7fe01db4d"),
        bluetooth=ImageReference(913408, "0cf81f99248aae097b1315cd650ac0fb083a012f6154b66398487d22eaab98b0"),
        vendor=ImageReference(931971072, "7e8991dc439af936ef4bb9898cb7cc5d05ad93068b820f757a0d06bcdb4adbee"),
    ),
}
