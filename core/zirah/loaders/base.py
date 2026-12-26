"""Types shared by all loaders."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from zirah.analyzers.common import TextField
from zirah.models import Manifest, Target

if TYPE_CHECKING:
    from zirah.loaders.bundle import Bundle


class LoaderError(Exception):
    """A target could not be loaded. The message is meant for the user, not a traceback."""


@dataclass(frozen=True, slots=True)
class Loaded:
    """What a loader produces: the target as it will appear in reports, and its manifest."""

    target: Target
    manifest: Manifest
    texts: tuple[TextField, ...] = ()
    """Text that has no place in the manifest but is checked with the same rules."""
    bundle: Bundle | None = None
    """The open archive when the target is an extension bundle. Whoever scans it closes it."""
