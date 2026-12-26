"""Loaders turn a scan target into a ``Manifest``: static files, bundles, live servers."""

from zirah.loaders.base import Loaded, LoaderError
from zirah.loaders.static import load_static, parse_manifest

__all__ = ["Loaded", "LoaderError", "load_static", "parse_manifest"]
