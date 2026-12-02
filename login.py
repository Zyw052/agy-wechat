#!/usr/bin/env python3
"""Convenience wrapper: same as `python bridge.py login`."""
from __future__ import annotations

import sys

import bridge


if __name__ == "__main__":
    raise SystemExit(bridge.main(["login", *sys.argv[1:]]))
