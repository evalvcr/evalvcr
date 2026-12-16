# Copyright (c) 2026 evalvcr contributors
# SPDX-License-Identifier: MIT
# python/evalvcr/src/evalvcr/__main__.py
# language: Python >= 3.10 | module entry point for `python -m evalvcr`

from __future__ import annotations

import sys

from evalvcr.cli import main

if __name__ == "__main__":
    sys.exit(main())
