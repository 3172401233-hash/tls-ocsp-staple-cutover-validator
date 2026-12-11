#!/usr/bin/env python3
"""Command-line entry point for the OCSP cutover validator."""

from ocsp_cutover.acceptance import main


if __name__ == "__main__":
    raise SystemExit(main())
