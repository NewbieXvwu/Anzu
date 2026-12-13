#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Capture a checked generator's stdout, publishing output only after success."""
from pathlib import Path
import subprocess
import sys
result = subprocess.run(sys.argv[2:], check=True, stdout=subprocess.PIPE)
Path(sys.argv[1]).write_bytes(result.stdout)
