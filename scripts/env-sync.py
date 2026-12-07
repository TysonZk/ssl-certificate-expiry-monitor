#!/usr/bin/env python3
"""Rewrite .env from .env.example, keeping existing values.

Usage: env-sync.py .env.example .env > .env.new
"""

import re
import sys

LINE = re.compile(r"^\s*(#\s*)?([A-Z][A-Z0-9_]*)=(.*)$")


def read_values(path):
    values = {}
    try:
        with open(path, encoding="utf-8") as f:
            for raw in f:
                m = LINE.match(raw.rstrip("\n"))
                if m and not m.group(1) and m.group(3).strip():
                    values[m.group(2)] = m.group(3).strip()
    except FileNotFoundError:
        pass
    return values


def main(example_path, current_path):
    values = read_values(current_path)
    out = []
    with open(example_path, encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\n")
            m = LINE.match(line)
            if m and m.group(2) in values:
                out.append(f"{m.group(2)}={values.pop(m.group(2))}")
            else:
                out.append(line)
    if values:
        out += ["", "# Other values"] + [f"{k}={v}" for k, v in values.items()]
    sys.stdout.buffer.write(("\n".join(out) + "\n").encode("utf-8"))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
