#!/usr/bin/env bash
set -euo pipefail
python -m pytest -q tests
python -m src.evaluate > /dev/null
python -m src.ml > /dev/null
python -m src.report
