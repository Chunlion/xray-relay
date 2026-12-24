#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sh -n install.sh
bash -n xray_deploy.sh
bash test_core.sh
python3 test_parser.py
bash test_atomic_config.sh
