#!/usr/bin/env sh
set -e
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
codeguard hook pre-commit
