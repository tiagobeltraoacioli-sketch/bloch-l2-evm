#!/usr/bin/env python3
"""Test double of systemctl for one unit. State lives in the directory REFRESH_FAKE_DIR: the file `running` is the
unit being active, `calls` records every verb, and the files `stop-fails` and `start-fails` make a verb fail."""
import os
import sys
from pathlib import Path

state = Path(os.environ['REFRESH_FAKE_DIR'])
verb = sys.argv[1]
with open(state / 'calls', 'a') as f:
    f.write(verb + '\n')
running = state / 'running'
if verb == 'is-active':
    sys.exit(0 if running.exists() else 3)
if verb == 'stop':
    if (state / 'stop-fails').exists():
        sys.exit(1)
    if running.exists():
        running.unlink()
    sys.exit(0)
if verb == 'start':
    if (state / 'start-fails').exists():
        sys.exit(1)
    running.touch()
    sys.exit(0)
sys.exit(f'unexpected verb {verb}')
