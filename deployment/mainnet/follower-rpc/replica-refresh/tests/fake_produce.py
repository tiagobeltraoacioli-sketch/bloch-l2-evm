#!/usr/bin/env python3
"""Test double of `bloch-l2-produce-dev reconstruct`, driven by the JSON file in REFRESH_FAKE_PRODUCE. It leaves the
report inside the target, where the fake RPC of the tests reads what the "database" holds."""
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
fixture = json.loads(Path(os.environ['REFRESH_FAKE_PRODUCE']).read_text())
if args[0] != 'reconstruct' or '--l1-follower' not in args or '--rules' not in args or '--timestamp-rule' not in args:
    sys.exit('unexpected command')
if fixture.get('fail'):
    sys.exit('fixture: reconstruct fails')
target = Path(args[args.index('--target') + 1])
target.mkdir()
for d in ('db', 'static', 'rocks'):
    (target / d).mkdir()
(target / 'fake-chain.json').write_text(json.dumps(fixture['report']))
print(json.dumps(fixture['report']))
