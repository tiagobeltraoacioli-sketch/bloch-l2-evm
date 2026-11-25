"""One gas budget, 100,000, in the three places that must agree (drill R3, plan gap K8).

Agent 430 (`agents/430-r3-launch-heavy-block.md`, 2026-11-25) measured the launch guest with the pinned producer,
SP1 host and guest: a block's gas does not bound its proving cost. At the earlier budget of 15M gas the drill found
a transaction shape that no prover finishes, while the settler retries a committed block for ever and nothing
settles. At 100,000 gas the worst block found proves within the settler's pacing interval. The shape and the
measurements are kept with the drill's report, outside this repository; the budget must not be raised without
reading them.

So with user transactions on: the settler builds blocks of at most 100,000 gas, the settled RPC admits no
transaction that declares more (a transaction above the block budget would be deferred by every block and hold its
slot until the TTL: K8), and a simulation runs no longer than the largest admissible transaction.
"""
import importlib.util
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RPC = ROOT / 'integrations/reth-execution/src/bin/bloch-l2-settled-rpc.rs'
BUDGET = 100_000


def number(text):
    return int(text.replace('_', ''))


class GasBudget(unittest.TestCase):
    def setUp(self):
        self.rpc = RPC.read_text()

    def test_the_settled_rpc_admits_no_transaction_above_the_budget(self):
        limits = self.rpc[self.rpc.index('const SPOOL_LIMITS: SpoolLimits = SpoolLimits {'):]
        limits = limits[:limits.index('};')]
        self.assertEqual(number(re.search(r'max_tx_gas: ([0-9_]+),', limits).group(1)), BUDGET)

    def test_a_simulation_is_capped_at_the_same_value(self):
        self.assertEqual(number(re.search(r'(?m)^const SIMULATION_GAS_CAP: u64 = ([0-9_]+);$', self.rpc).group(1)), BUDGET)
        self.assertIn('const _: () = assert!(SIMULATION_GAS_CAP == SPOOL_LIMITS.max_tx_gas);', self.rpc)

    def test_the_settler_installer_writes_the_same_block_budget(self):
        spec = importlib.util.spec_from_file_location('install_settler_r3_test', HERE / 'install-settler-mainnet.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.MAX_BLOCK_GAS, BUDGET)
        self.assertIn("'max_block_gas': MAX_BLOCK_GAS,", (HERE / 'install-settler-mainnet.py').read_text())

    def test_the_budget_holds_what_it_is_for(self):
        # A transfer is 21,000 gas; the withdraw tool declares 100,000 for the outbox call.
        self.assertGreaterEqual(BUDGET, 21_000)
        withdraw = (HERE / 'withdraw/bloch-l2-withdraw.py').read_text()
        declared = [number(m) for m in re.findall(r"'gas': ([0-9_]+)", withdraw) + re.findall(r'--gas-limit ([0-9_]+)', withdraw)]
        self.assertEqual(len(declared), 2, declared)
        self.assertTrue(declared, 'the withdraw tool no longer names its gas limit')
        self.assertLessEqual(max(declared), BUDGET)


if __name__ == '__main__':
    unittest.main()
