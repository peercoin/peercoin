#!/usr/bin/env python3
# Copyright (c) 2026 The Emercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Fixed fees, without a fee estimator.

- estimatesmartfee returns the fixed rate at once, whatever the target; estimaterawfee is gone.
- -fallbackfee, -txconfirmtarget, conf_target and estimate_mode are accepted, but ignored.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

FEE = Decimal('0.000100')


class WalletFixedFeeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [['-fallbackfee=0', '-txconfirmtarget=100']]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("estimatesmartfee returns the fixed rate")
        for target in (1, 6, 1008):
            assert_equal(node.estimatesmartfee(target), {"feerate": FEE, "blocks": target})
        assert_equal(node.estimatesmartfee(6, "ECONOMICAL")["feerate"], FEE)
        assert_raises_rpc_error(-8, "Invalid conf_target", node.estimatesmartfee, 1009)
        assert_raises_rpc_error(-32601, "Method not found", node.estimaterawfee, 6)

        self.log.info("Estimation parameters do not change the fee")
        node.generate(120)
        addr = node.getnewaddress()
        txids = [
            node.sendtoaddress(addr, 1),
            node.sendtoaddress(addr, 1, "", "", False, False, 2, "ECONOMICAL"),
            node.sendtoaddress(address=addr, amount=1, conf_target=1008, estimate_mode="CONSERVATIVE"),
            node.sendmany("", {addr: 1}, 1, "", [], False, 2, "ECONOMICAL"),
        ]
        for txid in txids:
            assert txid in node.getrawmempool()
            assert_equal(node.gettransaction(txid)["fee"], -FEE)
        raw = node.createrawtransaction([], {addr: 1})
        for options in ({}, {"conf_target": 2, "estimate_mode": "ECONOMICAL"}, {"feeRate": 1}):
            assert_equal(node.fundrawtransaction(raw, options)["fee"], FEE)


if __name__ == '__main__':
    WalletFixedFeeTest().main()
