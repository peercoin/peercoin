#!/usr/bin/env python3
# Copyright (c) 2026 The Emercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The wallet pays the fee for the full transaction size, including witness.

Consensus takes the fee from the full size: 0.0001 EMC, plus 0.0001 for each 10240 bytes.
The wallet used to count the virtual size, so a transaction with many segwit inputs paid too
little: sendtoaddress returned its txid, but the mempool rejected it (bad-txns-not-enough-fee).
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than

FEE = Decimal('0.000100')


class WalletSegwitFeeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.generate(120)
        node.createwallet("spender")
        funder = node.get_wallet_rpc("")
        spender = node.get_wallet_rpc("spender")
        dest = funder.getnewaddress()

        # (address type, inputs, expected number of fee units)
        for addr_type, inputs, units in (("bech32", 60, 1), ("bech32", 80, 2), ("p2sh-segwit", 70, 2), ("legacy", 80, 2)):
            self.log.info("%d %s inputs" % (inputs, addr_type))
            funder.sendmany("", {spender.getnewaddress("", addr_type): 1 for _ in range(inputs)})
            funder.generatetoaddress(1, dest)
            assert_equal(spender.getbalance(), inputs)

            txid = spender.sendtoaddress(dest, inputs, "", "", True)
            assert txid in node.getrawmempool()
            tx = node.getrawtransaction(txid, True)
            assert_equal(len(tx["vin"]), inputs)
            assert_equal(1 + tx["size"] // 10240, units)
            if addr_type != "legacy":
                assert_greater_than(10240, tx["vsize"])
            assert_equal(spender.gettransaction(txid)["fee"], -units * FEE)

            funder.generatetoaddress(1, dest)
            assert_equal(spender.getbalance(), 0)


if __name__ == '__main__':
    WalletSegwitFeeTest().main()
