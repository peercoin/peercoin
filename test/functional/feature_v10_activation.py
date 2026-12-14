#!/usr/bin/env python3
# Copyright (c) 2026 The Emercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the activation of the V10 rules (block version 10).

V10 activates once block version 10 has the supermajority of the last
blocks (850 of 1000 on regtest, PoW and PoS counted separately). From then
on, blocks of older versions are rejected, and peers older than
V10_PROTO_VERSION are disconnected.

- Blocks of version 9 are accepted while V10 is not active.
- A peer with protocol version 70015 stays connected while V10 is not active.
- V10 activates exactly when version 10 blocks reach 85% of the window.
- After that a version 9 block is rejected with bad-version, and the old
  peer is disconnected, while a 70016 peer stays.
"""

from test_framework.blocktools import BLOCK_VERSION, create_block, create_coinbase
from test_framework.messages import ToHex
from test_framework.mininode import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, wait_until

REQUIRED, WINDOW = 850, 1000
OLD_BLOCK_VERSION = (BLOCK_VERSION & ~0xff) | 9


class OldPeer(P2PInterface):
    """A peer that announces protocol version 70015 (0.8.7 and older)."""
    def peer_connect(self, *args, **kwargs):
        create_conn = super().peer_connect(*args, **kwargs)
        self.on_connection_send_msg.nVersion = 70015
        return create_conn


def v10_active(n_old, n_new):
    """IsSuperMajority(10) for the next block, when the window holds n_old
    blocks older than version 10 and n_new blocks of version 10 (all PoW)."""
    return n_new * WINDOW >= REQUIRED * (n_old + n_new)


class V10ActivationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def submit_old_block(self):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             node.getblock(tip)["time"] + 1, version=OLD_BLOCK_VERSION)
        block.solve()
        return block, node.submitblock(ToHex(block))

    def run_test(self):
        node = self.nodes[0]
        addr = node.getnewaddress()

        self.log.info("Mine 10 blocks of version 9")
        self.restart_node(0, ["-blockversion=9"])
        node.generatetoaddress(10, addr)
        assert_equal(node.getblockheader(node.getbestblockhash())["version"] & 0xff, 9)
        self.restart_node(0)
        n_old = 11  # the genesis block has version 1

        self.log.info("An old peer connects while V10 is not active")
        old_peer = node.add_p2p_connection(OldPeer())
        old_peer.sync_with_ping()
        assert old_peer.is_connected

        self.log.info("Mine version 10 blocks up to one block before activation")
        n_new = 0
        while not v10_active(n_old, n_new + 1):
            n_new += 1
        node.generatetoaddress(n_new, addr)
        assert_equal(node.getblockheader(node.getbestblockhash())["version"] & 0xff, 10)
        assert not v10_active(n_old, n_new)

        self.log.info("A version 9 block is accepted while V10 is not active")
        block, result = self.submit_old_block()
        assert_equal(result, None)
        assert_equal(node.getbestblockhash(), block.hash)
        n_old += 1
        old_peer.sync_with_ping()
        assert old_peer.is_connected

        self.log.info("Mine version 10 blocks until V10 activates")
        mined = 0
        while not v10_active(n_old, n_new):
            n_new += 1
            mined += 1
        node.generatetoaddress(mined, addr)

        self.log.info("A version 9 block is rejected once V10 is active")
        tip = node.getbestblockhash()
        _, result = self.submit_old_block()
        assert result.startswith("bad-version"), result
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("The old peer is disconnected, a V10 peer stays")
        old_peer.wait_for_disconnect()
        new_peer = node.add_p2p_connection(P2PInterface())
        new_peer.sync_with_ping()
        assert new_peer.is_connected
        wait_until(lambda: len(node.getpeerinfo()) == 1, timeout=10)


if __name__ == '__main__':
    V10ActivationTest().main()
