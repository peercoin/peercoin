#!/usr/bin/env python3
# Copyright (c) 2026 The Emercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that Emercoin 0.7.x peers are disconnected.

Emercoin 0.7.x announces the version of its Bitcoin Core base under the
name Satoshi ("/Satoshi:0.14.2/"); 0.8.x announces "/Emercoin:0.8.x/".
Early 0.8 builds announced "/Satoshi:0.19.x/" and must stay connected.
"""

from test_framework.mininode import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class SubVerPeer(P2PInterface):
    def __init__(self, subver):
        super().__init__()
        self.subver = subver

    def peer_connect(self, *args, **kwargs):
        create_conn = super().peer_connect(*args, **kwargs)
        self.on_connection_send_msg.strSubVer = self.subver
        return create_conn


class Emercoin07Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Emercoin 0.7.x peers are disconnected")
        for subver in (b"/Satoshi:0.14.2/", b"/Satoshi:0.13.0(comment)/"):
            with node.assert_debug_log(["runs Emercoin 0.7.x"]):
                peer = node.add_p2p_connection(SubVerPeer(subver), wait_for_verack=False)
                peer.wait_for_disconnect()
            node.disconnect_p2ps()

        self.log.info("Emercoin 0.8.x and early 0.8 builds stay connected")
        for subver in (b"/Emercoin:0.8.8/", b"/Emercoin:0.8.6/", b"/Satoshi:0.19.2/"):
            peer = node.add_p2p_connection(SubVerPeer(subver))
            peer.sync_with_ping()
            assert peer.is_connected
        assert_equal(len(node.getpeerinfo()), 3)
        assert_equal(sorted(p["subver"] for p in node.getpeerinfo()),
                     ["/Emercoin:0.8.6/", "/Emercoin:0.8.8/", "/Satoshi:0.19.2/"])


if __name__ == '__main__':
    Emercoin07Test().main()
