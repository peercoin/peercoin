#!/usr/bin/env python3
# Copyright (c) 2026 The Peercoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check BIP118 enforcement in the mempool and in candidate blocks."""

import struct

from test_framework.key import TaggedHash, compute_xonly_pubkey, sign_schnorr
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import BIP341_sha_outputs, CScript, OP_1, OP_CHECKSIG, taproot_construct
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class AnyPrevoutTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        secret = (1).to_bytes(32, "big")
        pubkey, _ = compute_xonly_pubkey(secret)
        tap = taproot_construct(pubkey, [("spend", CScript([OP_1, OP_CHECKSIG]))])
        leaf = tap.leaves["spend"]
        control = bytes([leaf.version | tap.negflag]) + pubkey
        descriptor = f"raw({tap.scriptPubKey.hex()})"
        blocks = self.generatetodescriptor(node, 2, descriptor)
        self.generate(node, 100)
        coins = [node.getblock(block, 2)["tx"][0] for block in blocks]
        amount = int(coins[0]["vout"][0]["value"] * COIN)
        spent = CTxOut(amount, tap.scriptPubKey)

        tx = CTransaction()
        tx.nVersion = 3
        tx.vin = [CTxIn(COutPoint(int(coins[0]["txid"], 16), 0), nSequence=0xffffffff)]
        tx.vout = [CTxOut(amount - 10_000, tap.scriptPubKey)]
        tx.wit.vtxinwit = [CTxInWitness()]

        # Independently construct SIGHASH_ANYPREVOUT | SIGHASH_ALL for a
        # tapscript spend with no annex and no code separator.
        msg = bytes([0, 0x41]) + struct.pack("<iI", tx.nVersion, tx.nLockTime)
        msg += BIP341_sha_outputs(tx) + bytes([2]) + spent.serialize()
        msg += struct.pack("<I", tx.vin[0].nSequence) + leaf.leaf_hash + bytes([1]) + bytes.fromhex("ffffffff")
        sig = sign_schnorr(secret, TaggedHash("TapSighash", msg)) + bytes([0x41])
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, leaf.script, control]

        # The same signature authorizes a different outpoint with identical
        # amount and script. Changing sequence must invalidate it in both paths.
        assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"], True)
        tx.vin[0].prevout.hash = int(coins[1]["txid"], 16)
        tx.vin[0].nSequence -= 1
        invalid = tx.serialize().hex()
        result = node.testmempoolaccept([invalid])[0]
        assert_equal(result["allowed"], False)
        assert "Invalid Schnorr signature" in result["reject-reason"], result
        assert_raises_rpc_error(-25, "Invalid Schnorr signature", self.generateblock, node, descriptor, [invalid])

        tx.vin[0].nSequence += 1
        txid = node.sendrawtransaction(tx.serialize().hex())
        block = self.generate(node, 1)[0]
        assert txid in node.getblock(block)["tx"]


if __name__ == "__main__":
    AnyPrevoutTest().main()
