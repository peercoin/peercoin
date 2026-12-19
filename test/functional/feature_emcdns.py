#!/usr/bin/env python3
# Copyright (c) 2026 The Emercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The built-in DNS server (emcdns).

First run: -emcdnsallowed, -emcdnslocalcf, -emcdnssuffix, -enumtrust, -enumtollfree (file), -selfns.
- Record types: A, AAAA, TXT, MX, NS, CNAME, PTR, SRV, TLSA, CAA, and ANY.
- Several values of one type are shuffled on every answer. TTL= sets the TTL.
  "~X" at the start of a value or of a field changes its separator.
- A query for a missing type falls back to CNAME, and then to the NS records in the authority section.
- Subdomains: SD= lists the subdomains that have their own dns: record. A subdomain not listed
  gets a referral to the parent's NS records. Without NS it gets the parent's own records.
- NS=@ (and CNAME=@, PTR=@) expands to the -selfns names.
- Names are case-insensitive. Every NOERROR answer carries an EDNS OPT record.
  Answers over 512 bytes are truncated with TC set. Only the first field of a type counts.
- Wrong requests: an opcode or class other than QUERY/IN is NOTIMP, a response is FORMERR.
- -emcdnslocalcf entries take priority over the chain. A leading dot also covers subdomains.
- -emcdnsallowed: TLD filter (REFUSED / NXDOMAIN), subdomain depth limit (N.tld).
- -emcdnssuffix: the gateway suffix is cut off.
- ENUM (NAPTR):
  - ~tld zones need no signature.
  - $tld zones need a signature by an -enumtrust verifier, and its SRL can revoke a record.
  - -enumtollfree takes regex-matched defaults from a file, or from an NVS record (@name).
- !tld zones: dns:<name>:<n> records need a verifier's signature.
- An unknown, deleted or expired name is NXDOMAIN. An update is served once it is in a block.
- Empty UDP datagrams are ignored.
- Malformed UDP packets (truncated, bad label lengths, compression loops, oversized names,
  random bytes) do not crash or wedge the server: it still answers afterwards.
- -emcdnsbindip=127.0.0.1 listens on loopback only.
- Large records stored on chain (a value holds up to 20 KiB) are served within the reply
  buffer, and the server keeps answering.

Second run, after a restart: no -selfns, so @ expands to nothing. -emcdnssuffix with a replacement
(.e164.arpa|.enum), -enumtollfree=@name, and DAP drops a client that floods NXDOMAIN queries.
"""

import ipaddress
import os
import random
import socket
import struct

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, p2p_port

QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_SOA = 6
QTYPE_PTR = 12
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_SRV = 33
QTYPE_NAPTR = 35
QTYPE_OPT = 41
QTYPE_TLSA = 52
QTYPE_ANY = 255
QTYPE_CAA = 257

NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 2, 3, 4, 5
FLAG_TC = 0x0200

SELF_NS = ["ns1.emc.test", "ns2.emc.test"]
ALLOWED = ".coin|2.lim|~enum|$senum|!sig"
VERIFIER = "ver:test"
SRL_NAME = "srl:test"

E2U_SIP = r"E2U+sip=100|10|!^(.*)$!sip:\1@sip.example.net!"
E2U_SIP2 = r"E2U+sip=200|20|!^(.*)$!sip:\1@backup.example.net!"


def encode_name(name):
    out = b""
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def make_query(name, qtype, qid=0x1234, flags=0x0100, qclass=1):
    header = struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0)  # by default: recursion desired, one question
    return header + encode_name(name) + struct.pack(">HH", qtype, qclass)


def read_name(msg, pos):
    """(name, position after it) of a possibly compressed name at msg[pos]."""
    labels, end, hops = [], None, 0
    while True:
        length = msg[pos]
        if length & 0xc0 == 0xc0:
            if end is None:
                end = pos + 2
            pos = ((length & 0x3f) << 8) | msg[pos + 1]
            hops += 1
            assert hops < 64, "compression loop"
            continue
        if length == 0:
            return ".".join(labels), (pos + 1 if end is None else end)
        labels.append(msg[pos + 1:pos + 1 + length].decode())
        pos += 1 + length


def read_strings(data):
    """The <character-string>s of an rdata."""
    out, pos = [], 0
    while pos < len(data):
        out.append(data[pos + 1:pos + 1 + data[pos]].decode())
        pos += 1 + data[pos]
    return out


class RR:
    def __init__(self, msg, pos):
        self.name, pos = read_name(msg, pos)
        self.type, self.cls, self.ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
        self.rdpos = pos + 10
        self.rdata = msg[self.rdpos:self.rdpos + rdlen]
        self.end = self.rdpos + rdlen
        self.value = self.decode(msg)

    def decode(self, msg):
        t, d, p = self.type, self.rdata, self.rdpos
        if t == QTYPE_A:
            return str(ipaddress.IPv4Address(d))
        if t == QTYPE_AAAA:
            return str(ipaddress.IPv6Address(d))
        if t in (QTYPE_NS, QTYPE_CNAME, QTYPE_PTR):
            return read_name(msg, p)[0]
        if t == QTYPE_MX:
            return (struct.unpack(">H", d[:2])[0], read_name(msg, p + 2)[0])
        if t == QTYPE_TXT:
            return "".join(read_strings(d))
        if t == QTYPE_SRV:
            return struct.unpack(">HHH", d[:6]) + (read_name(msg, p + 6)[0],)
        if t == QTYPE_TLSA:
            return (d[0], d[1], d[2], d[3:].hex())
        if t == QTYPE_CAA:
            return (d[0], d[2:2 + d[1]].decode(), d[2 + d[1]:].decode())
        if t == QTYPE_NAPTR:
            order, pref = struct.unpack(">HH", d[:4])
            pos, strs = 4, []
            for _ in range(3):
                strs.append(d[pos + 1:pos + 1 + d[pos]].decode())
                pos += 1 + d[pos]
            return (order, pref) + tuple(strs) + (read_name(msg, p + pos)[0],)
        return d


class Response:
    def __init__(self, msg):
        self.raw = msg
        self.id, self.flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
        self.rcode = self.flags & 0xf
        pos = 12
        for _ in range(qd):
            pos = read_name(msg, pos)[1] + 4
        sections = []
        for count in (an, ns, ar):
            rrs = []
            for _ in range(count):
                rr = RR(msg, pos)
                rrs.append(rr)
                pos = rr.end
            sections.append(rrs)
        self.answer, self.authority, self.additional = sections

    def values(self, qtype=None, section=None):
        rrs = self.answer if section is None else section
        return [rr.value for rr in rrs if qtype is None or rr.type == qtype]


class EmcDnsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def setup_nodes(self):
        self.dns_port = p2p_port(1)  # free: there is no node 1
        datadir = os.path.join(self.options.tmpdir, "node0")
        self.localcf = os.path.join(datadir, "emcdns.local")
        with open(self.localcf, "w", encoding="utf8") as f:
            f.write("; local names, they take priority over the chain\n")
            f.write("emer.emc=A=10.9.9.9|TXT=local\n")
            f.write(".sub.emc=A=10.8.8.8\n")
            f.write("override.coin=A=10.7.7.7\n")
        self.tollfree = os.path.join(datadir, "tollfree.txt")
        with open(self.tollfree, "w", encoding="utf8") as f:
            f.write("# toll-free numbers\n")
            f.write("=1800.*\n")
            f.write(r"E2U+sip=100|10|!^(.*)$!sip:\1@tollfree.example.net!" + "\n")
        self.extra_args = [self.dns_args() + [
            '-emcdnsallowed=' + ALLOWED,
            '-emcdnslocalcf=' + self.localcf,
            '-emcdnssuffix=.gw.test',
            '-enumtrust=' + VERIFIER,
            '-enumtollfree=' + self.tollfree,
            '-selfns=' + ",".join(SELF_NS),
        ]]
        super().setup_nodes()

    def dns_args(self):
        return ['-emcdns=1', '-emcdnsbindip=127.0.0.1', '-emcdnsport=%d' % self.dns_port]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def query(self, packet, expect_reply=True, timeout=None):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout or (5 if expect_reply else 0.2))
        try:
            sock.sendto(packet, ("127.0.0.1", self.dns_port))
            return sock.recv(4096)
        except socket.timeout:
            assert not expect_reply, "no DNS reply"
            return None
        finally:
            sock.close()

    def ask(self, name, qtype, **kwargs):
        return Response(self.query(make_query(name, qtype, **kwargs)))

    def resolve(self, name, qtype):
        """(rcode, sorted answer values of qtype)"""
        r = self.ask(name, qtype)
        return r.rcode, sorted(r.values(qtype))

    def register(self, records, address=None):
        """name_new every record, a block every 10 names (the mempool limits unconfirmed chains)."""
        node = self.nodes[0]
        for i, (name, value) in enumerate(records.items()):
            if address is None:
                node.name_new(name, value, 1)
            else:
                node.name_new(name, value, 1, address)
            if i % 10 == 9:
                node.generate(1)
        node.generate(1)

    def run_test(self):
        node = self.nodes[0]
        self.verifier_addr = node.getnewaddress("", "legacy")

        def sign(message):
            return node.signmessage(self.verifier_addr, message)

        # The verifier and its SRL must be on chain before the first query: emcdns caches a
        # verifier for 5 minutes.
        self.register({
            VERIFIER: "SRL=0|" + SRL_NAME,
            SRL_NAME: "senum:15550004444:0",
            "tf:list": "=1900.*\n" + r"E2U+sip=100|10|!^(.*)$!sip:\1@nvs.example.net!",
        }, address=self.verifier_addr)
        self.register({
            "dns:example.coin": "A=1.2.3.4|TXT=hello emercoin",
            "dns:types.coin": "AAAA=2001:db8::1|MX=mail.types.coin:10,mx2.types.coin:20"
                              "|SRV=10:20:sip.types.coin:5060|TLSA=3:1:1:00ff10ab"
                              "|CAA=0 issue ca.example.net|PTR=host.types.coin",
            "dns:shuffle.coin": "A=10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4",
            "dns:ttl.coin": "A=10.0.1.1|TTL=60",
            "dns:tilde.coin": "~;A=~/10.4.4.1/10.4.4.2;TXT=pipe|inside",
            "dns:alias.coin": "CNAME=example.coin",
            "dns:nsonly.coin": "NS=ns1.provider.net,ns2.provider.net",
            "dns:zone.coin": "A=10.1.1.1|SD=www,mail",
            "dns:www.zone.coin": "A=10.1.1.2",
            "dns:deleg.coin": "A=10.2.2.2|NS=ns1.deleg.net",
            "dns:wild.coin": "A=10.3.3.3|SD=*",
            "dns:selfns.coin": "NS=@",
            "dns:mixns.coin": "NS=@,ns.other.net",
            "dns:selfcname.coin": "CNAME=@",
            "dns:override.coin": "A=1.1.1.1",
            "dns:b.lim": "A=10.5.5.5",
            "dns:a.b.lim": "A=10.5.5.6",
            "dns:signed.sig:0": "SIG=%s!%s|A=10.6.6.6" % (VERIFIER, sign("dns:signed.sig:0")),
            "dns:unsigned.sig:0": "A=10.6.6.7",
            "dns:badsig.sig:0": "SIG=%s!%s|A=10.6.6.8" % (VERIFIER, sign("dns:other.sig:0")),
            "dns:second.sig:0": "A=10.6.6.9",
            "dns:second.sig:1": "SIG=%s!%s|A=10.6.6.10" % (VERIFIER, sign("dns:second.sig:1")),
            "enum:17771234567:0": "TTL=600\n" + E2U_SIP,
            "enum:17771234567:1": E2U_SIP2,
            "senum:15550001111:0": "SIG=%s|%s\n%s" % (VERIFIER, sign("senum:15550001111:0"), E2U_SIP),
            "senum:15550002222:0": "SIG=%s|%s\n%s" % (VERIFIER, sign("senum:15550001111:0"), E2U_SIP),
            "senum:15550003333:0": E2U_SIP,
            "senum:15550004444:0": "SIG=%s|%s\n%s" % (VERIFIER, sign("senum:15550004444:0"), E2U_SIP),
        })

        self.test_record_types()
        self.test_fallbacks()
        self.test_subdomains()
        self.test_selfns()
        self.test_protocol()
        self.test_local_and_filters()
        self.test_enum()
        self.test_signed_zone()
        self.test_update_delete()
        self.test_bind_and_robustness()
        self.test_second_run()
        self.test_expired()

    def test_record_types(self):
        self.log.info("A, TXT, AAAA, MX, SRV, TLSA, CAA, PTR records")
        assert_equal(self.resolve("example.coin", QTYPE_A), (NOERROR, ["1.2.3.4"]))
        assert_equal(self.resolve("example.coin", QTYPE_TXT), (NOERROR, ["hello emercoin"]))
        assert_equal(self.resolve("types.coin", QTYPE_AAAA), (NOERROR, ["2001:db8::1"]))
        assert_equal(self.resolve("types.coin", QTYPE_MX), (NOERROR, [(10, "mail.types.coin"), (20, "mx2.types.coin")]))
        assert_equal(self.resolve("types.coin", QTYPE_SRV), (NOERROR, [(10, 20, 5060, "sip.types.coin")]))
        assert_equal(self.resolve("types.coin", QTYPE_TLSA), (NOERROR, [(3, 1, 1, "00ff10ab")]))
        assert_equal(self.resolve("types.coin", QTYPE_CAA), (NOERROR, [(0, "issue", "ca.example.net")]))
        assert_equal(self.resolve("types.coin", QTYPE_PTR), (NOERROR, ["host.types.coin"]))

        self.log.info("ANY returns A NS CNAME PTR MX AAAA")
        r = self.ask("types.coin", QTYPE_ANY)
        assert_equal(r.rcode, NOERROR)
        assert_equal(sorted(rr.type for rr in r.answer), [QTYPE_PTR, QTYPE_MX, QTYPE_MX, QTYPE_AAAA])

        self.log.info("Several values are shuffled; TTL= and the default TTL")
        orders = set()
        for _ in range(30):
            r = self.ask("shuffle.coin", QTYPE_A)
            values = tuple(r.values(QTYPE_A))
            assert_equal(sorted(values), ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"])
            orders.add(values)
        assert_greater_than(len(orders), 1)
        assert_equal([rr.ttl for rr in self.ask("ttl.coin", QTYPE_A).answer], [60])
        assert_equal([rr.ttl for rr in self.ask("example.coin", QTYPE_A).answer], [3600])

        self.log.info("~X redefines the separator of a value and of a field")
        assert_equal(self.resolve("tilde.coin", QTYPE_A), (NOERROR, ["10.4.4.1", "10.4.4.2"]))
        assert_equal(self.resolve("tilde.coin", QTYPE_TXT), (NOERROR, ["pipe|inside"]))

    def test_fallbacks(self):
        self.log.info("No A record: the CNAME is returned")
        r = self.ask("alias.coin", QTYPE_A)
        assert_equal((r.rcode, r.values()), (NOERROR, ["example.coin"]))
        assert_equal(r.answer[0].type, QTYPE_CNAME)

        self.log.info("No A nor CNAME: the NS records go to the authority section")
        r = self.ask("nsonly.coin", QTYPE_A)
        assert_equal((r.rcode, r.answer), (NOERROR, []))
        assert_equal(sorted(r.values(QTYPE_NS, r.authority)), ["ns1.provider.net", "ns2.provider.net"])
        assert_equal({rr.name for rr in r.authority}, {"nsonly.coin"})

    def test_subdomains(self):
        self.log.info("SD= lists subdomains with a record of their own")
        assert_equal(self.resolve("www.zone.coin", QTYPE_A), (NOERROR, ["10.1.1.2"]))
        assert_equal(self.resolve("mail.zone.coin", QTYPE_A), (NXDOMAIN, []))  # listed, but no record

        self.log.info("Subdomain not in SD=, parent without NS: the parent's records")
        r = self.ask("ftp.zone.coin", QTYPE_A)
        assert_equal((r.rcode, r.values()), (NOERROR, ["10.1.1.1"]))
        assert_equal(r.answer[0].name, "ftp.zone.coin")

        self.log.info("Subdomain not in SD=, parent with NS: a referral")
        r = self.ask("host.deleg.coin", QTYPE_A)
        assert_equal((r.rcode, r.answer), (NOERROR, []))
        assert_equal(r.values(QTYPE_NS, r.authority), ["ns1.deleg.net"])
        assert_equal(r.authority[0].name, "deleg.coin")

        self.log.info("SD=* sends every subdomain to its own record")
        assert_equal(self.resolve("anything.wild.coin", QTYPE_A), (NXDOMAIN, []))
        assert_equal(self.resolve("wild.coin", QTYPE_A), (NOERROR, ["10.3.3.3"]))

    def test_selfns(self):
        self.log.info("NS=@ expands to the -selfns names")
        assert_equal(self.resolve("selfns.coin", QTYPE_NS), (NOERROR, SELF_NS))
        assert_equal(self.resolve("mixns.coin", QTYPE_NS), (NOERROR, ["ns.other.net"] + SELF_NS))
        assert_equal(self.resolve("selfcname.coin", QTYPE_CNAME), (NOERROR, SELF_NS))
        self.log.info("... in the authority section too")
        r = self.ask("selfns.coin", QTYPE_A)
        assert_equal((r.rcode, r.answer), (NOERROR, []))
        assert_equal(sorted(r.values(QTYPE_NS, r.authority)), SELF_NS)

    def test_protocol(self):
        self.log.info("Names are case-insensitive; NOERROR carries an EDNS OPT record")
        r = self.ask("EXAMPLE.Coin", QTYPE_A)
        assert_equal((r.rcode, r.values()), (NOERROR, ["1.2.3.4"]))
        assert_equal([rr.type for rr in r.additional], [QTYPE_OPT])
        assert_equal(r.id, 0x1234)
        assert_equal(self.ask("nosuchname.coin", QTYPE_A).additional, [])

        self.log.info("Unknown name: NXDOMAIN; unsupported type: empty NOERROR")
        assert_equal(self.resolve("nosuchname.coin", QTYPE_A), (NXDOMAIN, []))
        r = self.ask("example.coin", QTYPE_SOA)
        assert_equal((r.rcode, r.answer), (NOERROR, []))

        self.log.info("Other opcode or class: NOTIMP; a response instead of a query: FORMERR")
        # These replies keep QDCOUNT=1 but drop the question, so only the header is checked
        def rcode(**kwargs):
            return struct.unpack(">H", self.query(make_query("example.coin", QTYPE_A, **kwargs))[2:4])[0] & 0xf
        assert_equal(rcode(flags=0x0900), NOTIMP)  # IQUERY
        assert_equal(rcode(flags=0x2100), NOTIMP)  # STATUS
        assert_equal(rcode(qclass=3), NOTIMP)      # CHAOS
        assert_equal(rcode(flags=0x8100), FORMERR) # a response

    def test_local_and_filters(self):
        self.log.info("-emcdnslocalcf: local names, subdomains of a .name, priority over the chain")
        assert_equal(self.resolve("emer.emc", QTYPE_A), (NOERROR, ["10.9.9.9"]))
        assert_equal(self.resolve("emer.emc", QTYPE_TXT), (NOERROR, ["local"]))
        assert_equal(self.resolve("a.sub.emc", QTYPE_A), (NOERROR, ["10.8.8.8"]))
        assert_equal(self.resolve("override.coin", QTYPE_A), (NOERROR, ["10.7.7.7"]))

        self.log.info("-emcdnsallowed: unknown TLD is REFUSED, a dotless name is NXDOMAIN")
        assert_equal(self.ask("example.org", QTYPE_A).rcode, REFUSED)
        assert_equal(self.ask("sub.emc", QTYPE_A).rcode, REFUSED)  # only .sub.emc subdomains are local
        assert_equal(self.ask("coin", QTYPE_A).rcode, NXDOMAIN)

        self.log.info("-emcdnsallowed=2.lim: at most 2 labels")
        assert_equal(self.resolve("b.lim", QTYPE_A), (NOERROR, ["10.5.5.5"]))
        assert_equal(self.ask("a.b.lim", QTYPE_A).rcode, REFUSED)

        self.log.info("-emcdnssuffix: the gateway suffix is cut off")
        r = self.ask("example.coin.gw.test", QTYPE_A)
        assert_equal((r.rcode, r.values()), (NOERROR, ["1.2.3.4"]))
        assert_equal(r.answer[0].name, "example.coin.gw.test")

    def enum_name(self, number, tld="enum"):
        return ".".join(reversed(number)) + "." + tld

    def naptr(self, number, tld="enum"):
        r = self.ask(self.enum_name(number, tld), QTYPE_NAPTR)
        return r.rcode, sorted(r.values(QTYPE_NAPTR))

    def test_enum(self):
        sip = (100, 10, "u", "E2U+sip", r"!^(.*)$!sip:\1@sip.example.net!", "")
        sip2 = (200, 20, "u", "E2U+sip", r"!^(.*)$!sip:\1@backup.example.net!", "")

        self.log.info("ENUM ~zone: all records of a number, without signatures")
        assert_equal(self.naptr("17771234567"), (NOERROR, [sip, sip2]))
        r = self.ask(self.enum_name("17771234567"), QTYPE_NAPTR)
        assert_equal(sorted(rr.ttl for rr in r.answer), [600, 24 * 3600])
        assert_equal(self.naptr("17770000000"), (NXDOMAIN, []))
        assert_equal(self.ask(self.enum_name("17771234567"), QTYPE_A).rcode, NXDOMAIN)

        self.log.info("ENUM toll-free from -enumtollfree file")
        tf = (100, 10, "u", "E2U+sip", r"!^(.*)$!sip:\1@tollfree.example.net!", "")
        assert_equal(self.naptr("18005551234"), (NOERROR, [tf]))

        self.log.info("ENUM $zone: verifier signature and SRL")
        assert_equal(self.naptr("15550001111", "senum"), (NOERROR, [sip]))
        assert_equal(self.naptr("15550002222", "senum"), (NXDOMAIN, []))  # signature of another record
        assert_equal(self.naptr("15550003333", "senum"), (NXDOMAIN, []))  # no signature
        assert_equal(self.naptr("15550004444", "senum"), (NXDOMAIN, []))  # revoked by the SRL

    def test_signed_zone(self):
        self.log.info("!zone: dns:<name>:<n> must be signed by a verifier")
        assert_equal(self.resolve("signed.sig", QTYPE_A), (NOERROR, ["10.6.6.6"]))
        assert_equal(self.resolve("unsigned.sig", QTYPE_A), (NXDOMAIN, []))
        assert_equal(self.resolve("badsig.sig", QTYPE_A), (NXDOMAIN, []))
        assert_equal(self.resolve("second.sig", QTYPE_A), (NOERROR, ["10.6.6.10"]))  # first signed of :0, :1, ...

    def test_update_delete(self):
        node = self.nodes[0]
        self.log.info("The last value of a name is served, once it is in a block; a deleted name is NXDOMAIN")
        self.register({"dns:life.coin": "A=10.11.0.1"})
        assert_equal(self.resolve("life.coin", QTYPE_A), (NOERROR, ["10.11.0.1"]))
        node.name_update("dns:life.coin", "A=10.11.0.2", 1)
        assert_equal(self.resolve("life.coin", QTYPE_A), (NOERROR, ["10.11.0.1"]))
        node.generate(1)
        assert_equal(self.resolve("life.coin", QTYPE_A), (NOERROR, ["10.11.0.2"]))
        node.name_delete("dns:life.coin")
        node.generate(1)
        assert_equal(self.resolve("life.coin", QTYPE_A), (NXDOMAIN, []))
        self.register({"dns:life.coin": "A=10.11.0.3"})
        assert_equal(self.resolve("life.coin", QTYPE_A), (NOERROR, ["10.11.0.3"]))

        self.log.info("A disconnected block takes its value back")
        node.name_update("dns:life.coin", "A=10.11.0.4", 1)
        tip = node.generate(1)[0]
        assert_equal(self.resolve("life.coin", QTYPE_A), (NOERROR, ["10.11.0.4"]))
        node.invalidateblock(tip)
        assert_equal(self.resolve("life.coin", QTYPE_A), (NOERROR, ["10.11.0.3"]))
        node.reconsiderblock(tip)
        assert_equal(self.resolve("life.coin", QTYPE_A), (NOERROR, ["10.11.0.4"]))

    def test_bind_and_robustness(self):
        node = self.nodes[0]
        self.log.info("-emcdnsbindip=127.0.0.1 binds the loopback address only")
        if os.path.exists("/proc/net/udp6"):
            port = "%04X" % self.dns_port
            with open("/proc/net/udp6", encoding="utf8") as f:
                local = [line.split()[1] for line in f.readlines()[1:] if line.split()[1].endswith(":" + port)]
            assert_equal(local, ["0000000000000000FFFF00000100007F:" + port])  # ::ffff:127.0.0.1

        self.log.info("Empty datagrams are ignored")
        assert_equal(self.query(b"", expect_reply=False), None)
        assert_equal(self.resolve("example.coin", QTYPE_A), (NOERROR, ["1.2.3.4"]))

        self.log.info("Large on-chain records; answers over 512 bytes are truncated")
        large_records = {
            "dns:bigtxt.coin": "TXT=" + "x" * 5000,
            "dns:manytxt.coin": "|".join(["TXT=" + "y" * 200] * 60),
            "dns:manya.coin": "|".join(["A=10.0.%d.%d" % (i // 250, i % 250) for i in range(800)]),  # first A= only
            "dns:widea.coin": "A=" + ",".join(["10.1.0.%d" % i for i in range(64)]),  # 64 values: MAX_TOK
            "dns:manyaaaa.coin": "|".join(["AAAA=2001:db8::%x" % i for i in range(600)]),
            "dns:longmx.coin": "|".join(["MX=" + "m" * 250 + ".coin:%d" % i for i in range(60)]),
            "dns:longns.coin": "|".join(["NS=" + ".".join(["n" * 63] * 4) for _ in range(40)]),
            "dns:longcname.coin": "CNAME=" + ".".join(["c" * 63] * 30),
            "dns:garbage.coin": "A=999.1.2.3|AAAA=zz::1|MX=|TXT|=|||A=|NS=..|CNAME=.",
        }
        self.register({name: value[:20 * 1024] for name, value in large_records.items()})
        height = node.getblockcount()
        for name in large_records:
            for qtype in (QTYPE_A, QTYPE_AAAA, QTYPE_MX, QTYPE_NS, QTYPE_CNAME, QTYPE_TXT, QTYPE_ANY):
                reply = self.query(make_query(name[len("dns:"):], qtype), expect_reply=False)
                if reply is not None:
                    assert len(reply) <= 512
        assert_equal(self.resolve("manya.coin", QTYPE_A), (NOERROR, ["10.0.0.0"]))  # one field per type
        reply = self.query(make_query("widea.coin", QTYPE_A))
        assert len(reply) <= 512
        assert struct.unpack(">H", reply[2:4])[0] & FLAG_TC
        assert_equal(node.getblockcount(), height)
        assert_equal(self.resolve("example.coin", QTYPE_A), (NOERROR, ["1.2.3.4"]))

        self.log.info("Malformed packets do not break the server")
        valid = make_query("example.coin", QTYPE_A)
        header = valid[:12]
        malformed = [
            b"",
            b"\x00",
            header[:11],
            header,                                               # no question at all
            struct.pack(">HHHHHH", 1, 0x0100, 100, 0, 0, 0),      # 100 questions announced, none sent
            header + b"\x3f" + b"a" * 10,                         # label longer than the rest
            header + b"\xc0\x0c" + struct.pack(">HH", 1, 1),      # compression pointer to itself
            header + b"\xc0\xff",                                 # pointer past the end
            header + encode_name(".".join(["a" * 63] * 5)) + struct.pack(">HH", 1, 1),  # name > 255 bytes
            header + b"\x40" + b"a" * 64 + b"\x00" + struct.pack(">HH", 1, 1),          # 64-byte label
            header + encode_name("example.coin"),                 # no qtype/qclass
            valid[:-3],
            struct.pack(">HHHHHH", 1, 0x8100, 1, 0, 0, 0) + valid[12:],  # a response, not a query
            b"\xff" * 512,
            b"\x00" * 4096,
        ]
        rng = random.Random(20261013)
        malformed += [bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 600))) for _ in range(300)]
        malformed += [header + bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 300))) for _ in range(300)]
        for packet in malformed:
            self.query(packet, expect_reply=False)
        assert_equal(node.getblockcount(), height)  # the node is alive
        assert_equal(self.resolve("example.coin", QTYPE_A), (NOERROR, ["1.2.3.4"]))

    def test_second_run(self):
        self.log.info("Restart: no -selfns, -emcdnssuffix with a replacement, -enumtollfree=@name, DAP")
        self.restart_node(0, self.dns_args() + [
            '-emcdnsallowed=' + ALLOWED,
            '-emcdnssuffix=.e164.arpa|.enum',
            '-enumtrust=' + VERIFIER,
            '-enumtollfree=@tf:list',
            '-dapsize=1024',
        ])

        self.log.info("Without -selfns, @ expands to nothing")
        assert_equal(self.resolve("selfns.coin", QTYPE_NS), (NOERROR, []))
        assert_equal(self.resolve("mixns.coin", QTYPE_NS), (NOERROR, ["ns.other.net"]))

        self.log.info("-emcdnssuffix=.e164.arpa|.enum: e164.arpa queries go to the enum zone")
        sip = (100, 10, "u", "E2U+sip", r"!^(.*)$!sip:\1@sip.example.net!", "")
        sip2 = (200, 20, "u", "E2U+sip", r"!^(.*)$!sip:\1@backup.example.net!", "")
        assert_equal(self.naptr("17771234567", "e164.arpa"), (NOERROR, [sip, sip2]))

        self.log.info("-enumtollfree=@tf:list: toll-free list from an NVS record")
        nvs = (100, 10, "u", "E2U+sip", r"!^(.*)$!sip:\1@nvs.example.net!", "")
        assert_equal(self.naptr("19005551234"), (NOERROR, [nvs]))
        assert_equal(self.naptr("18005551234"), (NXDOMAIN, []))  # the file list is not loaded now

        self.log.info("DAP: a client flooding NXDOMAIN queries gets no more answers")
        for i in range(100):
            if self.query(make_query("flood%d.coin" % i, QTYPE_A), expect_reply=False, timeout=0.5) is None:
                break
        else:
            assert False, "DAP never blocked the client"
        assert_greater_than(i, 2)
        assert_equal(self.query(make_query("example.coin", QTYPE_A), expect_reply=False, timeout=0.5), None)
        self.nodes[0].getblockcount()  # the node is alive

    def test_expired(self):
        self.log.info("A name is served up to its last block, then it is NXDOMAIN")
        self.restart_node(0, self.dns_args())  # no DAP
        node = self.nodes[0]
        self.register({"dns:short.coin": "A=10.12.0.1"})
        node.generate(node.name_show("dns:short.coin")["expires_at"] - node.getblockcount())
        assert_equal(node.name_show("dns:short.coin")["expires_in"], 0)
        assert_equal(self.resolve("short.coin", QTYPE_A), (NOERROR, ["10.12.0.1"]))
        node.generate(1)
        assert_equal(self.resolve("short.coin", QTYPE_A), (NXDOMAIN, []))


if __name__ == '__main__':
    EmcDnsTest().main()
