#!/bin/sh
# Starts as a shell script to find Python 3: Linux has python3, while FreeBSD
# ports install only versioned names such as python3.12.
''':'
for py in python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9; do
    command -v "$py" >/dev/null 2>&1 && exec "$py" "$0" "$@"
done
echo "$0: Python 3 not found" >&2
exit 1
':'''

USAGE = """Show how many of the last blocks have the new block version.

Usage: v10-dominance.py [path/to/emercoin.conf]

Without an argument it uses ./emercoin.conf, or else emercoin.conf in the
node's default data directory (~/.emercoin on Linux and BSD).
Reads the RPC settings from the node's config and asks the running node.
"""
import base64
import http.client
import json
import os
import sys

VERSION = 10    # block version to look for; newer versions count too, as in consensus
BLOCKS = 1000   # how many last blocks to scan

DEFAULT_RPC_PORT = 6662                                     # same for all networks
NET_DIRS = {'main': '', 'test': 'testnet3', 'regtest': 'regtest'}


def read_config(path):
    """Return a get(key, default) function following the node's config rules."""
    conf = {}
    section = ''
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.split('#', 1)[0].strip()
            if line.startswith('[') and line.endswith(']'):
                section = line[1:-1] + '.'
            elif '=' in line:
                key, value = line.split('=', 1)
                conf.setdefault(section + key.strip(), value.strip())   # first one wins

    chain = conf.get('chain', 'main')
    if conf.get('regtest', '0') != '0':
        chain = 'regtest'
    elif conf.get('testnet', '0') != '0':
        chain = 'test'
    if chain not in NET_DIRS:
        sys.exit('Unknown chain in config: ' + chain)

    def get(key, default=None):
        value = conf.get(chain + '.' + key)
        # the node ignores a top-level rpcport outside mainnet
        if value is None and not (key == 'rpcport' and chain != 'main'):
            value = conf.get(key)
        return default if value is None else value

    return get, chain


class Rpc:
    def __init__(self, conf_path):
        get, chain = read_config(conf_path)
        host, port = get('rpcconnect', '127.0.0.1'), DEFAULT_RPC_PORT
        if host.count(':') == 1:                            # host:port
            host, port = host.split(':')
        port = int(get('rpcport', port))

        if get('rpcpassword'):
            auth = get('rpcuser', '') + ':' + get('rpcpassword')
        else:
            datadir = get('datadir') or os.path.dirname(os.path.abspath(conf_path))
            cookie = os.path.join(datadir, NET_DIRS[chain], get('rpccookiefile', '.cookie'))
            try:
                with open(cookie, encoding='utf-8') as f:
                    auth = f.readline().strip()
            except OSError as e:
                sys.exit('No rpcpassword in config, and cannot read the cookie: %s' % e)

        self.address = '%s:%d' % (host, port)
        self.conn = http.client.HTTPConnection(host, port, timeout=60)
        self.headers = {'Authorization': 'Basic ' + base64.b64encode(auth.encode()).decode(),
                        'Content-Type': 'application/json'}

    def __call__(self, method, *params):
        body = json.dumps({'id': 1, 'method': method, 'params': params})
        self.conn.request('POST', '/', body, self.headers)
        response = self.conn.getresponse()
        data = response.read()
        if response.status == 401:
            sys.exit('The node rejected the RPC user or password')
        try:
            reply = json.loads(data)
        except ValueError:
            sys.exit('HTTP error %d from %s' % (response.status, self.address))
        if reply['error']:
            sys.exit('%s: %s' % (method, reply['error']['message']))
        return reply['result']


def default_datadir():
    """The node's default data directory, as in GetDefaultDataDir()."""
    if sys.platform == 'win32':
        return os.path.join(os.environ.get('APPDATA', ''), 'Emercoin')
    if sys.platform == 'darwin':
        return os.path.expanduser('~/Library/Application Support/Emercoin')
    return os.path.expanduser('~/.emercoin')


def find_config():
    for path in ('emercoin.conf', os.path.join(default_datadir(), 'emercoin.conf')):
        if os.path.isfile(path):
            return path
    sys.exit('Config not found in the current directory or in %s; give its path.\n\n%s'
             % (default_datadir(), USAGE.strip()))


def percent(part, total):
    return '%.1f%%' % (100.0 * part / total) if total else 'n/a'


def main():
    if len(sys.argv) > 2 or sys.argv[1:] in (['-h'], ['--help']):
        sys.exit(USAGE.strip())
    conf_path = sys.argv[1] if len(sys.argv) > 1 else find_config()

    total = {'PoW': 0, 'PoS': 0}
    new = {'PoW': 0, 'PoS': 0}
    try:
        rpc = Rpc(conf_path)
        # Walk back by hash, so that a reorg during the scan cannot mix branches
        block_hash = rpc('getbestblockhash')
        top = bottom = None
        while block_hash and sum(total.values()) < BLOCKS:
            block = rpc('getblock', block_hash)
            kind = 'PoS' if block['flags'].startswith('proof-of-stake') else 'PoW'
            total[kind] += 1
            # The low byte is the version; the rest is merged mining data
            if block['version'] & 0xff >= VERSION:
                new[kind] += 1
            bottom = block['height']
            top = bottom if top is None else top
            block_hash = block.get('previousblockhash')
    except UnicodeDecodeError as e:
        sys.exit('Cannot read %s: %s' % (conf_path, e))
    except (OSError, http.client.HTTPException) as e:
        where = 'Cannot read config: ' if getattr(e, 'filename', None) else 'RPC connection failed: '
        sys.exit('%s%s' % (where, e))

    count = sum(total.values())
    found = sum(new.values())
    print('Blocks %d..%d (%d)' % (bottom, top, count))
    print('v%d dominance: %s (%d of %d)' % (VERSION, percent(found, count), found, count))
    for kind in ('PoW', 'PoS'):
        print('  %s: %s (%d of %d), %s of all blocks'
              % (kind, percent(new[kind], total[kind]), new[kind], total[kind],
                 percent(total[kind], count)))


if __name__ == '__main__':
    main()
