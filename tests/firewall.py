#!/usr/bin/env python3
"""Sends real packets through a running Linux firewall and compares each with what netoracle says.

  sudo python3 tests/firewall.py target/release/netoracle [--rounds 60] [--seed 1] [--kinds nft,iptables,ip6tables,legacy]

Makes two network namespaces: `no-fw` with three interfaces, random rules and routes, and `no-out` for everything around it.
What gets through is seen on the wire, or by a counter behind the last input chain. netoracle reads the rules as the
kernel prints them (`iptables-save`, `nft list table`). Needs Linux, root, iproute2, iptables, nftables and conntrack.
With --dry it only makes the rules and asks netoracle, which works anywhere.
"""
import argparse, ctypes, ipaddress, json, os, random, socket, struct, subprocess, sys, tempfile, time

FW, OUT = 'no-fw', 'no-out'
IFS = {'wan': ('203.0.113.2/24', '2001:db8::2/64'), 'lan': ('10.0.1.1/24', '2001:db8:1::1/64'), 'srv': ('10.0.2.1/24', '2001:db8:2::1/64')}
HOSTS = {'web': ('srv', '10.0.2.10', '2001:db8:2::10'), 'db': ('srv', '10.0.2.20', '2001:db8:2::20'), 'pc': ('lan', '10.0.1.50', '2001:db8:1::50')}
FAR = [['198.51.100.7', '198.51.100.200', '8.8.8.8', '192.0.2.33'], ['2001:db8:f::7', '2001:db8:f::200', '2606:4700::1111', '2001:db8:e::33']]
NEAR = [[('lan', '10.0.1.50'), ('lan', '10.0.1.77'), ('srv', '10.0.2.10'), ('srv', '10.0.2.20'), ('srv', '10.0.2.99')],
        [('lan', '2001:db8:1::50'), ('lan', '2001:db8:1::77'), ('srv', '2001:db8:2::10'), ('srv', '2001:db8:2::20'), ('srv', '2001:db8:2::99')]]
NETS = [['10.0.1.0/24', '10.0.2.0/24', '10.0.0.0/8', '10.0.1.48/29', '10.0.2.10/32', '10.0.2.20/32', '198.51.100.0/24', '198.51.100.7/32', '203.0.113.2/32', '8.0.0.0/7'],
        ['2001:db8:1::/64', '2001:db8:2::/64', '2001:db8::/32', '2001:db8:2::10/128', '2001:db8:2::20/128', '2001:db8:f::/64', '2001:db8:f::7/128', '2001:db8::2/128', '2606:4700::/32']]
PORTS = [22, 53, 80, 443, 5432, 8443]
MARK = b'netorcl!'
TOPOLOGY = f"""cloud inet eth0=203.0.113.1/24,2001:db8::1/64
router fw {' '.join(f'{n}={a},{b}' for n, (a, b) in IFS.items())}
{chr(10).join(f'host {n} {a}/24 gw {IFS[i][0][:-3]}' + chr(10) + f'host {n}6 {b}/64 gw {IFS[i][1][:-3]}' for n, (i, a, b) in HOSTS.items())}
inet | route 10.0.0.0/16 via 203.0.113.2
     | route 2001:db8::/33 via 2001:db8::2
fw | route default via 203.0.113.1
   | route ::/0 via 2001:db8::1
"""


# ---- Random rules ----

class Iptables:
    def __init__(self, r, v6):
        self.r, self.v6 = r, v6

    def conds(self, chain):
        r, v = self.r, self.v6
        o, no = [], lambda: r.choice(['', '', '', '! '])
        if r.random() < .4: o.append(f'{no()}-s {r.choice(NETS[v])}')
        if r.random() < .4: o.append(f'{no()}-d {r.choice(NETS[v])}')
        if chain != 'POSTROUTING' and r.random() < .2: o.append(f'{no()}-i {r.choice(list(IFS))}')
        if chain in ('FORWARD', 'POSTROUTING') and r.random() < .2: o.append(f'{no()}-o {r.choice(list(IFS))}')
        p = r.choice(['', 'tcp', 'tcp', 'udp', 'icmp'])
        if p == 'icmp':
            o.append('-p ipv6-icmp -m icmp6 --icmpv6-type 128' if v else '-p icmp -m icmp --icmp-type ' + r.choice(['8', '0', '3']))
        elif p:
            a, b = sorted(r.sample(PORTS, 2))
            o.append(f'-p {p}' + r.choice([
                '', f' -m {p} {no()}--dport {a}', f' -m {p} {no()}--dport {a}:{b}', f' -m {p} --sport 1024:40000',
                f' -m multiport {no()}--dports {a},{b}', f' -m multiport --dports {a}:{b},8443']))
            if p == 'tcp' and r.random() < .15: o.append(r.choice(['-m tcp --tcp-flags FIN,SYN,RST,ACK SYN', '-m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN']))
        if r.random() < .25:
            o.append(f'-m conntrack {no()}--ctstate ' + r.choice(['NEW', 'RELATED,ESTABLISHED', 'ESTABLISHED', 'NEW,ESTABLISHED', 'INVALID', 'DNAT']))
        if not v and r.random() < .1: o.append(f'-m iprange {no()}--src-range 10.0.1.40-10.0.1.80')
        if r.random() < .1 and chain != 'POSTROUTING': o.append(f'-m addrtype {no()}--dst-type LOCAL')
        return o

    def rules(self, chain, targets, most):
        out = []
        for _ in range(self.r.randint(0, most)):
            t = self.r.choice(targets)
            out.append(' '.join(['-A', chain, *self.conds(chain), t]))
        return out

    def text(self):
        r, v = self.r, self.v6
        l = ['*filter']
        l += [f':{c} {r.choice(["ACCEPT", "DROP"])} [0:0]' for c in ('INPUT', 'FORWARD')] + [':OUTPUT ACCEPT [0:0]', ':one - [0:0]', ':two - [0:0]']
        end = ['-j ACCEPT', '-j ACCEPT', '-j DROP', '-j REJECT']
        for c in ('INPUT', 'FORWARD'): l += self.rules(c, end + ['-j one', '-j two', '-g one', '-j LOG'], 9)
        # Conditions on interfaces are not allowed for a chain that both use, so these say nothing about them.
        for c, more in (('one', ['-j two', '-g two', '-j RETURN']), ('two', ['-j RETURN'])):
            l += [x for x in self.rules(c, end + more, 5)]
        l.append('COMMIT')
        if r.random() < .6:
            ports = r.choice(['', ':8443', ':80'])
            to = lambda h: HOSTS[h][1 + v] if not ports else f'[{HOSTS[h][2]}]{ports}' if v else HOSTS[h][1] + ports
            l += ['*nat', ':PREROUTING ACCEPT [0:0]', ':INPUT ACCEPT [0:0]', ':OUTPUT ACCEPT [0:0]', ':POSTROUTING ACCEPT [0:0]']
            for _ in range(r.randint(1, 3)):
                p, own = r.choice(['tcp', 'udp']), ['203.0.113.2/32', '2001:db8::2/128'][v]
                l.append(f'-A PREROUTING {r.choice(["", f"-d {own}", "-i wan"])} -p {p} -m {p} --dport {r.choice(PORTS)} '
                         + r.choice([f'-j DNAT --to-destination {to(r.choice(list(HOSTS)))}', '-j REDIRECT --to-ports 22', '-j ACCEPT']))
            if r.random() < .7:
                l.append(f'-A POSTROUTING {r.choice(["", "-s " + NETS[v][0], "! -d " + NETS[v][1]])} -o wan ' + r.choice(['-j MASQUERADE', f'-j SNAT --to-source {["203.0.113.2", "2001:db8::2"][v]}']))
            l.append('COMMIT')
        if r.random() < .3:
            l += ['*raw', ':PREROUTING ACCEPT [0:0]', ':OUTPUT ACCEPT [0:0]', *[f'-A PREROUTING -s {r.choice(NETS[v])} -p udp -j DROP'], 'COMMIT']
        if r.random() < .3:
            l += ['*mangle', *[f':{c} ACCEPT [0:0]' for c in ('PREROUTING', 'INPUT', 'FORWARD', 'OUTPUT', 'POSTROUTING')],
                  f'-A FORWARD -d {r.choice(NETS[v])} -p tcp -m tcp --dport {r.choice(PORTS)} -j DROP', 'COMMIT']
        # A chain that is reached from INPUT cannot ask for the outgoing interface.
        return '\n'.join(l) + '\n'


def nft(r):
    def rule(chain, targets):
        # One rule is about one family: Linux does not take a rule that says both.
        o, v = [], r.randint(0, 1)
        ip, no = ['ip', 'ip6'][v], lambda: r.choice(['', '', '!= '])
        if r.random() < .4: o.append(f'{ip} saddr {no()}{r.choice(NETS[v])}')
        elif not v and r.random() < .3: o.append(f'ip saddr {no()}@inside')
        if r.random() < .3: o.append(f'{ip} daddr {no()}{{ {", ".join(r.sample(NETS[v][3:6], 2))} }}' if r.random() < .3 else f'{ip} daddr {no()}{r.choice(NETS[v])}')
        if r.random() < .2: o.append(f'iifname {no()}"{r.choice(list(IFS))}"')
        if chain == 'forward' and r.random() < .2: o.append(f'oifname {r.choice(list(IFS))}')
        a, b = sorted(r.sample(PORTS, 2))
        o.append(r.choice(['', '', f'tcp dport {no()}{a}', f'udp dport {a}-{b}', f'tcp dport {{ {a}, {b} }}', f'udp dport @open', f'meta l4proto {{ tcp, udp }} th dport {a}',
                           f'meta l4proto {r.choice(["tcp", "udp"])}', ['icmp', 'icmpv6'][v] + ' type echo-request', 'udp sport 1024-40000', 'ip6 nexthdr tcp' if v else 'ip protocol tcp', 'meta l4proto != tcp']))
        if r.random() < .2: o.append('ct state ' + r.choice(['new', 'established,related', 'invalid', '{ established, new }']))
        if r.random() < .1: o.append('fib daddr type local')
        t = r.choice(targets)
        if t == 'reject' and r.random() < .5:
            t += r.choice([f' with {["icmp", "icmpv6"][v]} type port-unreachable', ' with icmpx type port-unreachable', ' with tcp reset'])
        if t == 'vmap': return f'tcp dport vmap {{ {a} : accept, {b} : drop }}'
        return ' '.join(x for x in o + [r.choice(['', '', 'counter']), t] if x)

    def body(chain, targets, most):
        return [rule(chain, targets) for _ in range(r.randint(0, most))]
    end = ['accept', 'accept', 'drop', 'reject']
    l = ['table inet t {', 'set inside { type ipv4_addr; flags interval; elements = { 10.0.1.0/25, 10.0.2.16-10.0.2.31 }; }', 'set open { type inet_service; elements = { 53, 443 }; }',
         'chain two {', *body('two', end + ['return'], 4), '}', 'chain one {', *body('one', end + ['jump two', 'goto two', 'return'], 4), '}']
    for c in ('input', 'forward'):
        l += [f'chain {c} {{ type filter hook {c} priority {r.choice(["filter", "0", "-5"])}; policy {r.choice(["accept", "drop"])};', *body(c, end + ['vmap', 'jump one', 'goto one', 'jump two', 'continue'], 9), '}']
    if r.random() < .4:
        l += ['chain late { type filter hook forward priority filter + 10; policy accept;', *body('forward', ['drop', 'accept'], 3), '}']
    if r.random() < .5:
        port = r.choice(['', ':8443'])
        l += ['chain pre { type nat hook prerouting priority dstnat; policy accept;',
              f'ip daddr 203.0.113.2 tcp dport {r.choice(PORTS)} dnat ip to 10.0.2.10{port}', f'iifname "wan" udp dport {r.choice(PORTS)} dnat ip6 to {"[2001:db8:2::20]:80" if port else "2001:db8:2::20"}', '}',
              'chain post { type nat hook postrouting priority srcnat; policy accept;', 'oifname "wan" ip saddr 10.0.0.0/8 masquerade', '}']
    return '\n'.join(l + ['}']) + '\n'


# ---- Packets ----

def checksum(b):
    b += b'\0' * (len(b) % 2)
    s = sum(struct.unpack(f'!{len(b) // 2}H', b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def packets(r, v6, n):
    """(interface it comes in by, protocol, source, destination, source port, destination port)"""
    own = [IFS[i][v6].split('/')[0] for i in IFS]
    out, talked = set(), set()
    while len(out) < n:
        far = r.random() < .5
        i, src = ('wan', r.choice(FAR[v6])) if far else r.choice(NEAR[v6])
        dst = r.choice(own + [a for _, a in NEAR[v6]] * 2 + ([] if far else FAR[v6]))
        # Two addresses of one subnet talk without the firewall.
        if any(j == i and a == dst for j, a in NEAR[v6]): continue
        p = r.choice(['tcp', 'tcp', 'udp', 'udp', 'icmp6' if v6 else 'icmp', '253'])
        if p == '253':
            # Without ports Linux takes a packet for the answer to an earlier one between the same two, also behind a translation.
            pair = {src, dst} & set(FAR[v6]) or {frozenset((src, dst))}
            if pair & talked: continue
            talked |= pair
        if p in ('tcp', 'udp'): out.add((i, p, src, dst, r.randint(1024, 65535), r.choice(PORTS + [1, 9999])))
        else: out.add((i, p, src, dst, 0, [8, 128][v6] if p != '253' else 0))
    return sorted(out)


def build(p, k):
    """The bytes from the IP header on. Packet number `k` can be told by its length and by its content."""
    _, proto, src, dst, sp, dp = p
    v6 = ':' in src
    a, b = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    # The headers differ in length; the filling makes up for it.
    data = MARK + struct.pack('!H', k) + b'\0' * (k + {'tcp': 0, '253': 20}.get(proto, 12))
    num = {'tcp': 6, 'udp': 17, 'icmp': 1, 'icmp6': 58, '253': 253}[proto]
    head = {'tcp': struct.pack('!HHIIBBHHH', sp, dp, 1000 + k, 0, 0x50, 2, 64240, 0, 0), 'udp': struct.pack('!HHHH', sp, dp, 8 + len(data), 0),
            '253': b''}.get(proto, struct.pack('!BBHHH', dp & 255, 0, 0, 7, k))
    body = head + data
    if proto != '253':
        pseudo = b'' if proto == 'icmp' else a + b + (struct.pack('!II', len(body), num) if v6 else struct.pack('!BBH', 0, num, len(body)))
        at = {'tcp': 16, 'udp': 6}.get(proto, 2)
        body = body[:at] + struct.pack('!H', checksum(pseudo + body) or 0xffff) + body[at + 2:]
    if v6: return struct.pack('!IHBB', 6 << 28, len(body), num, 64) + a + b + body
    h = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(body), k + 1, 0, 64, num, 0) + a + b
    return h[:10] + struct.pack('!H', checksum(h)) + h[12:] + body


def seen(f):
    """What a frame says: number, source, destination, destination port. Errors that quote a packet are not that packet."""
    kind, b = struct.unpack('!H', f[12:14])[0], f[14:]
    if kind == 0x0800: num, a, d, body = b[9], b[12:16], b[16:20], b[(b[0] & 15) * 4:]
    elif kind == 0x86dd: num, a, d, body = b[6], b[8:24], b[24:40], b[40:]
    else: return None
    skip = {6: 20, 17: 8, 1: 8, 58: 8, 253: 0}.get(num)
    if skip is None or body[skip:skip + 8] != MARK or (num == 1 and body[0] != 8) or (num == 58 and body[0] != 128): return None
    port = struct.unpack('!H', body[2:4])[0] if num in (6, 17) else 0
    return struct.unpack('!H', body[skip + 8:skip + 10])[0], str(ipaddress.ip_address(a)), str(ipaddress.ip_address(d)), port


# ---- The kernel ----

def sh(*a, text=None, ns=None):
    a = (['ip', 'netns', 'exec', ns] if ns else []) + list(a)
    r = subprocess.run(a, input=text, capture_output=True, text=True)
    if r.returncode: raise RuntimeError(f'{" ".join(a)}: {r.stderr.strip()}\n{text or ""}')
    return r.stdout


def setns(name):
    fd = os.open(name, os.O_RDONLY)
    if ctypes.CDLL(None, use_errno=True).setns(fd, 0): raise OSError(ctypes.get_errno(), 'setns')
    os.close(fd)


class Kernel:
    def __init__(self):
        self.close()
        for n in (FW, OUT):
            sh('ip', 'netns', 'add', n)
            for k in ('all', 'default'):
                for s in ('accept_dad=0', 'accept_ra=0', 'autoconf=0'): sh('sysctl', '-qw', f'net.ipv6.conf.{k}.{s}', ns=n)
        for s in ('ipv4.ip_forward=1', 'ipv4.conf.all.rp_filter=0', 'ipv4.conf.default.rp_filter=0', 'ipv4.conf.all.send_redirects=0', 'ipv4.conf.default.send_redirects=0', 'ipv6.conf.all.forwarding=1'):
            sh('sysctl', '-qw', 'net.' + s, ns=FW)
        self.mac, self.sock = {}, {}
        for i, addrs in IFS.items():
            sh('ip', 'link', 'add', i, 'netns', FW, 'type', 'veth', 'peer', 'name', i, 'netns', OUT)
            for a in addrs: sh('ip', 'addr', 'add', a, 'dev', i, *(['nodad'] if ':' in a else []), ns=FW)
            for n in (OUT, FW): sh('ip', 'link', 'set', i, 'up', ns=n)
            sh('sysctl', '-qw', f'net.ipv4.conf.{i}.rp_filter=0', ns=FW)
            self.mac[i] = tuple(json.loads(sh('ip', '-j', 'link', 'show', i, ns=n))[0]['address'] for n in (FW, OUT))
        near = [('wan', '203.0.113.1'), ('wan', '2001:db8::1'), *NEAR[0], *NEAR[1]]
        for i, a in near: sh('ip', 'neigh', 'replace', a, 'lladdr', self.mac[i][1], 'dev', i, 'nud', 'permanent', ns=FW)
        sh('ip', 'route', 'add', 'default', 'via', '203.0.113.1', ns=FW)
        sh('ip', '-6', 'route', 'add', 'default', 'via', '2001:db8::1', ns=FW)
        home = os.open('/proc/self/ns/net', os.O_RDONLY)
        setns(f'/run/netns/{OUT}')
        for i in IFS:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            s.bind((i, 3))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
            s.setblocking(False)
            self.sock[i] = s
        ctypes.CDLL(None).setns(home, 0)

    def close(self):
        for n in (FW, OUT): subprocess.run(['ip', 'netns', 'del', n], capture_output=True)

    def load(self, kind, text):
        """Replaces all rules, and gives them back as the kernel prints them."""
        sh('nft', 'flush', 'ruleset', ns=FW)
        out = None
        if kind == 'nft':
            sh('nft', '-f', '-', text=text, ns=FW)
            out = sh('nft', 'list', 'table', 'inet', 't', ns=FW)
        else:
            tool = {'iptables': 'iptables-nft', 'ip6tables': 'ip6tables-nft', 'legacy': 'iptables-legacy'}[kind]
            sh(tool + '-restore', text=text, ns=FW)
            out = sh(tool + '-save', ns=FW)
        # Behind every other chain: what comes here is accepted. Each packet of a round has its own length.
        watch = 'table inet watch {\n' + ''.join(f'set s{n} {{ typeof {ip} length; flags dynamic; size 65535; }}\n' for n, ip in ((4, 'ip'), (6, 'ip6')))
        sh('nft', '-f', '-', text=watch + 'chain c { type filter hook input priority 1000; policy accept; icmpv6 type != echo-request accept\n add @s4 { ip length }\n add @s6 { ip6 length }\n }\n}\n', ns=FW)
        sh('conntrack', '-F', ns=FW)
        return out

    def send(self, l):
        """For each packet where it came out: ('fw',), (interface, source, destination, port), or None."""
        for s in self.sock.values():
            while self.read(s): pass
        raw = [build(p, k) for k, p in enumerate(l)]
        for p, b in zip(l, raw):
            fw, out = (bytes.fromhex(m.replace(':', '')) for m in self.mac[p[0]])
            self.sock[p[0]].send(fw + out + (b'\x86\xdd' if ':' in p[2] else b'\x08\x00') + b)
        got, quiet = [None] * len(l), time.time() + .15
        while time.time() < quiet:
            for i, s in self.sock.items():
                while f := self.read(s):
                    # What this side has sent is seen too.
                    x = seen(f[0]) if f[1][2] != socket.PACKET_OUTGOING else None
                    if x:
                        got[x[0]] = (i, *x[1:])
                        quiet = time.time() + .15
            time.sleep(.005)
        lengths = {}
        for n in (4, 6):
            j = json.loads(sh('nft', '-j', 'list', 'set', 'inet', 'watch', f's{n}', ns=FW))
            e = next(x['set'] for x in j['nftables'] if 'set' in x).get('elem', [])
            lengths[n] = {x['elem']['val'] if isinstance(x, dict) else x for x in e}
        for k, b in enumerate(raw):
            v6 = b[0] >> 4 == 6
            if (len(b) - 40 if v6 else len(b)) in lengths[6 if v6 else 4]: got[k] = ('fw',) if got[k] is None else ('both', got[k])
        return got

    @staticmethod
    def read(s):
        try: return s.recvfrom(4096)
        except BlockingIOError: return None


# ---- The comparison ----

def ask(exe, dir, kind, rules, l):
    name = 'rules.nft' if kind == 'nft' else 'rules.v4'
    for f, t in ((name, rules), ('packets', '\n'.join(f'{p} {s} {d} {dp} {sp}' for _, p, s, d, sp, dp in l)), ('net.net', TOPOLOGY + f'   | {"nft" if kind == "nft" else "iptables"} {name}\n')):
        with open(os.path.join(dir, f), 'w', newline='\n') as o: o.write(t)
    r = subprocess.run([exe, 'trace', '--json', os.path.join(dir, 'net.net'), '--packet', '@' + os.path.join(dir, 'packets')], capture_output=True, text=True)
    if r.returncode: raise RuntimeError(f'netoracle cannot read this: {r.stderr}\n{rules}')
    return json.loads(r.stdout)


def says(t):
    """All places where the packet can end, as `Kernel.send` gives them; a field is None when netoracle does not say it."""
    out = []
    for e in t['ends']:
        if not e['delivered']: out.append(None)
        elif e['result'] == 'accepted by fw': out.append(('fw',))
        else:
            fw = [h for h in e['hops'] if h['node'] == 'fw'][-1]
            last = e['hops'][-1]
            if last is fw: out.append((fw['out'], None, None, None))
            else:
                a, d = (x.rsplit(' ', 1)[-1] for x in last['packet'].split(' -> '))
                def cut(x):
                    if x.startswith('['): x, _, q = x[1:].partition(']:'); return x.rstrip(']'), q
                    if x.count(':') == 1: return tuple(x.split(':'))
                    return x, ''
                (a, _), (d, q) = cut(a), cut(d)
                out.append((fw['out'], str(ipaddress.ip_address(a)), str(ipaddress.ip_address(d)), int(q or 0)))
    return out


def fits(real, said):
    if real is None or said is None: return real is said
    return len(real) == len(said) and all(b is None or a == b for a, b in zip(real, said))


def main():
    a = argparse.ArgumentParser()
    a.add_argument('exe'); a.add_argument('--rounds', type=int, default=60); a.add_argument('--seed', type=int, default=1)
    a.add_argument('--kinds', default='nft,iptables,ip6tables,legacy'); a.add_argument('--dry', action='store_true')
    a = a.parse_args()
    exe, kernel = os.path.abspath(a.exe), None if a.dry else Kernel()
    bad = total = shown = 0
    try:
        with tempfile.TemporaryDirectory() as dir:
            for kind in a.kinds.split(','):
                r = random.Random(f'{kind} {a.seed}')
                count = {'through': 0, 'to the firewall': 0, 'stopped': 0, 'translated': 0}
                skipped = 0
                for n in range(a.rounds):
                    v6 = kind == 'ip6tables' or (kind == 'nft' and n % 2)
                    text = nft(r) if kind == 'nft' else Iptables(r, int(v6)).text()
                    l = packets(r, int(v6), 120)
                    if kernel:
                        try: rules = kernel.load(kind, text)
                        except RuntimeError as e:
                            # Some combinations are not allowed, such as an interface in a chain that cannot know it.
                            skipped += 1
                            if skipped > a.rounds / 2: raise
                            last = e
                            continue
                        real = kernel.send(l)
                    else: rules, real = text, [None] * len(l)
                    said = [says(t) for t in ask(exe, dir, kind, rules, l)]
                    before = bad
                    for p, x, y in zip(l, real, said):
                        total += 1
                        count['stopped' if x is None else 'to the firewall' if x == ('fw',) else 'through'] += 1
                        count['translated'] += x is not None and len(x) == 4 and (x[1], x[2]) != (p[2], p[3])
                        if kernel and not any(fits(x, s) for s in y):
                            bad += 1
                            if bad == before + 1 and shown < 12: shown += 1; print(f'\n{kind}, round {n}: {p}\n  Linux:     {x}\n  netoracle: {y}\n{rules}')
                print(f'{kind}: {a.rounds - skipped} sets of rules, {count}' + (f', {skipped} not taken by the kernel: {str(last).splitlines()[0]}' if skipped else ''))
                if kernel and min(count.values()) == 0: sys.exit('some kind of result never came up, so this proves nothing')
    finally:
        if kernel: kernel.close()
    print(f'{total} packets, {bad} differences' if kernel else f'{total} packets asked')
    sys.exit(1 if bad else 0)


main()
