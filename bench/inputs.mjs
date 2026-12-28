// Makes the inputs of the benchmark. They are the same on every run and every computer.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const root = fileURLToPath(new URL('..', import.meta.url));
export const dir = root + 'target/bench/';

let seed = 1;
const rnd = n => (seed = (seed * 48271) % 2147483647) % n;
const pick = l => l[rnd(l.length)];

/** A firewall with `n` rules for single hosts and small networks, in the way that `iptables-save` prints it. */
function firewall(n) {
  seed = n;
  const l = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', '-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'];
  while (l.length < n + 5) {
    const net = (a, len) => `${a}.${rnd(256)}.${rnd(256)}.${len === 24 ? 0 : rnd(256)}/${len}`;
    const src = rnd(4) ? `-s ${net(10, pick([24, 32, 32]))} ` : '';
    const port = pick([22, 25, 53, 80, 123, 443, 3306, 5432, 6379, 8080, 8443, 9200]);
    l.push(`-A FORWARD ${src}-d ${net(172, pick([24, 32, 32]))} -p ${pick(['tcp', 'tcp', 'tcp', 'udp'])} --dport ${port} -j ${pick(['ACCEPT', 'ACCEPT', 'ACCEPT', 'DROP'])}`);
  }
  return l.join('\n') + '\nCOMMIT\n';
}

/** `n` routers in a ring with OSPF, each with a network and a host behind it, and an assertion for each host. */
function ring(n) {
  const l = [];
  for (let i = 0; i < n; i++) {
    const p = (i + n - 1) % n;
    l.push(`router r${i} next=10.200.${i}.1/30 prev=10.200.${p}.2/30 lan=10.${i}.0.1/24`, `host h${i} 10.${i}.0.9/24 gw 10.${i}.0.1`,
      `r${i} | ospf 0 next:10,prev:10,lan:1`, `   | forward deny tcp/23 any -> any`, `   | forward allow any -> any`);
  }
  for (let i = 0; i < n; i++) l.push(`assert h${i} -> h${(i + (n >> 1)) % n} tcp/443 reachable`, `assert h${i} -> h${(i + 1) % n} tcp/23 blocked`);
  return l.join('\n') + '\n';
}

/** `n` apps in one namespace; each may be reached only from the one before it. */
function cluster(n) {
  const l = [];
  for (let i = 1; i < n; i++) {
    l.push(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: app${i}, namespace: shop }
spec:
  podSelector: { matchLabels: { app: app${i} } }
  ingress:
  - from: [ { podSelector: { matchLabels: { app: app${i - 1} } } } ]
    ports: [ { port: ${8000 + i} } ]`);
  }
  return l.join('\n---\n') + '\n';
}

export function inputs() {
  mkdirSync(dir, { recursive: true });
  const files = {
    'office.net': readFileSync(root + 'examples/office.net', 'utf8'),
    'rules-100.v4': firewall(100),
    'rules-1000.v4': firewall(1000),
    'rules-5000.v4': firewall(5000),
    'ring-10.net': ring(10),
    'ring-50.net': ring(50),
    'cluster-50.yaml': cluster(50),
  };
  // One rule more, somewhere in the middle.
  const l = files['rules-1000.v4'].split('\n');
  l.splice(500, 0, '-A FORWARD -d 172.16.0.0/12 -p tcp --dport 3389 -j ACCEPT');
  files['rules-1000-new.v4'] = l.join('\n');
  for (const [f, t] of Object.entries(files)) writeFileSync(dir + f, t);
  return files;
}
