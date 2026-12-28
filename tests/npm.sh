#!/bin/bash
# Packs the npm package, installs it into an empty folder and runs it there. First: bash build.sh
set -e; cd "$(dirname "$0")/.."
root=$PWD; dir=target/npm-test; rm -rf "$dir"; mkdir -p "$dir"
(cd npm && npm pack --silent --pack-destination "../$dir" > /dev/null)
cd "$dir"; echo '{"private":true}' > package.json
npm install --silent --no-audit --no-fund ./netoracle-*.tgz
run() { npx --no-install netoracle "$@"; }
printf 'router fw wan=203.0.113.2/30 lan=10.0.1.1/24\ncloud inet 203.0.113.1/30\nhost web 10.0.1.10/24 gw 10.0.1.1\nfw | iptables rules.v4\nassert inet -> 203.0.113.2 tcp/22 blocked\n' > a.net
printf '*filter\n:INPUT DROP\n:FORWARD DROP\n:OUTPUT ACCEPT\nCOMMIT\n' > rules.v4
run eval --strict a.net | grep -q '"passed":1'
sed 's/INPUT DROP/INPUT ACCEPT/' rules.v4 > open.v4; sed 's/rules.v4/open.v4/' a.net > b.net
code=0; run diff --strict a.net b.net > d.json || code=$?
[ $code = 3 ]; grep -q '"ok":false' d.json
run trace --strict a.net --packet 'tcp 198.51.100.7 203.0.113.2 22' > t.json && exit 1; grep -q '"delivered":false' t.json
run render a.net -o a.svg; grep -q '<svg' a.svg
code=0; run eval gone.net 2> /dev/null || code=$?; [ $code = 2 ]
[ "$(run spec | tr -d '\r')" = "$(tr -d '\r' < "$root/crates/net-parse/src/spec.txt")" ]
echo "npm: the package works"
