#!/bin/sh
# run.sh CLIENT SERVER [OUTPUT]: the benchmark of docs/performance.md on two
# machines of a cloud, from this one.
#
# CLIENT and SERVER are what `ssh` reaches them by (an alias of
# ~/.ssh/config, or user@host). Both run Ubuntu 24.04 or newer, and the
# user has sudo. The client must reach the server on the ports 5696 and
# 9998, which Cosmian KMS and then the instant server of kmipkit-bench use
# in turn; nothing else needs to.
#
# What it does:
#   1. Copies the commit checked out here (git archive HEAD) to both,
#      unless a machine already has it built.
#   2. Installs what building needs (and Docker on the server), and Rust
#      with rustup if `cargo` is not there.
#   3. Builds kmipkit-bench in release on both.
#   4. Runs on the client `codec` and `local`, which need no server.
#   5. Starts Cosmian KMS 5.30.0 on the server (verifications/servers/cosmian),
#      published to the network, and runs `run` against it (with its
#      profile); then stops it.
#   6. Starts the instant server (`kmipkit-bench serve`) on the same ports,
#      and runs `run` against it; then stops it.
#   7. Brings the four reports to OUTPUT (default: bench-results/<date>).
#
# SERVER_ADDRESS: the server's address as the client reaches it (default:
# the first address `hostname -I` gives on the server, its private one on
# EC2). BENCH_SECONDS, BENCH_WARMUP: the window of each scenario (default 5
# and 1). Nothing is left running; the machines are not stopped.
set -eu

client=${1:?usage: run.sh CLIENT SERVER [OUTPUT]}
server=${2:?usage: run.sh CLIENT SERVER [OUTPUT]}
output=${3:-bench-results/$(date -u +%Y-%m-%d-%H%M)}
seconds=${BENCH_SECONDS:-5}
warmup=${BENCH_WARMUP:-1}
top=$(git rev-parse --show-toplevel)
commit=$(git -C "$top" rev-parse --short HEAD)
mkdir -p "$output"

say() { printf 'run.sh: %s\n' "$*" >&2; }

# What both machines need, and the sources of this commit.
prepare() {
    host=$1
    extra=$2
    if ssh "$host" "[ \"\$(cat ~/kmipkit/.commit 2>/dev/null)\" = $commit ] &&
        [ -x ~/kmipkit/target/release/kmipkit-bench ]"; then
        say "$host: $commit is already built"
        return
    fi
    say "$host: packages, Rust and the sources of $commit"
    ssh "$host" "sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq &&
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential pkg-config libssl-dev curl $extra >/dev/null &&
        { command -v cargo >/dev/null || [ -x ~/.cargo/bin/cargo ] ||
          curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null; } &&
        sudo rm -rf ~/kmipkit && mkdir -p ~/kmipkit"
    git -C "$top" archive --format=tar HEAD | ssh "$host" "tar -x -C ~/kmipkit"
    say "$host: building kmipkit-bench"
    ssh "$host" "cd ~/kmipkit && ~/.cargo/bin/cargo build -q --release -p kmipkit-bench &&
        echo $commit >.commit"
}

# The EC2 instance type, if the machine is one (IMDSv2), for the reports.
instance() {
    ssh "$1" 'token=$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token \
        -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null) &&
        curl -s -m 2 -H "X-aws-ec2-metadata-token: $token" \
        http://169.254.169.254/latest/meta-data/instance-type 2>/dev/null' || true
}

prepare "$server" docker.io
prepare "$client" ""
address=${SERVER_ADDRESS:-$(ssh "$server" "hostname -I | cut -d' ' -f1")}
server_type=$(instance "$server")
client_type=$(instance "$client")
where="server ${server_type:-machine} at $address, client ${client_type:-machine}"

bench="cd ~/kmipkit && target/release/kmipkit-bench"
window="--seconds $seconds --warmup $warmup"
ssh "$server" "sudo docker rm -f cosmian-kms >/dev/null 2>&1; pkill -x kmipkit-bench; true"
say "$client: without a network"
ssh "$client" "$bench codec $window --output codec.md"
say "$client: the instant server on the same machine"
ssh "$client" "$bench local $window --output local.md"

# Copies the certificates of a server, from its directory on the server to
# certs/NAME on the client.
certificates() {
    ssh "$client" "mkdir -p ~/kmipkit/certs/$2"
    for file in $3; do
        ssh "$server" "cat ~/kmipkit/$1/$file" | ssh "$client" "cat >~/kmipkit/certs/$2/$file"
    done
}

say "$server: starting Cosmian KMS"
ssh "$server" "set -e; cd ~/kmipkit
    sudo env KMIPKIT_COSMIAN_BIND=0.0.0.0 sh verifications/servers/cosmian/start.sh ~/kmipkit/cosmian-certs
    sudo chmod -R a+rX ~/kmipkit/cosmian-certs"
certificates cosmian-certs cosmian "ca.crt client.crt client.key"
say "$client: Cosmian KMS 5.30.0 on the other machine"
ssh "$client" "$bench run $window --host $address --server-name localhost \
    --wires ttlv-tls,ttlv-https,json-https --profile 'Cosmian KMS 5.30.0' \
    --ca certs/cosmian/ca.crt --cert certs/cosmian/client.crt --key certs/cosmian/client.key \
    --name 'Cosmian KMS 5.30.0 in Docker, $where' --output cosmian.md"
ssh "$server" "sudo docker rm -f cosmian-kms >/dev/null"

say "$server: starting the instant server"
ssh "$server" "cd ~/kmipkit
    nohup target/release/kmipkit-bench serve ~/kmipkit/instant-certs \
        --tls-port 5696 --https-port 9998 >~/kmipkit/serve.log 2>&1 </dev/null &
    sleep 2; head -1 ~/kmipkit/serve.log"
certificates instant-certs instant "ca.pem client.pem client.key"
say "$client: the instant server on the other machine"
ssh "$client" "$bench run $window --host $address \
    --server-name localhost --ca certs/instant/ca.pem \
    --cert certs/instant/client.pem --key certs/instant/client.key \
    --name 'the instant server of kmipkit-bench, $where' --output instant.md"
ssh "$server" "pkill -x kmipkit-bench || true"

for report in codec local instant cosmian; do
    ssh "$client" "cat ~/kmipkit/$report.md" >"$output/$report.md"
done
say "the reports of $commit are in $output"
