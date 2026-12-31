#!/bin/bash
#
# Check how the AF_XDP path follows the neighbor table of the kernel, over a veth pair.
# Needs Linux, root, a C compiler, iproute2 and tcpdump. Run it from the picoquic folder:
#
#   sudo scripts/af_xdp_neigh_test.sh
#
# announced  the peer gets a new MAC and announces it
# silent     the peer gets a new MAC and does not announce it, the kernel has to find out
# static     the entry is permanent and the peer does not answer ARP or ND

set -u
NS=picoquic_neigh
OLD=02:00:00:00:00:aa
NEW=02:00:00:00:00:bb
TMP=$(mktemp -d)
FAILED=0

cleanup() {
    ip link del pqneigh0 2>/dev/null
    ip netns del $NS 2>/dev/null
}
trap 'cleanup; rm -rf "$TMP"' EXIT

${CC:-cc} -O2 -Ipicoquic -o "$TMP/send" scripts/af_xdp_neigh_send.c picoquic/picoquic_af_xdp.c \
    picoquic/picoquic_neigh.c picoquic/picoquic_l3tx.c -lpthread || exit 1

setup() {
    cleanup
    ip netns add $NS
    ip link add pqneigh0 type veth peer name pqneigh1 netns $NS
    ip -n $NS link set pqneigh1 address $OLD
    ip addr add 10.99.0.1/24 dev pqneigh0
    ip -6 addr add fd99::1/64 dev pqneigh0 nodad
    ip -n $NS addr add 10.99.0.2/24 dev pqneigh1
    ip -n $NS -6 addr add fd99::2/64 dev pqneigh1 nodad
    ip link set pqneigh0 up
    ip -n $NS link set pqneigh1 up
    sleep 2
}

# Changes the MAC without taking the interface down, so the peer does not announce it by itself.
change_mac() {
    ip netns exec $NS sysctl -qw net.ipv4.conf.pqneigh1.arp_notify=0 net.ipv6.conf.pqneigh1.ndisc_notify=0
    ip -n $NS link set pqneigh1 address $NEW
}

# test_one name dest from seconds
test_one() {
    local name=$1 dest=$2 from=$3 seconds=$4
    local late state result=OK

    setup
    if [ "$name" = static ]; then
        ip -n $NS addr flush dev pqneigh1
        ip neigh replace "$dest" lladdr $OLD dev pqneigh0 nud permanent
    fi
    ip netns exec $NS tcpdump -i pqneigh1 -l -n -e udp dst port 4433 >"$TMP/dump" 2>/dev/null &
    local dump=$!
    "$TMP/send" pqneigh0 "$dest" "$from" "$seconds" >"$TMP/sent" || FAILED=1 &
    local send=$!
    sleep 3
    if [ "$name" != static ]; then
        change_mac
        if [ "$name" = announced ]; then
            ping -c 1 -W 1 "$dest" >/dev/null 2>&1 &
            ip netns exec $NS ping -c 2 "$from" >/dev/null 2>&1
        fi
    fi
    wait $send
    sleep 1
    kill $dump
    wait $dump 2>/dev/null

    # The frames of the last 2 seconds show where the traffic goes in the end.
    if [ "$name" = static ]; then
        late=$(tail -n 40 "$TMP/dump" | grep -c "> $OLD")
        state=$(ip neigh show "$dest" dev pqneigh0)
        echo "$state" | grep -q PERMANENT || result=FAILED
    else
        late=$(tail -n 40 "$TMP/dump" | grep -c "> $NEW")
        state=$(ip neigh show "$dest" dev pqneigh0)
    fi
    [ "$late" -ge 38 ] || result=FAILED
    [ $result = OK ] || FAILED=1
    echo "$name $dest: $result, $(cat "$TMP/sent"), last frames to the right MAC $late/40, entry: $state"
}

test_one announced 10.99.0.2 10.99.0.1 10
test_one announced fd99::2 fd99::1 10
test_one static 10.99.0.2 10.99.0.1 20
test_one static fd99::2 fd99::1 20
test_one silent 10.99.0.2 10.99.0.1 75
test_one silent fd99::2 fd99::1 75
exit $FAILED
