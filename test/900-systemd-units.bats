#!/usr/bin/env bats   -*- bats -*-
#
# Tests for the systemd units shipped in contrib/systemd/system.
# They run the real unit file against a stand-in for the service it hooks into,
# with the netavark command replaced by a logger, using the system manager when
# root and the user manager otherwise.
#

load helpers

function setup() {
    if [[ $(id -u) -eq 0 ]]; then
        [[ -d /run/systemd/system ]] || skip "systemd is not running"
        SYSTEMCTL=(systemctl)
        UNIT_DIR=/run/systemd/system
    else
        systemctl --user show-environment &>/dev/null || skip "no systemd user manager"
        SYSTEMCTL=(systemctl --user)
        UNIT_DIR=$XDG_RUNTIME_DIR/systemd/user
    fi

    UNIT_TMPDIR=$(mktemp -d --tmpdir=${BATS_TMPDIR:-/tmp} netavark_bats.XXXXXX)
    UNIT_LOG=$UNIT_TMPDIR/log
    : >"$UNIT_LOG"
    UNIT_SUFFIX=$(random_string 8)
    UNITS=()
    mkdir -p "$UNIT_DIR"
}

function teardown() {
    for unit in "${UNITS[@]}"; do
        "${SYSTEMCTL[@]}" disable --runtime "$unit" &>/dev/null || true
        "${SYSTEMCTL[@]}" stop "$unit" &>/dev/null || true
        rm -f "$UNIT_DIR/$unit"
    done
    "${SYSTEMCTL[@]}" daemon-reload
    rm -rf "$UNIT_TMPDIR"
}

# Find a unit from contrib/systemd/system: the source next to the tests, or the
# installed one when the tests run from the package.
function find_unit() {
    local name=$1
    local src=$TESTSDIR/../contrib/systemd/system/$name.in
    if [[ -f "$src" ]]; then
        echo "$src"
    elif [[ -f /usr/lib/systemd/system/$name ]]; then
        echo "/usr/lib/systemd/system/$name"
    else
        skip "cannot find $name"
    fi
}

# Run a command on the stand-in unit, wait (bounded) until the jobs it queued
# for the test units are done and return what the units logged.
# systemctl only waits for the job on the stand-in itself, not for the ones
# propagated to the unit under test. We wait for an empty job list rather than
# for is-active: the unit is active both before and after a propagated reload,
# so is-active cannot tell whether that reload has run yet.
function run_on_standin() {
    : >"$UNIT_LOG"
    "${SYSTEMCTL[@]}" "$1" "$STANDIN"
    local i
    for i in {1..50}; do
        [[ -z "$("${SYSTEMCTL[@]}" list-jobs --no-legend "${UNITS[@]}")" ]] && break
        sleep 0.1
    done
    [[ -z "$("${SYSTEMCTL[@]}" list-jobs --no-legend "${UNITS[@]}")" ]] || die "systemd jobs did not finish"
    run cat "$UNIT_LOG"
}

# Scenario: nftables.service is reloaded or restarted after netavark-nftables-reload.service ran at boot.
# Guarantees: netavark firewall-reload runs again after each of them (nftables flushes the ruleset
# on both), after the nftables unit itself, and the unit is stopped together with nftables.
@test "netavark-nftables-reload.service reruns firewall-reload on nftables reload and restart" {
    local unit_file
    unit_file=$(find_unit netavark-nftables-reload.service)

    STANDIN=nv-test-nftables-$UNIT_SUFFIX.service
    local unit=nv-test-nftables-reload-$UNIT_SUFFIX.service
    UNITS=("$unit" "$STANDIN")

    cat >"$UNIT_DIR/$STANDIN" <<EOF
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'echo nftables-start >>$UNIT_LOG'
ExecReload=/bin/sh -c 'echo nftables-reload >>$UNIT_LOG'
EOF
    sed -e "s/nftables\.service/$STANDIN/g" \
        -e "s|^\(Exec[A-Za-z]*\)=.* firewall-reload\$|\1=/bin/sh -c 'echo firewall-reload >>$UNIT_LOG'|" \
        "$unit_file" >"$UNIT_DIR/$unit"
    "${SYSTEMCTL[@]}" daemon-reload
    "${SYSTEMCTL[@]}" enable --runtime "$unit"

    run_on_standin start
    assert "${lines[*]}" == "nftables-start firewall-reload" "firewall-reload runs after nftables starts"

    run_on_standin reload
    assert "${lines[*]}" == "nftables-reload firewall-reload" "firewall-reload runs after nftables reloads"

    run_on_standin restart
    assert "${lines[*]}" == "nftables-start firewall-reload" "firewall-reload runs after nftables restarts"

    run_on_standin stop
    run "${SYSTEMCTL[@]}" is-active "$unit"
    assert "$output" == "inactive" "unit is stopped together with nftables"
}
