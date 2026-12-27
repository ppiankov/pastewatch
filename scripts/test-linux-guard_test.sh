#!/bin/bash
set -eu

# // WO-805@v2: isolate every command lookup before invoking make.
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
trap 'echo "Fixture failed at line $LINENO: ${output-}" >&2' ERR
# // WO-805@v2: resolve docker to the stand-in before any system executable.
export PATH="$fixture:/usr/bin:/bin" fixture
# // WO-805@v2: isolate the daemon endpoint even if the host guard regresses.
unset DOCKER_CONTEXT
# // WO-805@v2: point any fallback Docker client at a nonexistent socket.
export DOCKER_HOST="unix://$fixture/absent.sock"
unset MAKEFLAGS MFLAGS MAKEFILES GNUMAKEFLAGS
# // WO-805@v2: an exported limit or image must not change what the cases prove; this guards every push.
unset TEST_LINUX_TIMEOUT SWIFT_LINUX_IMAGE

# // WO-805@v2: exercise both native mappings with a predictable core count.
cat >"$fixture/uname" <<'SH'
#!/bin/sh
case "$1" in
    -s) echo "$host" ;;
    -m) echo "$machine" ;;
    *) exit 1 ;;
esac
SH
cat >"$fixture/getconf" <<'SH'
#!/bin/sh
# // WO-805@v2: simulate missing and malformed processor counts.
echo "$cores"
SH

# // WO-805@v2: the one-second limit expires on an event, not a clock: when the stalled client is up.
cat >"$fixture/sleep" <<'SH'
#!/bin/sh
if [ "$1" = 1 ]; then
    while [ ! -s "$fixture/client" ]; do /bin/sleep 0.05; done
else
    exec /bin/sleep "$1"
fi
SH

# // WO-805@v2: record client calls and simulate a stalled client without children.
cat >"$fixture/docker" <<'SH'
#!/bin/sh
set -eu
# // WO-805@v2: verify every client sees the isolated endpoint.
test "$DOCKER_HOST" = "unix://$fixture/absent.sock"
test -z "${DOCKER_CONTEXT+x}"
echo "$*" >>"$fixture/calls"
if [ "$1" = "$stall" ]; then
    echo "$3" >"$fixture/name"
    echo "$$" >"$fixture/client"
    # // WO-805@v2: interrupt the waiting recipe with a live client.
    if [ "$interrupt" = yes ]; then kill -TERM "$PPID"; fi
    exec /bin/sleep 60
fi
case "$1" in
    # // WO-805@v2: make the image available only after a pull.
    image)
        if [ "$missing" = yes ] && [ ! -f "$fixture/pulled" ]; then exit 1; fi
        echo "$fixture_platform" ;;
    pull) touch "$fixture/pulled" ;;
    run)
        echo "$3" >"$fixture/name"
        exit "$result" ;;
    rm) test "$3" = "$(cat "$fixture/name")" ;;
    *) exit 1 ;;
esac
SH
chmod +x "$fixture/uname" "$fixture/getconf" "$fixture/docker" "$fixture/sleep"
[ "$(command -v docker)" = "$fixture/docker" ] || exit 1

# // WO-805@v2: check make's result and capture output through a pipe.
check() {
    local expected=$1
    shift
    : >"$fixture/calls"
    rm -f "$fixture/client"
    if output=$(make -s test-linux "$@" 2>&1); then
        [ "$expected" = success ] || { echo "Unexpected success: $output" >&2; exit 1; }
    else
        [ "$expected" = failure ] || { echo "$output" >&2; exit 1; }
    fi
}

# // WO-805@v2: verify refusal even with environment and command-line overrides.
export host=Darwin machine=arm64 fixture_platform=linux/arm64 stall=none result=0
# // WO-805@v2: start with a cached image and an uninterrupted worker.
export cores=4 missing=no interrupt=no
export OS=Linux FORCE=1
check failure
test ! -s "$fixture/calls"
[[ "$output" == *"native Linux only"* ]]
check failure OS=Linux FORCE=1 PLATFORM=linux/amd64 SHELL=/bin/false TEST_LINUX_TIMEOUT=1
test ! -s "$fixture/calls"
[[ "$output" == *"native Linux only"* ]]

# // WO-805@v2: bypass Darwin refusal in a copy and account for every client call.
sed 's/Darwin) .*exit 1 ;;/Darwin) ;;/' Makefile >"$fixture/Makefile"
check success -f "$fixture/Makefile"
test "$(wc -l <"$fixture/calls")" -eq 3
grep -q '^image inspect ' "$fixture/calls"
grep -q '^run --name .* --platform linux/arm64 ' "$fixture/calls"
grep -Fxq "rm -f $(cat "$fixture/name")" "$fixture/calls"

# // WO-805@v2: reject foreign and unreadable image metadata before starting.
host=Linux
machine=x86_64
check failure
! grep -q '^run ' "$fixture/calls" || exit 1
fixture_platform=unknown
check failure
! grep -q '^run ' "$fixture/calls" || exit 1

# // WO-805@v2: verify native arguments, unique names and cleanup on both outcomes.
fixture_platform=linux/amd64
check success
grep -q '^run --name .* --platform linux/amd64 --cpus 3 ' "$fixture/calls"
grep -Fxq "rm -f $(cat "$fixture/name")" "$fixture/calls"
previous=$(cat "$fixture/name")
machine=aarch64
fixture_platform=linux/arm64
result=17
check failure
[[ "$output" == *"Error 17"* ]]
grep -q '^run --name .* --platform linux/arm64 --cpus 3 ' "$fixture/calls"
test "$previous" != "$(cat "$fixture/name")"
grep -Fxq "rm -f $(cat "$fixture/name")" "$fixture/calls"

# // WO-805@v2: prove expiry kills the waiting client and removes its named container.
stall=run
check failure TEST_LINUX_TIMEOUT=1
[[ "$output" == *"1 seconds (TEST_LINUX_TIMEOUT)"* ]]
grep -Fxq "rm -f $(cat "$fixture/name")" "$fixture/calls"
if kill -0 "$(cat "$fixture/client")" 2>/dev/null; then exit 1; fi

# // WO-805@v2: retain the deadline diagnostic during quiet inspection.
stall=image
check failure TEST_LINUX_TIMEOUT=1
[[ "$output" == *"1 seconds (TEST_LINUX_TIMEOUT)"* ]]
grep -q '^image inspect ' "$fixture/calls"
if kill -0 "$(cat "$fixture/client")" 2>/dev/null; then exit 1; fi

# // WO-805@v2: verify signal cleanup independently of the deadline.
stall=run
interrupt=yes
check failure
grep -Fxq "rm -f $(cat "$fixture/name")" "$fixture/calls"
if kill -0 "$(cat "$fixture/client")" 2>/dev/null; then exit 1; fi

# // WO-805@v2: require native pull and repeated inspection before a single-core run.
stall=none
result=0
missing=yes
cores=1
check success
test "$(sed -n '1,3s/ .*//p' "$fixture/calls")" = $'image\npull\nimage'
grep -q '^pull --platform linux/arm64 ' "$fixture/calls"
grep -q '^run --name .* --platform linux/arm64 --cpus 0\.5 ' "$fixture/calls"

# // WO-805@v2: reject unusable limits before contacting the client.
for cores in '' unknown; do
    check failure
    test ! -s "$fixture/calls"
done
cores=4
check failure TEST_LINUX_TIMEOUT=invalid
[[ "$output" == *"TEST_LINUX_TIMEOUT must be positive seconds"* ]]
test ! -s "$fixture/calls"
echo "test-linux guard fixtures passed"
