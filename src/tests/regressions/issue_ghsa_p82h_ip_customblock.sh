#!/bin/sh
# GHSA-p82h-q6hf-cmc9: ip-customblock.sh must not create or remove files
# outside /ipblock when the address argument is a relative path.
#
# The address is one path component. "/ipblock/" plus "../../<abs-without-slash>"
# is that absolute path when the check is missing.

failures=0
SCRIPT_DIR=`dirname "$0"`
SCRIPT=`cd "${SCRIPT_DIR}/../../.." && pwd`/active-response/ip-customblock.sh
T=`mktemp -d "${TMPDIR:-/tmp}/ip-customblock.XXXXXX"` || exit 1
victim="${T}/victim"
marker="${T}/marker"
had_block=0
[ -d /ipblock ] && had_block=1

# Names the literal-address cases may create. A file that was already there
# is moved aside and put back; only a name this test created is removed.
BLOCK_NAMES="203.0.113.7 2001:DB8::7 gateway.example"

fail()
{
    echo "FAIL: $1"
    failures=`expr ${failures} + 1`
}

park_blocks()
{
    for name in ${BLOCK_NAMES}; do
        if [ -e "/ipblock/${name}" ] || [ -L "/ipblock/${name}" ]; then
            if ! mv "/ipblock/${name}" "${T}/keep-${name}"; then
                # Still the caller's file. Cleanup must not remove it.
                : > "${T}/leave-${name}"
            fi
        fi
    done
}

restore_failed=0

# Put parked names back. A failed move keeps ${T} so the original is not
# deleted with the scratch directory.
restore_blocks()
{
    restore_failed=0
    for name in ${BLOCK_NAMES}; do
        if [ -e "${T}/keep-${name}" ] || [ -L "${T}/keep-${name}" ]; then
            rm -f "/ipblock/${name}"
            if ! mv "${T}/keep-${name}" "/ipblock/${name}"; then
                echo "FAIL: could not restore /ipblock/${name}; backup kept in ${T}" >&2
                restore_failed=1
            fi
        elif [ ! -e "${T}/leave-${name}" ]; then
            rm -f "/ipblock/${name}"
        fi
    done
    if [ "${had_block}" = 0 ]; then
        rmdir /ipblock 2>/dev/null
    fi
}

finish()
{
    trap - EXIT
    restore_blocks
    if [ "${restore_failed}" -ne 0 ]; then
        exit 1
    fi
    rm -rf "${T}"
    if [ "${failures}" -ne 0 ]; then
        echo "FAIL: issue_ghsa_p82h_ip_customblock (${failures})"
        exit 1
    fi
    echo "PASS: issue_ghsa_p82h_ip_customblock"
    exit 0
}
trap finish EXIT
park_blocks

relpath()
{
    # Strip one leading slash so the value is relative to /ipblock via ../..
    echo "../../${1#/}"
}

echo "kept" > "${victim}"

sh "${SCRIPT}" delete - "`relpath "${victim}"`" > "${T}/del.out" 2>&1
if [ ! -f "${victim}" ]; then
    fail "delete removed ${victim}"
fi
if ! grep -q "Invalid ip/hostname entry" "${T}/del.out"; then
    fail "delete did not refuse the path"
fi

sh "${SCRIPT}" add - "`relpath "${marker}"`" > "${T}/add.out" 2>&1
if [ -e "${marker}" ]; then
    fail "add created ${marker}"
fi
if ! grep -q "Invalid ip/hostname entry" "${T}/add.out"; then
    fail "add did not refuse the path"
fi

sh "${SCRIPT}" add - ".." > "${T}/dot.out" 2>&1
if ! grep -q "Invalid ip/hostname entry" "${T}/dot.out"; then
    fail "did not refuse .."
fi

sh "${SCRIPT}" add - "203.0.113.7" > "${T}/v4.out" 2>&1
if grep -q "Invalid ip/hostname entry" "${T}/v4.out"; then
    fail "refused a literal IPv4 address"
fi

sh "${SCRIPT}" add - "2001:DB8::7" > "${T}/v6.out" 2>&1
if grep -q "Invalid ip/hostname entry" "${T}/v6.out"; then
    fail "refused a literal IPv6 address"
fi

sh "${SCRIPT}" add - "gateway.example" > "${T}/host.out" 2>&1
if grep -q "Invalid ip/hostname entry" "${T}/host.out"; then
    fail "refused a host name"
fi

exit 0
