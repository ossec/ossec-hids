#!/bin/sh
# Regression test: ossec-control and the pid files in var/run
#
# var/run is writable by the ossec group and ossec-control runs as root. It
# used to take PIDs from the content of every <daemon>*.pid there and expand
# them unquoted, so a planted file made it print a file of root's, signal a
# process that is not OSSEC's, or hand extra arguments to rm. The PID now
# comes from the file name only.
#
# Runs "ossec-control stop" of each init script in a scratch install. No
# root needed.

SCRIPT_DIR=`dirname "$0"`
INIT_DIR=`cd "${SCRIPT_DIR}/../../init" && pwd`

failures=0
T=`mktemp -d "${TMPDIR:-/tmp}/ossec-control-pid.XXXXXX"` || exit 1
victim=""
daemon=""
trap 'kill ${victim} ${daemon} 2>/dev/null; rm -rf "${T}"' EXIT

fail()
{
    echo "FAIL: $1"
    failures=`expr ${failures} + 1`
}

echo "Regression Test: ossec-control trusts pid files in var/run"
echo "=========================================================="

ps -p $$ > /dev/null 2>&1
if [ ! $? = 0 ]; then
    echo "SKIP: no usable ps, which ossec-control needs"
    exit 0
fi

for s in ossec-server.sh ossec-local.sh ossec-client.sh; do
    before=${failures}
    D="${T}/${s}"
    RUN="${D}/var/run"
    mkdir -p "${D}/bin" "${RUN}" "${D}/keep/sub"
    cp "${INIT_DIR}/${s}" "${D}/bin/ossec-control"
    echo "secret-$$-content" > "${D}/secret"

    # A running daemon with its own pid file, and a process that is not ours.
    cp "`command -v sleep`" "${D}/bin/ossec-execd"
    "${D}/bin/ossec-execd" 120 &
    daemon=$!
    echo "${daemon}" > "${RUN}/ossec-execd-${daemon}.pid"
    sleep 120 &
    victim=$!

    # What a process in group ossec can plant.
    ln -s "${D}/secret" "${RUN}/ossec-logcollector-x.pid"
    echo "${victim}" > "${RUN}/ossec-execd-x.pid"
    echo "${victim}" > "${RUN}/ossec-syscheckd-${victim}.pid"
    mkdir -p "${RUN}/d -rf ${D}/keep /x"
    echo "${RUN}/d*${D}/keep*/x" > "${RUN}/ossec-logcollector-y.pid"

    sh "${D}/bin/ossec-control" stop > "${D}/out" 2>&1 &
    control=$!
    wait ${daemon} 2>/dev/null
    wait ${control}

    if grep "secret-$$-content" "${D}/out" > /dev/null 2>&1; then
        fail "${s}: printed the content of a file linked from var/run"
    fi
    if [ ! -d "${D}/keep/sub" ]; then
        fail "${s}: removed a directory named by a pid file"
    fi
    kill -0 ${victim} 2>/dev/null
    if [ ! $? = 0 ]; then
        fail "${s}: signalled a process that is not an ossec daemon"
    fi
    kill -0 ${daemon} 2>/dev/null
    if [ $? = 0 ]; then
        fail "${s}: did not stop the daemon named by <daemon>-<pid>.pid"
    fi

    kill ${victim} ${daemon} 2>/dev/null
    wait ${victim} 2>/dev/null
    if [ ${failures} = ${before} ]; then
        echo "OK: ${s}"
    fi
done

if [ ! ${failures} = 0 ]; then
    echo
    echo "FAIL: ${failures} check(s) failed"
    exit 1
fi

echo
echo "PASS: ossec-control takes PIDs from pid file names only"
exit 0
