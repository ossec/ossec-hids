#!/bin/sh
# Custom OSSEC block / Easily modifiable for custom responses (touch a file, insert to db, etc).
# Expect: srcip
# Author: Daniel B. Cid
# Last modified: Feb 16, 2013

ACTION=$1
USER=$2
IP=$3

LOCAL=`dirname $0`;
cd $LOCAL
cd ../
PWD=`pwd`


# Logging the call (ossec-execd sends our stdout/stderr to logs/active-responses.log)
echo "`date` $0 $1 $2 $3 $4 $5"


# IP Address must be provided
if [ "x${IP}" = "x" ]; then
   echo "$0: Missing argument <action> <user> (ip)" 
   exit 1;
fi

# One path component under /ipblock. A slash or ".." walks out of that
# directory. Those patterns are literal so a locale range is not the only
# bar (GHSA-p82h-q6hf-cmc9).
case "${IP}" in
    ""|-*|.*|*.|*/*|*..*|*[!0-9A-Za-z.:_@-]*)
        echo "`date` Invalid ip/hostname entry."
        exit 1
        ;;
esac


# Custom block (touching a file inside /ipblock/IP)
if [ "x${ACTION}" = "xadd" ]; then
    if [ ! -d /ipblock ]; then
       mkdir /ipblock
    fi
    touch -- "/ipblock/${IP}"
elif [ "x${ACTION}" = "xdelete" ]; then   
    rm -f -- "/ipblock/${IP}"

# Invalid action   
else
   echo "$0: invalid action: ${ACTION}"
fi       

exit 1;
