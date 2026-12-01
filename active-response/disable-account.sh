#!/bin/sh
# Disable an account by setting "passwd -l" or chuser
# Requirements: System with a passwd that supports -l and -u
#               or a system with chuser (AIX)
# Expect: username (can't be "root")
# Authors: Ahmet Ozturk and Daniel B. Cid
# Last modified: Jan 19, 2005


UNAME=`uname`
PASSWD="/usr/bin/passwd"
CHUSER="/usr/bin/chuser"
ACTION=$1
USER=$2
IP=$3
ALERTID=$4

LOCAL=`dirname $0`;
cd $LOCAL
cd ../
PWD=`pwd`
# Logging the call (ossec-execd sends our stdout/stderr to logs/active-responses.log)
echo "`date` $0 $1 $2 $3 $4 $5"


if [ "x${USER}" = "x" ]; then
   echo "$0: [ add | delete ] <username>" 
   exit 1;
elif [ "x${USER}" = "xroot" ]; then
   echo "$0: Invalid username."
   exit 1;   
fi

# Account names only. A leading "-" would be another passwd/chuser option.
case "${USER}" in
    -*|.*|*[!A-Za-z0-9._@-]*)
        echo "$0: Invalid username."
        exit 1
        ;;
esac


# We should run on linux and on SunOS the passwd -u/-l
if [ "X${UNAME}" = "XLinux" -o "X${UNAME}" = "XSunOS" ]; then
   # Checking if passwd is present
   ls ${PASSWD} >> /dev/null 2>&1
   if [ $? != 0 ]; then
      exit 0;
   fi    

   CMD=${PASSWD}
   if [ "x${ACTION}" = "xadd" ]; then
       ARGS="-l"
   elif [ "x${ACTION}" = "xdelete" ]; then
       ARGS="-u"
   else
      echo "$0: invalid action: ${ACTION}"
      exit 1;
   fi


# On AIX, we run CHUSER
elif [ "X${UNAME}" = "XAIX" ]; then
   # Checking if chuser is present
   ls ${CHUSER} >> /dev/null 2>&1
   if [ $? != 0 ]; then
      exit 0;
   fi    

   CMD=${CHUSER}
    
   # Disabling an account
   if [ "x${ACTION}" = "xadd" ]; then
      ARGS="account_locked=true" 
   # Unblock the account 
   elif [ "x${ACTION}" = "xdelete" ]; then
      ARGS="account_locked=false"
   # Invalid action
   else
      echo "$0: invalid action: ${ACTION}"
      exit 1;
   fi


# We only support Linux, SunOS and AIX
else 
   exit 0;
fi


# ossec-execd runs "delete" at the timeout even if "add" found the account
# locked already (by the administrator, or by another response). "add" leaves
# such an account alone and "delete" only unlocks what the "add" of the same
# alert locked: the file holds the id of that alert.
LOCKED="${PWD}/disable-account-${USER}"

if [ "x${ACTION}" = "xadd" ]; then
   # Second field: "L"/"LK" from passwd, "account_locked=true" from lsuser
   if [ "X${UNAME}" = "XAIX" ]; then
      STATUS=`lsuser -a account_locked "${USER}" 2>/dev/null | awk '{ print $2 }'`
   elif [ "X${UNAME}" = "XSunOS" ]; then
      STATUS=`"${PASSWD}" -s "${USER}" 2>/dev/null | awk '{ print $2 }'`
   else
      STATUS=`"${PASSWD}" -S "${USER}" 2>/dev/null | awk '{ print $2 }'`
   fi
   case "${STATUS}" in
       L|LK|account_locked=true)
           echo "$0: ${USER} is already locked, leaving it."
           exit 0
           ;;
   esac

   # Remembering the lock first: without the record it is never taken back
   printf '%s\n' "${ALERTID}" > "${LOCKED}" || exit 1

   # Execute the command
   "${CMD}" "${ARGS}" "${USER}" || rm -f "${LOCKED}"
else
   RECORDED=`cat "${LOCKED}" 2>/dev/null`
   if [ ! -f "${LOCKED}" ] || [ "x${RECORDED}" != "x${ALERTID}" ]; then
      echo "$0: ${USER} was not locked by this alert, leaving it."
      exit 0
   fi

   # Forgetting the record first: an "add" right after the unlock writes its own
   rm -f "${LOCKED}"

   # Execute the command
   "${CMD}" "${ARGS}" "${USER}"
fi

exit 1;

