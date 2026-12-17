/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "list_op.h"
#include "os_regex/os_regex.h"
#include "os_net/os_net.h"
#include "execd.h"

int repeated_offenders_timeout[] = {0, 0, 0, 0, 0, 0, 0};

#ifndef WIN32

/* Prototypes */
static void help_execd(int status) __attribute__((noreturn));
static void execd_shutdown(int sig) __attribute__((noreturn));
static void ExecdStart(int q) __attribute__((noreturn));

/* Global variables */
static OSList *timeout_list;
static OSListNode *timeout_node;
static OSHash *repeated_hash;


/* Print help statement */
static void help_execd(int status)
{
    print_header();
    print_out("  %s: -[Vhdtf] [-g group] [-c config]", ARGV0);
    print_out("    -V          Version and license message");
    print_out("    -h          This help message");
    print_out("    -d          Execute in debug mode. This parameter");
    print_out("                can be specified multiple times");
    print_out("                to increase the debug level.");
    print_out("    -t          Test configuration");
    print_out("    -f          Run in foreground");
    print_out("    -g <group>  Group to run as (default: %s)", GROUPGLOBAL);
    print_out("    -c <config> Configuration file to use (default: %s)", DEFAULTCPATH);
    print_out(" ");
    exit(status);
}

/* Shut down execd properly */
static void execd_shutdown(int sig)
{
    int status;

    /* Remove pending active responses */
    merror(EXEC_SHUTDOWN, ARGV0);

    timeout_node = OSList_GetFirstNode(timeout_list);
    while (timeout_node) {
        timeout_data *list_entry;

        list_entry = (timeout_data *)timeout_node->data;

        /* Skip permanent entries */
        if (list_entry->time_to_block <= 0) {
            OSList_DeleteCurrentlyNode(timeout_list);
            timeout_node = OSList_GetCurrentlyNode(timeout_list);
            FreeTimeoutEntry(list_entry);
            continue;
        }

        /* Timed out entries may have their "delete" running already.
         * Skip entries whose deferred "add" has not been launched yet. */
        if (list_entry->delete_pid > 0) {
            while (waitpid(list_entry->delete_pid, &status, 0) < 0 &&
                    errno == EINTR) {
            }
        } else if (!list_entry->readd) {
            ExecCmd(list_entry->command);
            wait(&status);
        }

        /* Delete current node - already sets the pointer to next */
        OSList_DeleteCurrentlyNode(timeout_list);
        timeout_node = OSList_GetCurrentlyNode(timeout_list);
        FreeTimeoutEntry(list_entry);
    }

    HandleSIG(sig);
}

int main(int argc, char **argv)
{
    int c;
    int test_config = 0, run_foreground = 0;
    gid_t gid;
    int m_queue = 0;

    const char *group = GROUPGLOBAL;
    const char *cfg = DEFAULTCPATH;

    /* Set the name */
    OS_SetName(ARGV0);

    while ((c = getopt(argc, argv, "Vtdhfg:c:")) != -1) {
        switch (c) {
            case 'V':
                print_version();
                break;
            case 'h':
                help_execd(0);
                break;
            case 'd':
                nowDebug();
                break;
            case 'f':
                run_foreground = 1;
                break;
            case 'g':
                if (!optarg) {
                    ErrorExit("%s: -g needs an argument.", ARGV0);
                }
                group = optarg;
                break;
            case 'c':
                if (!optarg) {
                    ErrorExit("%s: -c needs an argument.", ARGV0);
                }
                cfg = optarg;
                break;
            case 't':
                test_config = 1;
                break;
            default:
                help_execd(1);
                break;
        }
    }

    /* Check if the group given is valid */
    gid = Privsep_GetGroup(group);
    if (gid == (gid_t) - 1) {
        ErrorExit(USER_ERROR, ARGV0, "", group);
    }

    /* Privilege separation */
    if (Privsep_SetGroup(gid) < 0) {
        ErrorExit(SETGID_ERROR, ARGV0, group, errno, strerror(errno));
    }

    /* Read config */
    if ((c = ExecdConfig(cfg)) < 0) {
        ErrorExit(CONFIG_ERROR, ARGV0, cfg);
    }

    /* Exit if test_config */
    if (test_config) {
        exit(0);
    }

    /* Signal manipulation */
    StartSIG2(ARGV0, execd_shutdown);

    if (!run_foreground) {
        /* Going daemon */
        nowDaemon();
        goDaemon();
    }

    /* Active response disabled */
    if (c == 1) {
        verbose(EXEC_DISABLED, ARGV0);
        exit(0);
    }

    /* Create the PID file */
    if (CreatePID(ARGV0, getpid()) < 0) {
        merror(PID_ERROR, ARGV0);
    }

    /* Start exec queue */
    if ((m_queue = StartMQ(EXECQUEUEPATH, READ)) < 0) {
        ErrorExit(QUEUE_ERROR, ARGV0, EXECQUEUEPATH, strerror(errno));
    }

    /* Start up message */
    verbose(STARTUP_MSG, ARGV0, (int)getpid());

    /* The real daemon Now */
    ExecdStart(m_queue);

    exit(0);
}

#endif

/* One spelling for a literal address. Host names, "-", CIDR, and a
 * leading "!" are left for the caller to use unchanged. pf stores the
 * parsed address, so 2001:DB8::7 and 2001:db8::7 must not be two blocks.
 */
int CanonicalIP(const char *ip, char *dst, size_t dstlen)
{
    os_ip parsed;
    char canon[INET6_ADDRSTRLEN];
    size_t n;

    if (!ip || !dst || dstlen == 0) {
        return (0);
    }
    if (ip[0] == '\0' || ip[0] == '!' || strcmp(ip, "-") == 0 || strchr(ip, '/')) {
        return (0);
    }

    memset(&parsed, 0, sizeof(parsed));
    if (OS_IsValidIP(ip, &parsed) != 1) {
        free(parsed.ip);
        return (0);
    }
    if (satop((struct sockaddr *)&parsed.ss, canon, sizeof(canon)) != 0 ||
            canon[0] == '\0') {
        free(parsed.ip);
        return (0);
    }
    free(parsed.ip);

    n = strlen(canon);
    if (n + 1 > dstlen) {
        return (0);
    }
    memcpy(dst, canon, n + 1);
    return (1);
}

#ifndef WIN32

/* Start "delete" for entries that have timed out, and start deferred "add"
 * for entries whose previous "delete" has been reaped (ANT-2026-AUQ62BNY).
 * Returns the number of entries still waiting on an in-flight delete before
 * their deferred "add" can run.
 */
int ExecdTimeoutLaunchDeletes(OSList *timeout_list, time_t now,
                              int *childcount)
{
    OSListNode *node;
    int pending_readd = 0;

    if (!timeout_list) {
        return (0);
    }

    node = OSList_GetFirstNode(timeout_list);
    while (node) {
        timeout_data *entry;

        entry = (timeout_data *)node->data;
        if (entry && entry->readd) {
            if (entry->delete_pid <= 0 && entry->command && entry->command[1]) {
                char *saved_action = entry->command[1];
                pid_t add_pid;

                entry->command[1] = ADD_ENTRY;
                add_pid = ExecCmd(entry->command);
                entry->command[1] = saved_action;
                entry->readd = 0;
                entry->time_of_addition = now;
                if (add_pid > 0 && childcount) {
                    (*childcount)++;
                }
            } else if (entry->delete_pid > 0) {
                pending_readd++;
            }
        } else if (entry && entry->delete_pid <= 0 && entry->time_to_block > 0 &&
                (now - entry->time_of_addition) > entry->time_to_block) {
            entry->delete_pid = ExecCmd(entry->command);
            if (entry->delete_pid > 0 && childcount) {
                (*childcount)++;
            }
        }

        node = OSList_GetNextNode(timeout_list);
    }

    return (pending_readd);
}

/* Main function on the execd. Does all the data receiving, etc. */
static void ExecdStart(int q)
{
    int i, childcount = 0;
    time_t curr_time;

    char buffer[OS_MAXSTR + 1];
    char *tmp_msg = NULL;
    char *name;
    char *command;
    char *cmd_args[MAX_ARGS + 2];

    /* Select */
    fd_set fdset;
    struct timeval socket_timeout;

    /* Clear the buffer */
    memset(buffer, '\0', OS_MAXSTR + 1);

    /* Initialize the cmd arguments */
    for (i = 0; i <= MAX_ARGS + 1; i++) {
        cmd_args[i] = NULL;
    }

    /* Create list for timeout */
    timeout_list = OSList_Create();
    if (!timeout_list) {
        ErrorExit(LIST_ERROR, ARGV0);
    }

    if (repeated_offenders_timeout[0] != 0) {
        repeated_hash = OSHash_Create();
    } else {
        repeated_hash = NULL;
    }

    /* Main loop */
    while (1) {
        int timeout_value;
        int added_before = 0;
        char **timeout_args;
        timeout_data *timeout_entry;

        /* Clean up any children */
        while (childcount) {
            int wp;
            wp = waitpid((pid_t) - 1, NULL, WNOHANG);
            if (wp < 0) {
                merror(WAITPID_ERROR, ARGV0, errno, strerror(errno));
                break;
            }

            /* if = 0, we still need to wait for the child process */
            else if (wp == 0) {
                break;
            }
            /* Child completed if wp > 0 */
            else {
                childcount--;
                /* If it was a "delete", its entry is done with */
                ExecdTimeoutReapDelete(timeout_list, (pid_t)wp);
            }
        }

        /* Get current time */
        curr_time = time(0);

        /* Check if there is any timed out command to execute.
         * The entry stays on the list until its "delete" has finished.
         * Poll quickly while a deferred re-add is waiting for its delete.
         */
        socket_timeout.tv_sec =
            ExecdTimeoutLaunchDeletes(timeout_list, curr_time, &childcount) > 0
            ? EXECD_READD_TIMEOUT : EXECD_TIMEOUT;
        socket_timeout.tv_usec = 0;

        /* Set FD values */
        FD_ZERO(&fdset);
        FD_SET(q, &fdset);

        /* Add timeout */
        if (select(q + 1, &fdset, NULL, NULL, &socket_timeout) == 0) {
            /* Timeout */
            continue;
        }

        /* Check for error */
        if (!FD_ISSET(q, &fdset)) {
            merror(SELECT_ERROR, ARGV0, errno, strerror(errno));
            continue;
        }

        /* Receive the message */
        if (OS_RecvUnix(q, OS_MAXSTR, buffer) == 0) {
            merror(QUEUE_ERROR, ARGV0, EXECQUEUEPATH, strerror(errno));
            continue;
        }

        /* The message is only split on spaces and its pieces end up in
         * the logs: no argument may carry a newline or another control
         * character. Replace it in place rather than deleting it: a file
         * name arrives shell-escaped, and deleting the tab of "\<tab>\ "
         * would leave its backslash to pair with the one protecting the
         * space (ANT-2026-0Y2ZV0AC).
         */
        replace_control_characters(buffer, '_');

        /* Current time */
        curr_time = time(0);

        /* Get application name */
        name = buffer;

        /* Zero the name */
        tmp_msg = strchr(buffer, ' ');
        if (!tmp_msg) {
            merror(EXECD_INV_MSG, ARGV0, buffer);
            continue;
        }
        *tmp_msg = '\0';
        tmp_msg++;

        /* Get the command to execute (valid name) */
        command = GetCommandbyName(name, &timeout_value);
        if (!command) {
            ReadExecConfig();
            command = GetCommandbyName(name, &timeout_value);
            if (!command) {
                merror(EXEC_INV_NAME, ARGV0, name);
                continue;
            }
        }

        /* Command not present */
        if (command[0] == '\0') {
            continue;
        }

        /* Allocate memory for the timeout argument */
        os_calloc(MAX_ARGS + 2, sizeof(char *), timeout_args);

        /* Add initial variables to the cmd_arg and to the timeout cmd */
        cmd_args[0] = command;
        cmd_args[1] = ADD_ENTRY;
        os_strdup(command, timeout_args[0]);
        os_strdup(DELETE_ENTRY, timeout_args[1]);

        cmd_args[2] = NULL;
        timeout_args[2] = NULL;

        /* Get the arguments */
        i = 2;
        while (i < (MAX_ARGS - 1)) {
            cmd_args[i] = tmp_msg;
            cmd_args[i + 1] = NULL;

            /* A space with a backslash before it belongs to the argument.
             * os_shell_escape() writes that backslash for a file name.
             */
            tmp_msg = os_shell_escape_strchr(tmp_msg, ' ');
            if (!tmp_msg) {
                timeout_args[i] = strdup(cmd_args[i]);
                timeout_args[i + 1] = NULL;
                break;
            }
            *tmp_msg = '\0';
            tmp_msg++;

            timeout_args[i] = strdup(cmd_args[i]);
            timeout_args[i + 1] = NULL;

            i++;
        }

        /* One spelling before the list compare, the repeated-offender
         * key, the add command, and the stored delete. */
        if (timeout_args[3]) {
            char canon[INET6_ADDRSTRLEN];

            if (CanonicalIP(timeout_args[3], canon, sizeof(canon)) &&
                    strcmp(timeout_args[3], canon) != 0) {
                free(timeout_args[3]);
                os_strdup(canon, timeout_args[3]);
            }
            cmd_args[3] = timeout_args[3];
        }

        /* Refuse a path before ExecCmd and before it is stored for the
         * timeout delete. The script-side check is not the only barrier:
         * a direct writer of the execq socket never passes through analysisd.
         */
        if (timeout_args[3] && !ExecdSafeSrcip(timeout_args[3])) {
            merror("%s: Active response not executed: address is not an IP or host name.",
                   ARGV0);
            added_before = 1;
        } else {
            /* Check if this command was already executed (or incomplete). */
            added_before = ExecdTimeoutDupCheck(timeout_list, timeout_args,
                                                timeout_value,
                                                curr_time, repeated_hash,
                                                &childcount);
        }

        /* If it wasn't added before, do it now */
        if (!added_before) {
            /* Execute command */
            ExecCmd(cmd_args);

            if (timeout_value) {
                char *ntimes;
                char rkey[256];
                ExecdRepeatedKey(rkey, sizeof(rkey), timeout_args);

                if (repeated_hash != NULL) {
                    if ((ntimes = (char *) OSHash_Get(repeated_hash, rkey))) {
                        int ntimes_int = 0;
                        int i2 = 0;
                        int new_timeout = 0;

                        ntimes_int = atoi(ntimes);
                        while (repeated_offenders_timeout[i2] != 0) {
                            i2++;
                        }
                        if (ntimes_int >= i2) {
                            new_timeout = repeated_offenders_timeout[i2 - 1] * 60;
                        } else {
                            os_calloc(10, sizeof(char), ntimes);
                            new_timeout = repeated_offenders_timeout[ntimes_int] * 60;
                            ntimes_int++;
                            snprintf(ntimes, 9, "%d", ntimes_int);
                            OSHash_Update(repeated_hash, rkey, ntimes);
                        }
                        timeout_value = new_timeout;
                    } else {
                        /* Add to the repeat offenders list */
                        OSHash_Add(repeated_hash,
                                   rkey, strdup("0"));
                    }
                }
            }

            /* Create the timeout entry (0 denotes permanent block) */
            os_calloc(1, sizeof(timeout_data), timeout_entry);
            timeout_entry->command = timeout_args;
            timeout_entry->time_of_addition = curr_time;
            timeout_entry->time_to_block = timeout_value;

            /* Add command to the timeout list */
            if (!OSList_AddData(timeout_list, timeout_entry)) {
                merror(LIST_ADD_ERROR, ARGV0);
                FreeTimeoutEntry(timeout_entry);
            }

            childcount++;
        }

        /* We didn't add it to the timeout list */
        else {
            char **ss_ta = timeout_args;

            /* Clear the timeout arguments */
            while (*timeout_args) {
                os_free(*timeout_args);
                *timeout_args = NULL;
                timeout_args++;
            }

            os_free(ss_ta);
        }

        /* Some cleanup */
        while (i > 0) {
            cmd_args[i] = NULL;
            i--;
        }
    }
}

#endif /* !WIN32 */

