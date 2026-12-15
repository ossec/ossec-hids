/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __CRAGENT_H
#define __CRAGENT_H

#include <stddef.h>
#include <time.h>
#include <external/cJSON/cJSON.h>


/* Unique key for each agent */
typedef struct _agent_info {
    char *last_keepalive;
    char *syscheck_time;
    char *syscheck_endtime;
    char *rootcheck_time;
    char *rootcheck_endtime;
    char *os;
    char *version;
    char *crypto_method;
} agent_info;

/* Print syscheck db (of modified files) */
int print_syscheck(const char *sk_name, const char *sk_ip, const char *fname, int print_registry,
                   int all_files, int csv_output, cJSON *json_output, int update_counter);

/* Print rootcheck db */
int print_rootcheck(const char *sk_name, const char *sk_ip, const char *fname, int resolved,
                    int csv_output, cJSON *json_output, int show_last);


/* Delete syscheck db */
int delete_syscheck(const char *sk_name, const char *sk_ip, int full_delete) __attribute__((nonnull));

/* FIM maintenance mode markers (manager-side, per agent).
 * While enabled, analysisd updates the syscheck DB without alerting.
 */
/* pending_end state machine (#2508):
 *   NONE   (0): maintenance enabled, not pending end
 *   WAIT   (1): -M end requested; waiting for a fresh post-end scan to start
 *   ACTIVE (2): post-end scan started; clear maintenance when it completes
 */
#define SYSCHECK_MAINT_PENDING_NONE     0
#define SYSCHECK_MAINT_PENDING_WAIT     1
#define SYSCHECK_MAINT_PENDING_ACTIVE   2

typedef struct _syscheck_maint_info {
    int enabled;
    time_t enabled_at;
    int pending_end;
    unsigned long silent_updates;
} syscheck_maint_info;

void syscheck_maint_path(const char *sk_name, const char *sk_ip,
                         char *buf, size_t buflen) __attribute__((nonnull(3)));
void syscheck_maint_path_from_location(const char *location,
                                       char *buf, size_t buflen)
    __attribute__((nonnull(1, 2)));
int syscheck_maint_read_path(const char *path, syscheck_maint_info *info)
    __attribute__((nonnull));
int syscheck_maint_write_path(const char *path, const syscheck_maint_info *info)
    __attribute__((nonnull));
int syscheck_maint_get(const char *sk_name, const char *sk_ip,
                       syscheck_maint_info *info) __attribute__((nonnull(3)));
int syscheck_maint_get_location(const char *location, syscheck_maint_info *info)
    __attribute__((nonnull));
int syscheck_maint_is_enabled(const char *sk_name, const char *sk_ip);
int syscheck_maint_is_enabled_location(const char *location)
    __attribute__((nonnull(1)));
int syscheck_maint_enable(const char *sk_name, const char *sk_ip);
int syscheck_maint_disable(const char *sk_name, const char *sk_ip);
int syscheck_maint_set_pending_end(const char *sk_name, const char *sk_ip,
                                   int pending);
int syscheck_maint_set_pending_end_location(const char *location,
                                            int pending)
    __attribute__((nonnull(1)));
int syscheck_maint_clear_location(const char *location) __attribute__((nonnull));
int syscheck_maint_bump_silent_location(const char *location)
    __attribute__((nonnull));
void syscheck_maint_log_accept(const char *location, const char *kind,
                               const char *path) __attribute__((nonnull));
/* Returns "" / "Maint" / "Maint(pending-end)" for list output. */
const char *syscheck_maint_list_tag(const syscheck_maint_info *info)
    __attribute__((nonnull));

/* Delete rootcheck db */
int delete_rootcheck(const char *sk_name, const char *sk_ip, int full_delete) __attribute__((nonnull));

/* Delete agent information */
int delete_agentinfo(const char *name) __attribute__((nonnull));

/* Get all available agents */
char **get_agents(int flag);

/* Get all available agents with specified timeout */
char **get_agents_with_timeout(int flag, int timeout);

/* Free the agent list */
void free_agents(char **agent_list);

/* Print the text representation of the agent status */
const char *print_agent_status(int status);

/* Gets the status of an agent, based on the name/IP address */
int get_agent_status(const char *agent_name, const char *agent_ip);

/* Get information from an agent */
agent_info *get_agent_info(const char *agent_name, const char *agent_ip) __attribute__((nonnull(2)));

/* Connect to remoted to be able to send messages to the agents
 * Returns the socket on success or -1 on failure
 */
int connect_to_remoted(void);

#ifndef WIN32
/* Return the unix permission string based on the syscheck db perm string
 * agentless logs octal permissions, local syscheck decimal st_mode
 * Returns a pointer to a local static array
 */
const char *agent_file_perm(char *perm);
#endif

/* Sends a message to an agent
 * Returns -1 on error
 */
int send_msg_to_agent(int msocket, const char *msg, const char *agt_id, const char *exec) __attribute__((nonnull(2)));

#define GA_NOTACTIVE        2
#define GA_ACTIVE           3
#define GA_ALL              5
#define GA_ALL_WSTATUS      7

/* Status */
#define GA_STATUS_ACTIVE    12
#define GA_STATUS_NACTIVE   13
#define GA_STATUS_INV       14

#endif
