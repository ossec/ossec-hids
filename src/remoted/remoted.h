/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __LOGREMOTE_H
#define __LOGREMOTE_H

#ifndef ARGV0
#define ARGV0 "ossec-remoted"
#endif

#include <sys/resource.h>

#include "config/remote-config.h"
#include "sec.h"
#include "thread_pool.h"

/** Per-listener runtime state (one thread per listener) */
typedef struct remoted_listener {
    int sock;
    OSNetInfo *netinfo;
    OSNetInfo *tcp_netinfo;
    int m_queue;
    socklen_t peer_size;
    pthread_mutex_t mq_mutex;
    thread_pool *syslog_tcp_pool;
    time_t reject_last;            /* start of current reject-log window */
    unsigned int reject_count;     /* rejections seen in that window */
} remoted_listener;

/** Function prototypes **/

/* Read remoted config */
int RemotedConfig(const char *cfgfile, remoted *cfg);

/* Bind listener sockets before privilege drop (main thread only) */
int remoted_bind_listener(int position);

/* Compute and raise RLIMIT_NOFILE to cover one queue/rids file per agent,
 * every configured syslog TCP listener's client pool, plus
 * REMOTED_NOFILE_RESERVE (main thread only, before privilege drop)
 */
rlim_t remoted_nofile_needed(void);
void remoted_raise_nofile(void);

/* Handle Remote connections (sockets must already be bound) */
void HandleRemote(int position);

/* Handle Syslog */
void HandleSyslog(void);

/* Handle Syslog TCP */
void HandleSyslogTCP(void);

/* Handle Secure connections */
void HandleSecure(void);

/* Forward active response events */
void *AR_Forward(void *arg) __attribute__((noreturn));

/* Initialize the manager */
void manager_init(int isUpdate);

/* Wait for messages from the agent to analyze */
void *wait_for_msgs(void *none);

/* Drop the per-slot agent state after a key reload (key write lock held) */
void manager_reset_agents(void);

/* Save control messages */
void save_controlmsg(unsigned int agentid, char *msg);

/* Send message to agent on the given secure/syslog listener */
int send_msg(remoted_listener *listener, unsigned int agentid, const char *msg);

/* Initializing send_msg */
void send_msg_init(void);

void sendmsg_lock(void);
void sendmsg_unlock(void);

int check_keyupdate(void);

/* Keystore rwlock: write for OS_UpdateKeys, read for lookup/send.
 * send_msg() does not take this lock; the caller must hold a read (or write) lock.
 */
void key_lock_read(void);
void key_lock_write(void);
void key_unlock(void);

void keyupdate_init(void);

/* Thread-safe send on the listener message queue (loc = SYSLOG_MQ or SECURE_MQ) */
int remoted_send_mq_msg(remoted_listener *listener, const char *msg,
                        const char *srcip, char loc);

int remoted_send_syslog_msg(remoted_listener *listener, const char *msg,
                            const char *srcip);

/* Syslog TCP idle/dead-client policy (ANT-2026-QY1SHLVV).
 * After recv returned r_sz (<= 0) with errno err, return 1 to close the
 * client socket or 0 to keep waiting. pool_should_drop is 1 when
 * thread_pool_should_drop_idle() claimed a slot for a queued client.
 */
int syslog_tcp_should_close_on_recv(int r_sz, int err, int pool_should_drop);

/* Drain every complete TCP syslog line from storage_buffer, strip CR and
 * leading <PRI>, and keep any incomplete tail at the front. send_fn returns
 * <0 to stop. Returns 0 on success or -1 if send_fn failed.
 * ANT-2026-2BEPXI8W.
 */
int syslog_tcp_drain_complete_lines(char *storage_buffer, size_t *sb_used,
                                    int (*send_fn)(const char *msg, void *ctx),
                                    void *ctx);

/* Skip the rest of a TCP syslog line that overflowed storage_buffer. While
 * *skip_to_nl is set, everything up to and including the first newline is
 * discarded; the flag is cleared once that newline was seen.
 */
void syslog_tcp_skip_to_newline(char *storage_buffer, size_t *sb_used,
                                int *skip_to_nl);

/* Rate limit logging of input rejected before authentication.
 * Returns 1 if the caller should log the rejection, 0 if it was only counted.
 * Uses remoted_self: call from the listener thread only.
 */
int remoted_log_reject(void);

/** Global variables **/

extern keystore keys;
extern remoted logr;
extern remoted_listener remoted_listeners[REMOTE_LISTENERS_MAX];
extern __thread remoted_listener *remoted_self;
/* Set in HandleSecure(); used by AR_Forward and wait_for_msgs */
extern remoted_listener *remoted_secure_listener;

extern volatile sig_atomic_t remoted_shutting_down;
extern volatile sig_atomic_t remoted_force_exit;

#define REMOTED_SHUTDOWN_POOL_TIMEOUT 60
#define REMOTED_REJECT_LOG_INTERVAL 60
#define REMOTED_REJECT_LOG_BURST 20
/* Open files left for everything except agent counters and syslog TCP pools */
#define REMOTED_NOFILE_RESERVE 1024
#define REMOTED_SYSLOG_TCP_WORKERS_MIN 1
#define REMOTED_SYSLOG_TCP_WORKERS_MAX 64
#define REMOTED_SYSLOG_TCP_TASKS_MIN 1
#define REMOTED_SYSLOG_TCP_TASKS_MAX 1024

void remoted_request_shutdown(int sig);
void remoted_close_listeners(void);
int remoted_wait_for_shutdown(void);
void remoted_destroy_tcp_pools(void);

#endif /* __LOGREMOTE_H */
