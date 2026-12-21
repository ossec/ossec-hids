/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "os_crypto/md5/md5_op.h"
#include "agentlessd.h"
#include <pthread.h>

/* Prototypes */
static int  save_agentless_entry(const char *host, const char *script, const char *agttype);
static int  send_intcheck_msg(const char *script, const char *host, const char *msg);
static int  send_log_msg(const char *script, const char *host, const char *msg);
static int  gen_diff_alert(const char *host, const char *script, time_t alert_diff_time);
static int  check_diff_file(const char *host, const char *script);
static FILE *open_diff_file(const char *host, const char *script);
static int  run_periodic_cmd(agentlessd_entries *entry, int test_it);

/* Global variables */
agentlessd_config lessdc;

static pthread_mutex_t lessd_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t lessd_cond = PTHREAD_COND_INITIALIZER;

typedef struct _lessd_job {
    agentlessd_entries *entry;
    int server_idx;
    struct _lessd_job *next;
} lessd_job_t;

static lessd_job_t *lessd_job_head = NULL;
static lessd_job_t *lessd_job_tail = NULL;

typedef struct _lessd_diff_lock {
    char *host;
    char *script;
    pthread_mutex_t mutex;
    struct _lessd_diff_lock *next;
} lessd_diff_lock_t;

static lessd_diff_lock_t *lessd_diff_locks = NULL;

static void lessd_lock(void)
{
    if (pthread_mutex_lock(&lessd_mutex) != 0) {
        ErrorExit("%s: ERROR: mutex lock failed.", ARGV0);
    }
}

static void lessd_unlock(void)
{
    if (pthread_mutex_unlock(&lessd_mutex) != 0) {
        ErrorExit("%s: ERROR: mutex unlock failed.", ARGV0);
    }
}

static lessd_diff_lock_t *lessd_get_diff_lock(const char *host, const char *script)
{
    lessd_diff_lock_t *it;

    lessd_lock();
    for (it = lessd_diff_locks; it; it = it->next) {
        if (strcmp(it->host, host) == 0 && strcmp(it->script, script) == 0) {
            lessd_unlock();
            return it;
        }
    }

    os_calloc(1, sizeof(lessd_diff_lock_t), it);
    os_strdup(host, it->host);
    os_strdup(script, it->script);
    if (pthread_mutex_init(&it->mutex, NULL) != 0) {
        lessd_unlock();
        ErrorExit("%s: ERROR: diff mutex init failed.", ARGV0);
    }
    it->next = lessd_diff_locks;
    lessd_diff_locks = it;
    lessd_unlock();

    return it;
}

static void lessd_diff_lock(const char *host, const char *script)
{
    lessd_diff_lock_t *lock = lessd_get_diff_lock(host, script);

    if (pthread_mutex_lock(&lock->mutex) != 0) {
        ErrorExit("%s: ERROR: diff mutex lock failed.", ARGV0);
    }
}

static void lessd_diff_unlock(const char *host, const char *script)
{
    lessd_diff_lock_t *lock = lessd_get_diff_lock(host, script);

    if (pthread_mutex_unlock(&lock->mutex) != 0) {
        ErrorExit("%s: ERROR: diff mutex unlock failed.", ARGV0);
    }
}

static void lessd_enqueue_job_locked(agentlessd_entries *entry, int server_idx)
{
    lessd_job_t *job;

    os_calloc(1, sizeof(lessd_job_t), job);
    job->entry = entry;
    job->server_idx = server_idx;
    job->next = NULL;

    if (lessd_job_tail) {
        lessd_job_tail->next = job;
        lessd_job_tail = job;
    } else {
        lessd_job_head = lessd_job_tail = job;
    }
}

static lessd_job_t *lessd_dequeue_job(void)
{
    lessd_job_t *job = NULL;

    lessd_lock();
    while (lessd_job_head == NULL) {
        pthread_cond_wait(&lessd_cond, &lessd_mutex);
    }
    job = lessd_job_head;
    lessd_job_head = job->next;
    if (!lessd_job_head) {
        lessd_job_tail = NULL;
    }
    lessd_unlock();

    return job;
}


/* Save agentless entry for the control tools to gather */
static int save_agentless_entry(const char *host, const char *script, const char *agttype)
{
    FILE *fp;
    char sys_location[1024 + 1];

    sys_location[1024] = '\0';
    snprintf(sys_location, 1024, "%s/(%s) %s",
             AGENTLESS_ENTRYDIRPATH, script, host);

    fp = fopen(sys_location, "w");
    if (fp) {
        fprintf(fp, "type: %s\n", agttype);
        fclose(fp);
    } else {
        merror(FOPEN_ERROR, ARGV0, sys_location, errno, strerror(errno));
    }

    return (0);
}

/* Send integrity checking message */
static int send_intcheck_msg(const char *script, const char *host, const char *msg)
{
    char sys_location[1024 + 1];

    sys_location[1024] = '\0';
    snprintf(sys_location, 1024, "(%s) %s->%s", script, host, SYSCHECK);

    lessd_lock();
    if (SendMSG(lessdc.queue, msg, sys_location, SYSCHECK_MQ) < 0) {
        merror(QUEUE_SEND, ARGV0);

        if ((lessdc.queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
            lessd_unlock();
            ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
        }

        /* If we reach here, we can try to send it again */
        SendMSG(lessdc.queue, msg, sys_location, SYSCHECK_MQ);
    }
    lessd_unlock();

    return (0);
}

/* Send generic log message */
static int send_log_msg(const char *script, const char *host, const char *msg)
{
    char sys_location[1024 + 1];

    sys_location[1024] = '\0';
    snprintf(sys_location, 1024, "(%s) %s->%s", script, host, SYSCHECK);

    lessd_lock();
    if (SendMSG(lessdc.queue, msg, sys_location, LOCALFILE_MQ) < 0) {
        merror(QUEUE_SEND, ARGV0);
        if ((lessdc.queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
            lessd_unlock();
            ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
        }

        /* If we reach here, we can try to send it again */
        SendMSG(lessdc.queue, msg, sys_location, LOCALFILE_MQ);
    }
    lessd_unlock();
    return (0);
}

/* Generate diffs alert */
static int gen_diff_alert(const char *host, const char *script, time_t alert_diff_time)
{
    size_t n;
    FILE *fp;
    char *tmp_str;
    char buf[2048 + 1];
    char diff_alert[4096 + 1];
    int truncated = 0;

    buf[2048] = '\0';
    diff_alert[4096] = '\0';

    snprintf(buf, 2048, "%s/%s->%s/diff.%d",
             DIFF_DIR_PATH, host, script, (int)alert_diff_time);

    fp = fopen(buf, "r");
    if (!fp) {
        merror("%s: ERROR: Unable to generate diff alert.", ARGV0);
        return (0);
    }

    n = fread(buf, 1, 2048 - 1, fp);
    if (n <= 0) {
        merror("%s: ERROR: Unable to generate diff alert (fread).", ARGV0);
        fclose(fp);
        return (0);
    } else if (n >= 2040) {
        truncated = 1;
        /* We need to clear the last newline */
        buf[n] = '\0';
        tmp_str = strrchr(buf, '\n');
        if (tmp_str) {
            *tmp_str = '\0';
        } else {
            /* Weird diff with only one large line */
            buf[256] = '\0';
        }
    } else {
        buf[n] = '\0';
    }

    if (!feof(fp)) {
        truncated = 1;
    }

    n = 0;

    /* Get up to 8 line changes */
    tmp_str = buf;

    while (tmp_str && (*tmp_str != '\0')) {
        tmp_str = strchr(tmp_str, '\n');
        if (!tmp_str) {
            break;
        } else if (n >= 7) {
            *tmp_str = '\0';
            truncated = 1;
            break;
        }
        n++;
        tmp_str++;
    }

    /* Create alert */
    snprintf(diff_alert, 4096 - 1, "ossec: agentless: Change detected:\n%s%s",
             buf, truncated ?
             "\n... diff was truncated ..." :
             "");

    snprintf(buf, 1024, "(%s) %s->agentless", script, host);

    lessd_lock();
    if (SendMSG(lessdc.queue, diff_alert, buf, LOCALFILE_MQ) < 0) {
        merror(QUEUE_SEND, ARGV0);

        if ((lessdc.queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
            lessd_unlock();
            ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
        }

        /* If we reach here, we can try to send it again */
        SendMSG(lessdc.queue, diff_alert, buf, LOCALFILE_MQ);
    }
    lessd_unlock();

    save_agentless_entry(host, script, "diff");

    fclose(fp);
    return (0);
}

/* Check if the file has changed */
static int check_diff_file(const char *host, const char *script)
{
    time_t date_of_change;
    char old_location[1024 + 1];
    char new_location[1024 + 1];
    char tmp_location[1024 + 1];
    char diff_cmd[2048 + 1];

    os_md5 md5sum_old;
    os_md5 md5sum_new;

    old_location[1024] = '\0';
    new_location[1024] = '\0';
    tmp_location[1024] = '\0';
    diff_cmd[2048] = '\0';

    snprintf(new_location, 1024, "%s/%s->%s/%s", DIFF_DIR_PATH, host, script,
             DIFF_NEW_FILE);
    snprintf(old_location, 1024, "%s/%s->%s/%s", DIFF_DIR_PATH, host, script,
             DIFF_LAST_FILE);

    /* If the file is not there, rename new location to last location */
    if (OS_MD5_File(old_location, md5sum_old, OS_TEXT) != 0) {
        if (rename(new_location, old_location) != 0) {
            merror(RENAME_ERROR, ARGV0, new_location, old_location, errno, strerror(errno));
        }
        return (0);
    }

    /* Get md5sum of the new file */
    if (OS_MD5_File(new_location, md5sum_new, OS_TEXT) != 0) {
        merror("%s: ERROR: Invalid internal state (missing '%s').",
               ARGV0, new_location);
        return (0);
    }

    /* If they match, keep the old file and remove the new */
    if (strcmp(md5sum_new, md5sum_old) == 0) {
        if ((unlink(new_location)) < 0) {
            merror("%s: ERROR: Cannot unlink %s: %s", ARGV0, new_location, strerror(errno));
        }
        return (0);
    }

    /* Save the old file at timestamp and rename new to last */
    date_of_change = File_DateofChange(old_location);
    snprintf(tmp_location, 1024, "%s/%s->%s/state.%d", DIFF_DIR_PATH, host, script,
             (int)date_of_change);

    if (rename(old_location, tmp_location) != 0) {
        merror(RENAME_ERROR, ARGV0, old_location, tmp_location, errno, strerror(errno));
        return (0);
    }
    if (rename(new_location, old_location) != 0) {
        merror(RENAME_ERROR, ARGV0, new_location, old_location, errno, strerror(errno));
        return (0);
    }

    /* Run diff */
    date_of_change = File_DateofChange(old_location);
    snprintf(diff_cmd, 2048, "diff \"%s\" \"%s\" > \"%s/%s->%s/diff.%d\" "
             "2>/dev/null",
             tmp_location, old_location,
             DIFF_DIR_PATH, host, script, (int)date_of_change);
    if (system(diff_cmd) != 256) {
        merror("%s: ERROR: Unable to run diff for %s->%s",
               ARGV0,  host, script);
        return (0);
    }

    /* Generate alert */
    gen_diff_alert(host, script, date_of_change);

    return (0);
}

/* Get the diff file */
static FILE *open_diff_file(const char *host, const char *script)
{
    FILE *fp = NULL;
    char sys_location[1024 + 1];

    sys_location[1024] = '\0';
    snprintf(sys_location, 1024, "%s/%s->%s/%s", DIFF_DIR_PATH, host, script,
             DIFF_NEW_FILE);

    fp = fopen(sys_location, "w");

    /* If we can't open, try creating the directory */
    if (!fp) {
        snprintf(sys_location, 1024, "%s/%s->%s", DIFF_DIR_PATH, host, script);
        if (IsDir(sys_location) == -1) {
            if (mkdir(sys_location, 0770) == -1) {
                merror(MKDIR_ERROR, ARGV0, sys_location, errno, strerror(errno));
                return (NULL);
            }
        }

        snprintf(sys_location, 1024, "%s/%s->%s/%s", DIFF_DIR_PATH, host,
                 script, DIFF_NEW_FILE);
        fp = fopen(sys_location, "w");
        if (!fp) {
            merror(FOPEN_ERROR, ARGV0, sys_location, errno, strerror(errno));
            return (NULL);
        }
    }

    return (fp);
}

static int run_periodic_server(agentlessd_entries *entry, int i)
{
    char *tmp_str;
    char buf[OS_SIZE_2048 + 1];
    char command[OS_SIZE_1024 + 1];
    FILE *fp;
    FILE *fp_store = NULL;
    const char *host;
    int diff_locked = 0;

    buf[0] = '\0';
    command[0] = '\0';
    command[OS_SIZE_1024] = '\0';

    if (!entry->server[i] || entry->server[i][0] == '\0') {
        return (0);
    }

    host = entry->server[i] + 1;

    if (entry->server[i][0] == 's') {
        snprintf(command, OS_SIZE_1024, "%s/%s \"use_su\" \"%s\" %s 2>&1",
                 AGENTLESSDIRPATH, entry->type, host,
                 entry->options);
    } else if (entry->server[i][0] == 'o') {
        snprintf(command, OS_SIZE_1024, "%s/%s \"use_sudo\" \"%s\" %s 2>&1",
                 AGENTLESSDIRPATH, entry->type, host,
                 entry->options);
    } else {
        snprintf(command, OS_SIZE_1024, "%s/%s \"%s\" %s 2>&1",
                 AGENTLESSDIRPATH, entry->type, host,
                 entry->options);
    }

    /* Serialize diff/state operations for the same host+script. */
    lessd_diff_lock(host, entry->type);
    diff_locked = 1;

    fp = popen(command, "r");
    if (fp) {
        while (fgets(buf, OS_SIZE_2048, fp) != NULL) {
            /* Remove newlines and carriage returns */
            tmp_str = strchr(buf, '\r');
            if (tmp_str) {
                *tmp_str = '\0';
            }
            tmp_str = strchr(buf, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            }

            if (strncmp(buf, "ERROR: ", 7) == 0) {
                merror("%s: ERROR: %s: %s: %s", ARGV0,
                       entry->type, host, buf + 7);
                lessd_lock();
                entry->error_flag++;
                lessd_unlock();
                break;
            } else if (strncmp(buf, "INFO: ", 6) == 0) {
                verbose("%s: INFO: %s: %s: %s", ARGV0,
                        entry->type, host, buf + 6);
            } else if (strncmp(buf, "FWD: ", 4) == 0) {
                tmp_str = buf + 5;
                send_intcheck_msg(entry->type, host, tmp_str);
            } else if (strncmp(buf, "LOG: ", 4) == 0) {
                tmp_str = buf + 5;
                send_log_msg(entry->type, host, tmp_str);
            } else if ((entry->state & LESSD_STATE_DIFF) &&
                       (strncmp(buf, "STORE: ", 7) == 0)) {
                if (fp_store) {
                    fclose(fp_store);
                }
                fp_store = open_diff_file(host, entry->type);
            } else if (fp_store) {
                fprintf(fp_store, "%s\n", buf);
            } else {
                debug1("%s: DEBUG: buffer: %s", ARGV0, buf);
            }
        }

        if (fp_store) {
            fclose(fp_store);
            fp_store = NULL;

            check_diff_file(host, entry->type);
        } else {
            save_agentless_entry(host, entry->type, "syscheck");
        }
        pclose(fp);
    } else {
        merror("%s: ERROR: popen failed on '%s' for '%s'.", ARGV0,
               entry->type, host);
        lessd_lock();
        entry->error_flag++;
        lessd_unlock();
    }

    if (diff_locked) {
        lessd_diff_unlock(host, entry->type);
    }

    return (0);
}

/* Run periodic commands */
static int run_periodic_cmd(agentlessd_entries *entry, int test_it)
{
    int i = 0;
    char command[OS_SIZE_1024 + 1];

    command[0] = '\0';
    command[OS_SIZE_1024] = '\0';

    while (entry->server[i]) {
        /* Ignored entry */
        if (entry->server[i][0] == '\0') {
            i++;
            continue;
        }

        /* We only test for the first server entry */
        else if (test_it) {
            int ret_code = 0;
            snprintf(command, OS_SIZE_1024,
                     "%s/%s test test >/dev/null 2>&1",
                     AGENTLESSDIRPATH, entry->type);
            ret_code = system(command);

            /* Check if the test worked */
            if (ret_code != 0) {
                if (ret_code == 32512) {
                    merror("%s: ERROR: Expect command not found (or bad "
                           "arguments) for '%s'.",
                           ARGV0, entry->type);
                }
                merror("%s: ERROR: Test failed for '%s' (%d). Ignoring.",
                       ARGV0, entry->type, ret_code / 256);
                lessd_lock();
                entry->error_flag = 99;
                lessd_unlock();
                return (-1);
            }

            verbose("%s: INFO: Test passed for '%s'.", ARGV0, entry->type);
            return (0);
        }

        run_periodic_server(entry, i);
        i++;
    }

    return (0);
}

static void *lessd_worker(void *arg)
{
    (void)arg;

    while (1) {
        lessd_job_t *job = lessd_dequeue_job();
        if (job) {
            run_periodic_server(job->entry, job->server_idx);
            lessd_lock();
            if (job->entry->inflight > 0) {
                job->entry->inflight--;
            }
            lessd_unlock();
            free(job);
        }
    }

    return (NULL);
}

/* Main agentlessd */
void Agentlessd()
{
    time_t tm;
    struct tm *p;

    int today = 0;
    int test_it = 1;
    int use_threads;

    char str[OS_SIZE_1024 + 1];

    /* Wait a few seconds to settle */
    sleep(2);
    memset(str, '\0', OS_SIZE_1024 + 1);

    /* Get current time before starting */
    tm = time(NULL);
    p = localtime(&tm);

    today = p->tm_mday;

    /* Connect to the message queue. Exit if it fails. */
    if ((lessdc.queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
        ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQUEUE);
    }

    use_threads = (lessdc.threads > 1);
    if (use_threads) {
        int t;
        for (t = 0; t < lessdc.threads; t++) {
            pthread_t tid;
            if (pthread_create(&tid, NULL, lessd_worker, NULL) != 0) {
                ErrorExit("%s: ERROR: Could not create agentless worker thread.", ARGV0);
            }
            pthread_detach(tid);
        }
        verbose("%s: INFO: Agentless worker threads: %d", ARGV0, lessdc.threads);
    }

    /* Main monitor loop */
    while (1) {
        unsigned int i = 0;
        tm = time(NULL);
        p = localtime(&tm);

        /* Day changed, deal with log files */
        if (today != p->tm_mday) {
            today = p->tm_mday;
        }

        while (lessdc.entries[i]) {
            int error_flag;
            int do_run = 0;

            lessd_lock();
            error_flag = lessdc.entries[i]->error_flag;
            if (error_flag >= 10) {
                if (error_flag != 99) {
                    lessdc.entries[i]->error_flag = 99;
                    lessd_unlock();
                    merror("%s: ERROR: Too many failures for '%s'. Ignoring it.",
                           ARGV0, lessdc.entries[i]->type);
                } else {
                    lessd_unlock();
                }

                i++;
                sleep(i);
                continue;
            }

            /* Run the check again if the frequency has elapsed */
            if ((lessdc.entries[i]->state & LESSD_STATE_PERIODIC) &&
                    ((lessdc.entries[i]->current_state +
                      lessdc.entries[i]->frequency) < tm)) {
                do_run = 1;
            }
            lessd_unlock();

            if (do_run) {
                if (use_threads && !test_it) {
                    lessd_lock();
                    if (lessdc.entries[i]->inflight == 0) {
                        int j = 0;
                        lessdc.entries[i]->inflight = 0;
                        while (lessdc.entries[i]->server[j]) {
                            if (lessdc.entries[i]->server[j][0] != '\0') {
                                lessdc.entries[i]->inflight++;
                            }
                            j++;
                        }

                        if (lessdc.entries[i]->inflight > 0) {
                            lessdc.entries[i]->current_state = tm;
                            j = 0;
                            while (lessdc.entries[i]->server[j]) {
                                if (lessdc.entries[i]->server[j][0] != '\0') {
                                    lessd_enqueue_job_locked(lessdc.entries[i], j);
                                }
                                j++;
                            }
                            pthread_cond_broadcast(&lessd_cond);
                            lessd_unlock();
                        } else {
                            lessdc.entries[i]->current_state = tm;
                            lessd_unlock();
                        }
                    } else {
                        /* previous pass still running: do not enqueue duplicates */
                        lessd_unlock();
                    }
                } else {
                    run_periodic_cmd(lessdc.entries[i], test_it);
                    if (!test_it) {
                        lessd_lock();
                        lessdc.entries[i]->current_state = tm;
                        lessd_unlock();
                    }
                }
            }

            i++;

            if (!use_threads) {
                sleep(i);
            }
        }

        /* We only check every minute */
        test_it = 0;
        sleep(60);
    }
}

