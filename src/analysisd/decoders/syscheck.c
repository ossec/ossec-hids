/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Syscheck decoder */

#include "eventinfo.h"
#include "os_regex/os_regex.h"
#include "config.h"
#include "alerts/alerts.h"
#include "decoder.h"
#include "fim_sum_op.h"
#include "read-agents.h"
#include "syscheck_db_entry.h"

#ifdef SQLITE_ENABLED
#include <sqlite3.h>
#endif

typedef struct __sdb {
    char buf[OS_MAXSTR + 1];
    char comment[OS_MAXSTR + 1];

    char size[OS_FLSIZE + 1];
    char perm[OS_FLSIZE + 1];
    char owner[OS_FLSIZE + 1];
    char gowner[OS_FLSIZE + 1];
    char md5[OS_FLSIZE + 1];
    char sha1[OS_FLSIZE + 1];
    char sha256[OS_FLSIZE + 1];
    char attrs[OS_FLSIZE + 1];
    char mtime[OS_FLSIZE + 1];
    char inode[OS_FLSIZE + 1];

    int db_err;

    /* Decoder of the event being decoded (one of sk_dec_*) */
    OSDecoderInfo  *syscheck_dec;

    /* File search variables */
    fpos_t init_pos;

} _sdb; /* per-thread working buffers */

/* Per-thread comment/decode buffers (safe under parallel decode workers). */
static __thread _sdb sdb;

/*
 * Shared agent integrity DB table — process-global so concurrent syscheck
 * workers serialize FILE* / hash-index mutations for the same agent.
 */
static char sk_agent_cp[MAX_AGENTS + 1][1];
static char sk_agent_maint[MAX_AGENTS + 1][1];
static char sk_agent_has_db_start[MAX_AGENTS + 1];
static time_t sk_agent_maint_checked[MAX_AGENTS + 1];
static time_t sk_agent_maint_warn_last[MAX_AGENTS + 1];
static char *sk_agent_ips[MAX_AGENTS + 1];
static FILE *sk_agent_fps[MAX_AGENTS + 1];
static OSHash *sk_agent_index[MAX_AGENTS + 1];
/* Set when an entry could not be indexed, so an index miss proves nothing. */
static int sk_agent_index_incomplete[MAX_AGENTS + 1];
static off_t sk_agent_size[MAX_AGENTS + 1];
static time_t sk_agent_mtime[MAX_AGENTS + 1];
static long sk_agent_mtime_nsec[MAX_AGENTS + 1];
static char sk_agent_stat_valid[MAX_AGENTS + 1];

/*
 * One decoder per syscheck event type. An event keeps pointing at its decoder
 * after it left the decode thread (rule matching reads the id later on), so
 * these are shared and never written once SyscheckInit() has created them.
 */
static OSDecoderInfo *sk_dec_mod;
static OSDecoderInfo *sk_dec_mod2;
static OSDecoderInfo *sk_dec_mod3;
static OSDecoderInfo *sk_dec_new;
static OSDecoderInfo *sk_dec_del;

#ifdef OSSEC_SYSCHECK_TEST
/* Count DB_SearchLinear entries for ANT-2026-8STI0Q1E regressions. */
unsigned int __db_search_linear_calls;
#endif
#ifndef WIN32
static pthread_mutex_t sk_table_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t sk_agent_mutex[MAX_AGENTS + 1];
static pthread_mutex_t sk_maint_mutex = PTHREAD_MUTEX_INITIALIZER;
static int sk_shared_ready = 0;
#else
static int sk_decoders_ready = 0;
#endif

/* Extract a token from a string */
char *extract_token(const char *s, char *delim, int position) {
    int count = 0;
    char tmp[OS_MAXSTR + 1];
    char *token;
    char *saveptr = NULL;
    strncpy(tmp,s, OS_MAXSTR);
    token = strtok_r(tmp, delim, &saveptr);
    while (token != NULL) {
        count++;
        token = strtok_r(NULL, delim, &saveptr);
        if (count == position) {
            return(token);
        }
    }
    return(NULL);
}


/* Validate a MD5 string format */
int validate_md5(char *s) {
    unsigned int i;
    char *hex_chars = "abcdefABCDEF0123456789";
    if (strlen(s) != 32) {
        return(0);
    }
    for (i = 0; i < strlen(s); i++) {
        if (!strchr(hex_chars, s[i])) return(0);
    }
    return(1);
}


static OSDecoderInfo *SyscheckNewDecoder(const char *id_name)
{
    OSDecoderInfo *dec;

    os_calloc(1, sizeof(OSDecoderInfo), dec);
    dec->id = getDecoderfromlist(id_name);
    dec->name = SYSCHECK_MOD;
    dec->type = OSSEC_RL;
    dec->fts = 0;

    return (dec);
}

static void SyscheckCreateDecoders(void)
{
    sk_dec_mod = SyscheckNewDecoder(SYSCHECK_MOD);
    sk_dec_mod2 = SyscheckNewDecoder(SYSCHECK_MOD2);
    sk_dec_mod3 = SyscheckNewDecoder(SYSCHECK_MOD3);
    sk_dec_new = SyscheckNewDecoder(SYSCHECK_NEW);
    sk_dec_del = SyscheckNewDecoder(SYSCHECK_DEL);
}

/* Initialize the necessary information to process the syscheck information */
void SyscheckInit()
{
    int i = 0;

    sdb.db_err = 0;

    /* Clear per-thread working buffers */
    memset(sdb.buf, '\0', OS_MAXSTR + 1);
    memset(sdb.comment, '\0', OS_MAXSTR + 1);

    memset(sdb.size, '\0', OS_FLSIZE + 1);
    memset(sdb.perm, '\0', OS_FLSIZE + 1);
    memset(sdb.owner, '\0', OS_FLSIZE + 1);
    memset(sdb.gowner, '\0', OS_FLSIZE + 1);
    memset(sdb.md5, '\0', OS_FLSIZE + 1);
    memset(sdb.sha1, '\0', OS_FLSIZE + 1);
    memset(sdb.sha256, '\0', OS_FLSIZE + 1);
    memset(sdb.attrs, '\0', OS_FLSIZE + 1);
    memset(sdb.mtime, '\0', OS_FLSIZE + 1);
    memset(sdb.inode, '\0', OS_FLSIZE + 1);

#ifndef WIN32
    /* Shared agent table + locks + decoders: once per process (workers each call Init). */
    os_mutex_lock(&sk_table_mutex);
    if (!sk_shared_ready) {
        for (i = 0; i <= MAX_AGENTS; i++) {
            sk_agent_ips[i] = NULL;
            sk_agent_fps[i] = NULL;
            sk_agent_index[i] = NULL;
            sk_agent_index_incomplete[i] = 0;
            sk_agent_size[i] = 0;
            sk_agent_mtime[i] = 0;
            sk_agent_mtime_nsec[i] = 0;
            sk_agent_stat_valid[i] = 0;
            sk_agent_cp[i][0] = '0';
            sk_agent_maint[i][0] = '?';
            sk_agent_has_db_start[i] = 0;
            sk_agent_maint_checked[i] = 0;
            sk_agent_maint_warn_last[i] = 0;
            os_mutex_init(&sk_agent_mutex[i], NULL);
        }
        SyscheckCreateDecoders();
        sk_shared_ready = 1;
    }
    os_mutex_unlock(&sk_table_mutex);
#else
    for (i = 0; i <= MAX_AGENTS; i++) {
        sk_agent_ips[i] = NULL;
        sk_agent_fps[i] = NULL;
        sk_agent_index[i] = NULL;
        sk_agent_index_incomplete[i] = 0;
        sk_agent_size[i] = 0;
        sk_agent_mtime[i] = 0;
        sk_agent_mtime_nsec[i] = 0;
        sk_agent_stat_valid[i] = 0;
        sk_agent_cp[i][0] = '0';
        sk_agent_maint[i][0] = '?';
        sk_agent_has_db_start[i] = 0;
        sk_agent_maint_checked[i] = 0;
        sk_agent_maint_warn_last[i] = 0;
    }
    if (!sk_decoders_ready) {
        SyscheckCreateDecoders();
        sk_decoders_ready = 1;
    }
#endif

    sdb.syscheck_dec = sk_dec_mod;

    debug1("%s: SyscheckInit completed.", ARGV0);
    return;
}

/* Check if the db is completed for that specific agent */
#define DB_IsCompleted(x) (sk_agent_cp[x][0] == '1')?1:0

/* FIM maintenance: cache "on" briefly; never trust cached "off" (enable edge). */
static int DB_IsMaintenance(int agent_id, const char *location)
{
    time_t now = time(NULL);
    syscheck_maint_info info;
    int on;
    char prev;

#ifndef WIN32
    os_mutex_lock(&sk_maint_mutex);
#endif

    prev = sk_agent_maint[agent_id][0];

    /* Only skip disk I/O when we recently confirmed maintenance is ON. */
    if (prev == '1' &&
            sk_agent_maint_checked[agent_id] != 0 &&
            (now - sk_agent_maint_checked[agent_id]) < 2) {
#ifndef WIN32
        os_mutex_unlock(&sk_maint_mutex);
#endif
        return 1;
    }

    on = syscheck_maint_get_location(location, &info) ? 1 : 0;

    if (prev == '?' || (on && prev != '1') || (!on && prev == '1')) {
        if (on || prev == '1') {
            merror("%s: INFO: Syscheck maintenance mode %s for '%s'.",
                   ARGV0, on ? "enabled" : "disabled", location);
        }
    }

    if (on && info.enabled_at > 0 &&
            (now - info.enabled_at) >= SYSCHECK_MAINT_WARN_AFTER) {
        if (sk_agent_maint_warn_last[agent_id] == 0 ||
                (now - sk_agent_maint_warn_last[agent_id]) >=
                SYSCHECK_MAINT_WARN_INTERVAL) {
            merror("%s: WARN: Syscheck maintenance mode still enabled for '%s' "
                   "for %ld hours; FIM changes are silently accepted.",
                   ARGV0, location,
                   (long)((now - info.enabled_at) / 3600));
            sk_agent_maint_warn_last[agent_id] = now;
        }
    }

    sk_agent_maint[agent_id][0] = on ? '1' : '0';
    sk_agent_maint_checked[agent_id] = now;

#ifndef WIN32
    os_mutex_unlock(&sk_maint_mutex);
#endif
    return on;
}

/* Serialize silent_updates accounting with scan start/completion updates. */
static void DB_BumpSilent(const char *location)
{
#ifndef WIN32
    os_mutex_lock(&sk_maint_mutex);
#endif
    syscheck_maint_bump_silent_location(location);
#ifndef WIN32
    os_mutex_unlock(&sk_maint_mutex);
#endif
}

/* Keep a copy of the "+++sum" db line prefix in its index entry. One entry is
 * kept per file name an agent reports, so only use the memory the sum needs. */
static void DB_SetEntrySum(sk_db_entry *ent, const char *prefix_sum)
{
    free(ent->prefix_sum);
    ent->prefix_sum = NULL;
    os_strdup(prefix_sum, ent->prefix_sum);
}

/* Forward declaration for write-site stat tracking. */
static void DB_RecordStat(int agent_id, FILE *fp);

/* Quietly comment the old DB line and append the new checksum (new baseline). */
static int DB_QuietUpdate(int agent_id, const char *f_name, const char *c_sum,
                          Eventinfo *lf, FILE *fp, sk_db_entry *db_entry,
                          int log_maint)
{
    char new_prefix[OS_MAXSTR + 1];
    fpos_t new_pos;

    if (fsetpos(fp, &sdb.init_pos) != 0) {
        merror("%s: Error handling integrity database (fsetpos).", ARGV0);
        lf->data = NULL;
        return (0);
    }
    if (fputc('#', fp) == EOF) {
        merror("%s: Error handling integrity database (fputc).", ARGV0);
        lf->data = NULL;
        return (0);
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        merror("%s: Error handling integrity database (fseek).", ARGV0);
        lf->data = NULL;
        return (0);
    }
    if (fgetpos(fp, &new_pos) != 0) {
        merror("%s: Error handling integrity database (fgetpos).", ARGV0);
        lf->data = NULL;
        return (0);
    }
    snprintf(new_prefix, sizeof(new_prefix), "+++%s", c_sum);
    if (fprintf(fp, "+++%s !%ld %s\n", c_sum, (long int)lf->time, f_name) < 0 ||
            fflush(fp) != 0) {
        merror("%s: Error handling integrity database (write).", ARGV0);
        lf->data = NULL;
        return (0);
    }
    DB_RecordStat(agent_id, fp);
    if (db_entry) {
        db_entry->pos = new_pos;
        DB_SetEntrySum(db_entry, new_prefix);
    }
    if (log_maint && lf->location) {
        syscheck_maint_log_accept(lf->location, "modify", f_name);
        DB_BumpSilent(lf->location);
        debug1("%s: Maintenance accept modify '%s' from '%s'.",
               ARGV0, f_name, lf->location);
    }
    lf->data = NULL;
    return (0);
}
static void __setcompleted(const char *agent)
{
    FILE *fp;

    /* Get agent file */
    snprintf(sdb.buf, OS_FLSIZE , "%s/.%s.cpt", SYSCHECK_DIR, agent);

    fp = fopen(sdb.buf, "w");
    if (fp) {
        fprintf(fp, "#!X");
        fclose(fp);
    }
}

static int __iscompleted(const char *agent)
{
    FILE *fp;

    /* Get agent file */
    snprintf(sdb.buf, OS_FLSIZE , "%s/.%s.cpt", SYSCHECK_DIR, agent);

    fp = fopen(sdb.buf, "r");
    if (fp) {
        fclose(fp);
        return (1);
    }
    return (0);
}

/* Set the database of a specific agent as completed */
static void DB_SetCompleted(const Eventinfo *lf)
{
    int i = 0;

#ifndef WIN32
    os_mutex_lock(&sk_table_mutex);
#endif

    /* Find file pointer */
    while (sk_agent_ips[i] != NULL &&  i < MAX_AGENTS) {
        if (strcmp(sk_agent_ips[i], lf->location) == 0) {
            /* Return if already set as completed */
            if (DB_IsCompleted(i)) {
#ifndef WIN32
                os_mutex_unlock(&sk_table_mutex);
#endif
                return;
            }

#ifndef WIN32
            os_mutex_lock(&sk_agent_mutex[i]);
            os_mutex_unlock(&sk_table_mutex);
#endif
            __setcompleted(lf->location);

            /* Set as completed in memory */
            sk_agent_cp[i][0] = '1';
#ifndef WIN32
            os_mutex_unlock(&sk_agent_mutex[i]);
#endif
            return;
        }

        i++;
    }

#ifndef WIN32
    os_mutex_unlock(&sk_table_mutex);
#endif
}


/* Open the integrity db of an agent for read/write, creating it if needed. */
static FILE *DB_Open(const char *agent)
{
    FILE *fp;
    char path[OS_FLSIZE + 1];

    /* Get agent file */
    snprintf(path, sizeof(path), "%s/%s", SYSCHECK_DIR, agent);

    /* r+ to read and write. Do not truncate */
    fp = fopen(path, "r+");
    if (!fp) {
        /* Try opening with a w flag, file probably does not exist */
        fp = fopen(path, "w");
        if (fp) {
            fclose(fp);
            fp = fopen(path, "r+");
        }
    }

    if (!fp) {
        merror("%s: Unable to open '%s'", ARGV0, path);
    }

    return (fp);
}

/* Drop the in-memory index of an agent (rebuilt by DB_BuildIndex). */
static void DB_FreeIndex(int agent_id)
{
    unsigned int ti;
    OSHashNode *curr;

    if (!sk_agent_index[agent_id]) {
        return;
    }

    /* Free payload before OSHash_Free (which frees keys/nodes only). */
    for (ti = 0; ti <= sk_agent_index[agent_id]->rows; ti++) {
        for (curr = sk_agent_index[agent_id]->table[ti]; curr; curr = curr->next) {
            free(curr->data);
            curr->data = NULL;
        }
    }

    OSHash_Free(sk_agent_index[agent_id]);
    sk_agent_index[agent_id] = NULL;
    sk_agent_index_incomplete[agent_id] = 0;
}

/* Forget what is cached for an agent whose db was cleared or removed behind
 * our back (syscheck_control -u, manage_agents -r). analysisd is the only
 * writer and only ever grows the file, so a file that shrank since we last
 * wrote it, or that has no link left, is a new database: drop the index,
 * re-read the completed marker and reopen the path if it was unlinked.
 * Called with sk_agent_mutex[agent_id] held.
 */
static long DB_StatMtimeNsec(const struct stat *st)
{
#if defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    return (long)st->st_mtim.tv_nsec;
#elif defined(__APPLE__)
    return (long)st->st_mtimespec.tv_nsec;
#else
    (void)st;
    return (0);
#endif
}

static void DB_RecordStat(int agent_id, FILE *fp)
{
    struct stat st;

    if (!fp || fstat(fileno(fp), &st) != 0) {
        return;
    }
    /* Never snapshot a concurrent external unlink or truncation as our own
     * state; preserve the previous size so DB_CheckReplaced() reloads. */
    if (st.st_nlink == 0 ||
            (sk_agent_stat_valid[agent_id] && st.st_size < sk_agent_size[agent_id])) {
        return;
    }
    sk_agent_size[agent_id] = st.st_size;
    sk_agent_mtime[agent_id] = st.st_mtime;
    sk_agent_mtime_nsec[agent_id] = DB_StatMtimeNsec(&st);
    sk_agent_stat_valid[agent_id] = 1;
}

/*
 * Check whether the open db file was unlinked, truncated (syscheck_control -u),
 * or modified in place (syscheck_control -z / -Z). Drop the cached index so
 * analysisd reloads the updated rows on the next event.
 * Called with sk_agent_mutex[agent_id] held.
 */
static void DB_CheckReplaced(int agent_id, const char *agent)
{
    struct stat st;
    FILE *fp;
    int replaced = 0;
    int modified = 0;
    long cur_nsec;

    if (!sk_agent_fps[agent_id]) {
        sk_agent_fps[agent_id] = DB_Open(agent);
        return;
    }

    if (fstat(fileno(sk_agent_fps[agent_id]), &st) != 0) {
        return;
    }

    cur_nsec = DB_StatMtimeNsec(&st);
    if (st.st_nlink == 0 || st.st_size < sk_agent_size[agent_id]) {
        replaced = 1;
    } else if (sk_agent_stat_valid[agent_id] &&
               (st.st_size != sk_agent_size[agent_id] ||
                st.st_mtime != sk_agent_mtime[agent_id] ||
                cur_nsec != sk_agent_mtime_nsec[agent_id])) {
        modified = 1;
    }

    if (!replaced && !modified) {
        return;
    }

    merror("%s: INFO: Integrity database of '%s' was %s, reloading it.",
           ARGV0, agent,
           st.st_nlink == 0 ? "removed" : (replaced ? "cleared" : "modified"));

    DB_FreeIndex(agent_id);
    sk_agent_size[agent_id] = 0;
    sk_agent_mtime[agent_id] = 0;
    sk_agent_mtime_nsec[agent_id] = 0;
    sk_agent_stat_valid[agent_id] = 0;
    sk_agent_cp[agent_id][0] = __iscompleted(agent) ? '1' : '0';

    if (st.st_nlink == 0) {
        fp = DB_Open(agent);
        if (fp) {
            fclose(sk_agent_fps[agent_id]);
            sk_agent_fps[agent_id] = fp;
        }
    } else {
        clearerr(sk_agent_fps[agent_id]);
    }
}


/* Return the file pointer to be used to verify the integrity.
 * On success (non-WIN32), the matching sk_agent_mutex[agent_id] is held;
 * caller must unlock it when finished with FILE I/O.
 */
static FILE *DB_File(const char *agent, int *agent_id)
{
    int i = 0;
    const char *paren = strchr(agent, ')');
    /* Remoted builds "(name) ip->module". Anchor after ')' so a name that
     * itself contains "->" is not mistaken for remoted's separator; do not
     * use the last "->" or "(name) ip->x->syscheck" would take a slot.
     */
    const char *sk_name = paren ? strstr(paren, "->") : strstr(agent, "->");

    /* Everything after remoted's "->" is chosen by the agent. Each distinct
     * location takes one of MAX_AGENTS slots and an open database for good,
     * so only the names syscheckd really sends get one; otherwise one agent
     * can fill the table.
     */
    if (sk_name && strcmp(sk_name + 2, SYSCHECK) != 0 &&
            strcmp(sk_name + 2, SYSCHECK_REG) != 0) {
        merror("%s: Ignoring integrity event from unexpected location '%s'.",
               ARGV0, agent);
        return (NULL);
    }

#ifndef WIN32
    os_mutex_lock(&sk_table_mutex);
#endif

    /* Find file pointer */
    while (sk_agent_ips[i] != NULL  &&  i < MAX_AGENTS) {
        if (strcmp(sk_agent_ips[i], agent) == 0) {
#ifndef WIN32
            os_mutex_lock(&sk_agent_mutex[i]);
            os_mutex_unlock(&sk_table_mutex);
#endif
            DB_CheckReplaced(i, agent);

            if (!sk_agent_fps[i]) {
#ifndef WIN32
                os_mutex_unlock(&sk_agent_mutex[i]);
#endif
                return (NULL);
            }

            /* Point to the beginning of the file */
            clearerr(sk_agent_fps[i]);
            fseek(sk_agent_fps[i], 0, SEEK_SET);
            *agent_id = i;
            return (sk_agent_fps[i]);
        }

        i++;
    }

    /* If here, our agent wasn't found */
    if (i == MAX_AGENTS) {
#ifndef WIN32
        os_mutex_unlock(&sk_table_mutex);
#endif
        merror("%s: Unable to open integrity file. Increase MAX_AGENTS.", ARGV0);
        return (NULL);
    }

    os_strdup(agent, sk_agent_ips[i]);

    sk_agent_fps[i] = DB_Open(agent);
    if (!sk_agent_fps[i]) {
        free(sk_agent_ips[i]);
        sk_agent_ips[i] = NULL;
#ifndef WIN32
        os_mutex_unlock(&sk_table_mutex);
#endif
        return (NULL);
    }

    /* Return the opened pointer (the beginning of it) */
    fseek(sk_agent_fps[i], 0, SEEK_SET);
    *agent_id = i;

    /* Check if the agent was completed */
    if (__iscompleted(agent)) {
        sk_agent_cp[i][0] = '1';
    }

#ifndef WIN32
    os_mutex_lock(&sk_agent_mutex[i]);
    os_mutex_unlock(&sk_table_mutex);
#endif

    return (sk_agent_fps[i]);
}

static int DB_IsRegistryLocation(const char *location)
{
    const char *paren = strchr(location, ')');
    const char *sk_name = paren ? strstr(paren, "->") : strstr(location, "->");

    if (sk_name) {
        return (strcmp(sk_name + 2, SYSCHECK_REG) == 0);
    }
    return (strcmp(location, SYSCHECK_REG) == 0);
}

/* Record that a syscheck scan started for this agent. If FIM maintenance
 * mode is waiting for a post-end baseline scan (#2508), advance pending_end
 * from WAIT to ACTIVE so this scan's completion will clear maintenance.
 */
static void DB_HandleScanStart(const Eventinfo *lf)
{
    FILE *fp;
    int agent_id = -1;
    syscheck_maint_info minfo;

    if (DB_IsRegistryLocation(lf->location)) {
        return;
    }

    /* Validate location and ensure a table slot exists before the first diff.
     * Keep sk_agent_mutex[agent_id] held across sk_maint_mutex (matching the
     * lock order used by DB_Search -> DB_IsMaintenance) so per-agent scan
     * start/completion and silent-update accounting stay serialized.
     */
    fp = DB_File(lf->location, &agent_id);
    if (!fp) {
        return;
    }

#ifndef WIN32
    os_mutex_lock(&sk_maint_mutex);
#endif
    sk_agent_has_db_start[agent_id] = 1;
    if (syscheck_maint_get_location(lf->location, &minfo) &&
            minfo.pending_end == SYSCHECK_MAINT_PENDING_WAIT) {
        if (syscheck_maint_set_pending_end_location(
                    lf->location, SYSCHECK_MAINT_PENDING_ACTIVE)) {
            debug1("%s: DEBUG: Post-maintenance baseline scan started for '%s'.",
                   ARGV0, lf->location);
        }
    }
#ifndef WIN32
    os_mutex_unlock(&sk_maint_mutex);
    os_mutex_unlock(&sk_agent_mutex[agent_id]);
#endif
}

/* Handle syscheck-db-completed. Only clear FIM maintenance mode when a scan
 * that started after '-M end' finishes (or for legacy agents that never send
 * HC_SK_DB_START), preventing an in-flight pre-end scan from clearing
 * maintenance prematurely (#2508).
 */
static void DB_HandleScanCompleted(const Eventinfo *lf)
{
    int agent_id = -1;
    int match_ids[2];
    int match_count = 0;
    int i;
    int has_start = 0;
    char maint_path[OS_FLSIZE + 1];
    char slot_path[OS_FLSIZE + 1];
    syscheck_maint_info minfo;

    DB_SetCompleted(lf);

    /* On Windows, os_winreg_check() sends HC_SK_DB_COMPLETED on the
     * syscheck-registry location before run_dbcheck() scans files. Only the
     * main syscheck completion ends maintenance mode.
     */
    if (DB_IsRegistryLocation(lf->location)) {
        return;
    }

    syscheck_maint_path_from_location(lf->location, maint_path,
                                      sizeof(maint_path));

#ifndef WIN32
    os_mutex_lock(&sk_table_mutex);
#endif
    for (i = 0; sk_agent_ips[i] != NULL && i < MAX_AGENTS; i++) {
        if (strcmp(sk_agent_ips[i], lf->location) == 0) {
            agent_id = i;
        }
        if (match_count < 2) {
            syscheck_maint_path_from_location(sk_agent_ips[i], slot_path,
                                              sizeof(slot_path));
            if (strcmp(slot_path, maint_path) == 0) {
                match_ids[match_count++] = i;
            }
        }
    }
#ifndef WIN32
    if (agent_id >= 0) {
        os_mutex_lock(&sk_agent_mutex[agent_id]);
    }
    os_mutex_unlock(&sk_table_mutex);
#endif

#ifndef WIN32
    os_mutex_lock(&sk_maint_mutex);
#endif
    if (agent_id >= 0) {
        has_start = sk_agent_has_db_start[agent_id];
    }

    if (syscheck_maint_get_location(lf->location, &minfo) &&
            minfo.pending_end) {
        if (minfo.pending_end == SYSCHECK_MAINT_PENDING_ACTIVE || !has_start) {
            if (syscheck_maint_clear_location(lf->location)) {
                for (i = 0; i < match_count; i++) {
                    sk_agent_maint[match_ids[i]][0] = '0';
                    sk_agent_maint_checked[match_ids[i]] = 0;
                }
                merror("%s: INFO: Syscheck maintenance mode ended for '%s' "
                       "after baseline scan.", ARGV0, lf->location);
            }
        } else {
            merror("%s: INFO: Ignoring pre-end syscheck-db-completed for "
                   "'%s'; waiting for post-end baseline scan.",
                   ARGV0, lf->location);
        }
    }
#ifndef WIN32
    os_mutex_unlock(&sk_maint_mutex);
    if (agent_id >= 0) {
        os_mutex_unlock(&sk_agent_mutex[agent_id]);
    }
#endif
}

/* Parse a syscheck db line and return the filename within line_buf. */
static int DB_ParseEntryFilename(char *line_buf, char **fname_out)
{
    char *saved_name;

    if (line_buf[0] == '\n' || line_buf[0] == '#') {
        return (-1);
    }

    saved_name = strchr(line_buf, ' ');
    if (saved_name == NULL) {
        return (-1);
    }

    *saved_name = '\0';
    saved_name++;

    if (*saved_name == '!') {
        saved_name = strchr(saved_name, ' ');
        if (saved_name == NULL) {
            return (-1);
        }
        saved_name++;
    }

    if (saved_name[0] != '\0' && saved_name[strlen(saved_name) - 1] == '\n') {
        saved_name[strlen(saved_name) - 1] = '\0';
    }

    *fname_out = saved_name;
    return (0);
}

/* Build an in-memory index for O(1) syscheck db lookups per agent. */
static void DB_BuildIndex(int agent_id, FILE *fp)
{
    fpos_t line_pos;
    char line_copy[OS_MAXSTR + 1];

    if (sk_agent_index[agent_id] != NULL) {
        return;
    }

    sk_agent_index[agent_id] = OSHash_Create();
    if (!sk_agent_index[agent_id]) {
        merror("%s: Unable to create syscheck index for agent.", ARGV0);
        return;
    }

    if (!OSHash_setSize(sk_agent_index[agent_id], 4096)) {
        merror("%s: Unable to size syscheck index for agent.", ARGV0);
    }

    fseek(fp, 0, SEEK_SET);
    for (;;) {
        char *fname;
        sk_db_entry *ent;
        int pos_ok;

        pos_ok = (fgetpos(fp, &line_pos) == 0);
        if (!pos_ok) {
            /* Positioning failed: remaining rows are not indexed. */
            sk_agent_index_incomplete[agent_id] = 1;
            break;
        }
        if (fgets(sdb.buf, OS_MAXSTR, fp) == NULL) {
            break;
        }

        if (sdb.buf[0] == '\n' || sdb.buf[0] == '#') {
            continue;
        }

        strncpy(line_copy, sdb.buf, OS_MAXSTR);
        line_copy[OS_MAXSTR] = '\0';
        if (DB_ParseEntryFilename(line_copy, &fname) != 0) {
            continue;
        }

        ent = (sk_db_entry *)OSHash_Get(sk_agent_index[agent_id], fname);
        if (!ent) {
            ent = (sk_db_entry *)calloc(1, sizeof(sk_db_entry));
            if (!ent) {
                sk_agent_index_incomplete[agent_id] = 1;
                continue;
            }
            if (OSHash_Add(sk_agent_index[agent_id], fname, ent) != 2) {
                sk_agent_index_incomplete[agent_id] = 1;
                free(ent);
                continue;
            }
        }

        ent->pos = line_pos;
        DB_SetEntrySum(ent, line_copy);
    }

    /* A read error leaves the tail of the file unindexed. */
    if (ferror(fp)) {
        sk_agent_index_incomplete[agent_id] = 1;
    }

    fseek(fp, 0, SEEK_SET);
    DB_RecordStat(agent_id, fp);
}


/* Return an existing index entry or allocate one when the index is available. */
static sk_db_entry *DB_GetOrCreateIndexEntry(int agent_id, const char *f_name)
{
    sk_db_entry *ent;

    if (!sk_agent_index[agent_id]) {
        return (NULL);
    }

    ent = (sk_db_entry *)OSHash_Get(sk_agent_index[agent_id], f_name);
    if (ent) {
        return (ent);
    }

    ent = (sk_db_entry *)calloc(1, sizeof(sk_db_entry));
    if (!ent) {
        sk_agent_index_incomplete[agent_id] = 1;
        return (NULL);
    }

    if (OSHash_Add(sk_agent_index[agent_id], f_name, ent) != 2) {
        sk_agent_index_incomplete[agent_id] = 1;
        free(ent);
        return (NULL);
    }

    return (ent);
}

/* Process a located syscheck db entry. sdb.buf holds the prefix sum and
 * sdb.init_pos points at the line in fp. Returns 0 if checksum matched,
 * 1 if a change alert was generated. */
static int DB_ProcessFoundEntry(int agent_id, const char *f_name,
                                const char *c_sum, Eventinfo *lf, FILE *fp,
                                sk_db_entry *db_entry, int maintenance)
{
    int p = 0;
    /* "!+++" marks new files reported as changed (#1831); classic rows use
     * a 3-character change counter (!++, !!+, !!!, !!?). */
    int new_marker = (strncmp(sdb.buf, "!+++", 4) == 0);
    char *saved_sum = sdb.buf + (new_marker ? 4 : 3);
    char kept_sum[OS_MAXSTR + 1];

    /* Where the agent has no hash (xxx), carry the last known one, or the
     * next real hash would have nothing to compare to. ANT-2026-YO3OMSC0. */
    c_sum = fim_sum_keep_hashes(saved_sum, c_sum, kept_sum, sizeof(kept_sum));

    /* Checksum match, we can just return and keep going */
    if (strcmp(saved_sum, c_sum) == 0) {
        lf->data = NULL;
        return (0);
    }

    /* Placeholder-only hash transitions (xxx -> real) are not integrity
     * events; update the DB quietly so future scans stay clean (#1590/#1704). */
    if (!fim_sum_has_real_change(saved_sum, c_sum)) {
        return DB_QuietUpdate(agent_id, f_name, c_sum, lf, fp, db_entry, 0);
    }

    /* During FIM maintenance, accept the new checksum as baseline with no alert. */
    if (maintenance) {
        return DB_QuietUpdate(agent_id, f_name, c_sum, lf, fp, db_entry, 1);
    }




    /* If we reached here, the checksum of the file has changed */
    if (!new_marker && saved_sum[-3] == '!') {
        p++;
        if (saved_sum[-2] == '!') {
            p++;
            if (saved_sum[-1] == '!') {
                p++;
            } else if (saved_sum[-1] == '?') {
                p += 2;
            }
        }
    }

    /* Check the number of changes */
    if (!Config.syscheck_auto_ignore) {
        sdb.syscheck_dec = sk_dec_mod;
    } else {
        switch (p) {
            case 0:
                sdb.syscheck_dec = sk_dec_mod;
                break;

            case 1:
                sdb.syscheck_dec = sk_dec_mod2;
                break;

            case 2:
                sdb.syscheck_dec = sk_dec_mod3;
                break;

            default:
                lf->data = NULL;
                return (0);
                break;
        }
    }

    /* Add new checksum to the database */
    /* Commenting the file entry and adding a new one later */
    if (fsetpos(fp, &sdb.init_pos)) {
        merror("%s: Error handling integrity database (fsetpos).", ARGV0);
        return (0);
    }
    fputc('#', fp);

    /* Add the new entry at the end of the file */
    {
        char new_prefix[OS_MAXSTR + 1];
        fpos_t new_pos;

        if (fseek(fp, 0, SEEK_END) != 0) {
            merror("%s: Error handling integrity database (fseek).", ARGV0);
            lf->data = NULL;
            return (0);
        }
        if (fgetpos(fp, &new_pos) != 0) {
            merror("%s: Error handling integrity database (fgetpos).", ARGV0);
            lf->data = NULL;
            return (0);
        }
        snprintf(new_prefix, sizeof(new_prefix), "%c%c%c%s",
                 '!',
                 p >= 1 ? '!' : '+',
                 p == 2 ? '!' : (p > 2) ? '?' : '+',
                 c_sum);
        if (fprintf(fp, "%c%c%c%s !%ld %s\n",
                    '!',
                    p >= 1 ? '!' : '+',
                    p == 2 ? '!' : (p > 2) ? '?' : '+',
                    c_sum,
                    (long int)lf->time,
                    f_name) < 0 ||
                fflush(fp) != 0) {
            merror("%s: Error handling integrity database (write).", ARGV0);
            lf->data = NULL;
            return (0);
        }
        DB_RecordStat(agent_id, fp);
        if (db_entry) {
            db_entry->pos = new_pos;
            DB_SetEntrySum(db_entry, new_prefix);
        }
    }

    /* File deleted */
    if (c_sum[0] == '-' && c_sum[1] == '1') {
        sdb.syscheck_dec = sk_dec_del;
        snprintf(sdb.comment, OS_MAXSTR,
                 "File '%.756s' was deleted. Unable to retrieve "
                 "checksum.", f_name);
    }

    /* If file was re-added, do not compare changes */
    else if (saved_sum[0] == '-' && saved_sum[1] == '1') {
        sdb.syscheck_dec = sk_dec_new;
        snprintf(sdb.comment, OS_MAXSTR,
                 "File '%.756s' was re-added.", f_name);
    }

    else {
        int oldperm = 0, newperm = 0;

        /* Provide more info about the file change */
        const char *oldsize = NULL, *newsize = NULL;
        char *olduid = NULL, *newuid = NULL;
        char *c_oldperm = NULL, *c_newperm = NULL;
        char *oldgid = NULL, *newgid = NULL;
        char *oldmd5 = NULL, *newmd5 = NULL;
        char *oldsha1 = NULL, *newsha1 = NULL;
        char *oldsha256 = NULL, *newsha256 = NULL;
        char *oldattrs = NULL, *newattrs = NULL;
        char *oldacl = NULL, *newacl = NULL;
        char *oldmtime = NULL, *newmtime = NULL;
        char *oldinode = NULL, *newinode = NULL;
        char *olduname = NULL, *newuname = NULL;
        char *oldgname = NULL, *newgname = NULL;
        char old_uname_dec[128] = "";
        char new_uname_dec[128] = "";
        char old_gname_dec[128] = "";
        char new_gname_dec[128] = "";

        oldsize = saved_sum;
        newsize = c_sum;

        c_oldperm = strchr(saved_sum, ':');
        c_newperm = strchr(c_sum, ':');

        /* Get old/new permissions */
        if (c_oldperm && c_newperm) {
            *c_oldperm = '\0';
            c_oldperm++;

            *c_newperm = '\0';
            c_newperm++;

            /* Get old/new uid/gid */
            olduid = strchr(c_oldperm, ':');
            newuid = strchr(c_newperm, ':');

            if (olduid && newuid) {
                *olduid = '\0';
                *newuid = '\0';
                olduid++;
                newuid++;

                oldgid = strchr(olduid, ':');
                newgid = strchr(newuid, ':');

                if (oldgid && newgid) {
                    *oldgid = '\0';
                    *newgid = '\0';
                    oldgid++;
                    newgid++;

                    /* Get MD5 */
                    oldmd5 = strchr(oldgid, ':');
                    newmd5 = strchr(newgid, ':');

                    if (oldmd5 && newmd5) {
                        *oldmd5 = '\0';
                        *newmd5 = '\0';
                        oldmd5++;
                        newmd5++;

                        /* Get SHA-1 */
                        oldsha1 = strchr(oldmd5, ':');
                        newsha1 = strchr(newmd5, ':');

                        if (oldsha1 && newsha1) {
                            *oldsha1 = '\0';
                            *newsha1 = '\0';
                            oldsha1++;
                            newsha1++;

                            /* Get SHA-256 */
                            oldsha256 = strchr(oldsha1, ':');
                            newsha256 = strchr(newsha1, ':');

                            if (oldsha256 && newsha256) {
                                *oldsha256 = '\0';
                                *newsha256 = '\0';
                                oldsha256++;
                                newsha256++;

                                /* Optional Windows attrs[:acl] after sha256.
                                 * Split each side independently so mixed
                                 * formats (pre/post enabling CHECK_ATTRS/ACL
                                 * or mixed agent versions) still leave a
                                 * clean sha256 token.
                                 */
                                oldattrs = strchr(oldsha256, ':');
                                if (oldattrs) {
                                    *oldattrs = '\0';
                                    oldattrs++;
                                    oldacl = strchr(oldattrs, ':');
                                    if (oldacl) {
                                        *oldacl = '\0';
                                        oldacl++;
                                        oldmtime = strchr(oldacl, ':');
                                        if (oldmtime) {
                                            *oldmtime = '\0';
                                            oldmtime++;
                                            oldinode = strchr(oldmtime, ':');
                                            if (oldinode) {
                                                *oldinode = '\0';
                                                oldinode++;
                                                olduname = strchr(oldinode, ':');
                                                if (olduname) {
                                                    *olduname = '\0';
                                                    olduname++;
                                                    oldgname = strchr(olduname, ':');
                                                    if (oldgname) {
                                                        *oldgname = '\0';
                                                        oldgname++;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                newattrs = strchr(newsha256, ':');
                                if (newattrs) {
                                    *newattrs = '\0';
                                    newattrs++;
                                    newacl = strchr(newattrs, ':');
                                    if (newacl) {
                                        *newacl = '\0';
                                        newacl++;
                                        newmtime = strchr(newacl, ':');
                                        if (newmtime) {
                                            *newmtime = '\0';
                                            newmtime++;
                                            newinode = strchr(newmtime, ':');
                                            if (newinode) {
                                                *newinode = '\0';
                                                newinode++;
                                                newuname = strchr(newinode, ':');
                                                if (newuname) {
                                                    *newuname = '\0';
                                                    newuname++;
                                                    newgname = strchr(newuname, ':');
                                                    if (newgname) {
                                                        *newgname = '\0';
                                                        newgname++;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        /* Get integer values */
        if (c_newperm && c_oldperm) {
            newperm = atoi(c_newperm);
            oldperm = atoi(c_oldperm);
        }

        /* Generate size message */
        if (!oldsize || !newsize || strcmp(oldsize, newsize) == 0) {
            sdb.size[0] = '\0';
        } else {
            snprintf(sdb.size, OS_FLSIZE,
                     "Size changed from '%s' to '%s'\n",
                     oldsize, newsize);

            os_strdup(oldsize, lf->size_before);
            os_strdup(newsize, lf->size_after);
        }

        /* Permission message */
        if (oldperm == newperm) {
            sdb.perm[0] = '\0';
        } else if (oldperm > 0 && newperm > 0) {
    char opstr[10];
    char npstr[10];

    strncpy(opstr, agent_file_perm(c_oldperm), sizeof(opstr) - 1);
    strncpy(npstr, agent_file_perm(c_newperm), sizeof(npstr) - 1);

            snprintf(sdb.perm, OS_FLSIZE, "Permissions changed from "
                     "'%9.9s' to '%9.9s'\n", opstr, npstr);

            lf->perm_before = oldperm;
            lf->perm_after = newperm;
        }

        /* Ownership message */
        if (!newuid || !olduid || strcmp(newuid, olduid) == 0) {
            sdb.owner[0] = '\0';
        } else {
            snprintf(sdb.owner, OS_FLSIZE, "Ownership was '%s', "
                     "now it is '%s'\n",
                     olduid, newuid);


            os_strdup(olduid, lf->owner_before);
            os_strdup(newuid, lf->owner_after);
        }

        /* Group ownership message */
        if (!newgid || !oldgid || strcmp(newgid, oldgid) == 0) {
            sdb.gowner[0] = '\0';
        } else {
            snprintf(sdb.gowner, OS_FLSIZE, "Group ownership was '%s', "
                     "now it is '%s'\n",
                     oldgid, newgid);
            os_strdup(oldgid, lf->gowner_before);
            os_strdup(newgid, lf->gowner_after);
        }

        /* MD5 message — ignore xxx placeholder transitions */
        if (!newmd5 || !oldmd5 || strcmp(newmd5, oldmd5) == 0 ||
                fim_hash_is_placeholder(oldmd5) || fim_hash_is_placeholder(newmd5)) {
            sdb.md5[0] = '\0';
        } else {
            snprintf(sdb.md5, OS_FLSIZE, "Old md5sum was: '%s'\n"
                     "New md5sum is : '%s'\n",
                     oldmd5, newmd5);
            os_strdup(oldmd5, lf->md5_before);
            os_strdup(newmd5, lf->md5_after);
        }

        /* SHA-1 message */
        if (!newsha1 || !oldsha1 || strcmp(newsha1, oldsha1) == 0 ||
                fim_hash_is_placeholder(oldsha1) || fim_hash_is_placeholder(newsha1)) {
            sdb.sha1[0] = '\0';
        } else {
            snprintf(sdb.sha1, OS_FLSIZE, "Old sha1sum was: '%s'\n"
                     "New sha1sum is : '%s'\n",
                     oldsha1, newsha1);
            os_strdup(oldsha1, lf->sha1_before);
            os_strdup(newsha1, lf->sha1_after);
        }

        /* SHA-256 message */
        if (!newsha256 || !oldsha256 || strcmp(newsha256, oldsha256) == 0 ||
                fim_hash_is_placeholder(oldsha256) || fim_hash_is_placeholder(newsha256)) {
            sdb.sha256[0] = '\0';
        } else {
            snprintf(sdb.sha256, OS_FLSIZE, "Old sha256sum was: '%s'\n"
                     "New sha256sum is : '%s'\n",
                     oldsha256, newsha256);
            os_strdup(oldsha256, lf->sha256_before);
            os_strdup(newsha256, lf->sha256_after);
        }

        /* Windows file attributes message (#1352) */
        if (!oldattrs || !newattrs || strcmp(oldattrs, newattrs) == 0) {
            sdb.attrs[0] = '\0';
        } else {
            char old_abuf[128];
            char new_abuf[128];
            unsigned int oattrs = (unsigned int)strtoul(oldattrs, NULL, 10);
            unsigned int nattrs = (unsigned int)strtoul(newattrs, NULL, 10);

            fim_win_attrs_str(oattrs, old_abuf, sizeof(old_abuf));
            fim_win_attrs_str(nattrs, new_abuf, sizeof(new_abuf));
            snprintf(sdb.attrs, OS_FLSIZE,
                     "Attributes changed from '%s' to '%s'\n",
                     old_abuf, new_abuf);
        }

        /* ACL digest (detailed ACE matrix may also be in lf->data).
         * Empty = check_acl off; see fim_sum_has_real_change(). */
        if (oldacl && newacl && oldacl[0] != '\0' && newacl[0] != '\0' &&
                strcmp(oldacl, newacl) != 0) {
            char acl_line[OS_FLSIZE];

            snprintf(acl_line, sizeof(acl_line),
                     "ACL digest changed from '%.32s' to '%.32s'\n",
                     oldacl, newacl);
            if (sdb.attrs[0] == '\0') {
                snprintf(sdb.attrs, OS_FLSIZE, "%s", acl_line);
            } else {
                char combined[OS_FLSIZE];
                snprintf(combined, sizeof(combined), "%s%s", sdb.attrs, acl_line);
                snprintf(sdb.attrs, OS_FLSIZE, "%s", combined);
            }
        }

        /* Resolved user/group names (percent-decoded from extended sum). */
        if (olduname && olduname[0] != '\0') {
            fim_sum_decode_token(olduname, old_uname_dec, sizeof(old_uname_dec));
        }
        if (newuname && newuname[0] != '\0') {
            fim_sum_decode_token(newuname, new_uname_dec, sizeof(new_uname_dec));
        }
        if (old_uname_dec[0] != '\0' && new_uname_dec[0] != '\0' &&
                strcmp(old_uname_dec, new_uname_dec) != 0) {
            os_strdup(old_uname_dec, lf->uname_before);
            os_strdup(new_uname_dec, lf->uname_after);
        } else if (new_uname_dec[0] != '\0') {
            os_strdup(new_uname_dec, lf->uname_after);
        }

        if (oldgname && oldgname[0] != '\0') {
            fim_sum_decode_token(oldgname, old_gname_dec, sizeof(old_gname_dec));
        }
        if (newgname && newgname[0] != '\0') {
            fim_sum_decode_token(newgname, new_gname_dec, sizeof(new_gname_dec));
        }
        if (old_gname_dec[0] != '\0' && new_gname_dec[0] != '\0' &&
                strcmp(old_gname_dec, new_gname_dec) != 0) {
            os_strdup(old_gname_dec, lf->gname_before);
            os_strdup(new_gname_dec, lf->gname_after);
        } else if (new_gname_dec[0] != '\0') {
            os_strdup(new_gname_dec, lf->gname_after);
        }

        /* Modification time message */
        if (oldmtime && newmtime && oldmtime[0] != '\0' && newmtime[0] != '\0' &&
                strcmp(oldmtime, newmtime) != 0) {
            snprintf(sdb.mtime, OS_FLSIZE,
                     "Modification time changed from '%s' to '%s'\n",
                     oldmtime, newmtime);
            os_strdup(oldmtime, lf->mtime_before);
            os_strdup(newmtime, lf->mtime_after);
        } else {
            sdb.mtime[0] = '\0';
            if (newmtime && newmtime[0] != '\0') {
                os_strdup(newmtime, lf->mtime_after);
            }
        }

        /* Inode message */
        if (oldinode && newinode && oldinode[0] != '\0' && newinode[0] != '\0' &&
                strcmp(oldinode, newinode) != 0) {
            snprintf(sdb.inode, OS_FLSIZE,
                     "Inode changed from '%s' to '%s'\n",
                     oldinode, newinode);
            os_strdup(oldinode, lf->inode_before);
            os_strdup(newinode, lf->inode_after);
        } else {
            sdb.inode[0] = '\0';
            if (newinode && newinode[0] != '\0') {
                os_strdup(newinode, lf->inode_after);
            }
        }

        /* Preserve report_changes diff for structured JSON output before
         * lf->full_log is replaced and lf->data is cleared. */
        if (lf->data && lf->data[0] != '\0') {
            if (strncmp(lf->data, "Permissions:", 12) == 0) {
                const char *wc = strstr(lf->data, "\nWhat changed:\n");
                if (wc && wc[15] != '\0') {
                    os_strdup(wc + 15, lf->changed_content);
                }
            } else {
                os_strdup(lf->data, lf->changed_content);
            }
        }

        /* Provide information about the file */
        snprintf(sdb.comment, OS_MAXSTR, "Integrity checksum changed for: "
                 "'%.756s'\n"
                 "%s"
                 "%s"
                 "%s"
                 "%s"
                 "%s"
                 "%s"
                 "%s"
                 "%s"
                 "%s"
                 "%s"
                 "%s%s",
                 f_name,
                 sdb.size,
                 sdb.perm,
                 sdb.owner,
                 sdb.gowner,
                 sdb.md5,
                 sdb.sha1,
                 sdb.sha256,
                 sdb.attrs,
                 sdb.mtime,
                 sdb.inode,
                 lf->data == NULL ? "" :
                    (strncmp(lf->data, "Permissions:", 12) == 0 ? "" : "What changed:\n"),
                 lf->data == NULL ? "" : lf->data
                );
    }

    /* Preserve program_name and hostname before freeing full_log */
    if (lf->program_name && !(lf->flags & EF_FREE_PNAME)) {
        /* Only duplicate if we don't already own it */
        char *tmp_pname = NULL;
        os_strdup(lf->program_name, tmp_pname);
        lf->program_name = tmp_pname;
        lf->flags |= EF_FREE_PNAME;
    }
    if (lf->hostname && !(lf->flags & EF_FREE_HNAME)) {
        /* Only duplicate if we don't already own it */
        char *tmp_hname = NULL;
        os_strdup(lf->hostname, tmp_hname);
        lf->hostname = tmp_hname;
        lf->flags |= EF_FREE_HNAME;
    }

    /* Create a new log message */
    free(lf->full_log);
    os_strdup(sdb.comment, lf->full_log);
    lf->log = lf->full_log;
    lf->data = NULL;

    /* Set decoder */
    lf->decoder_info = sdb.syscheck_dec;

    return (1);
}


/* Fall back to a linear scan when the hash index is unavailable or incomplete. */
static int DB_SearchLinear(const char *f_name, const char *c_sum, Eventinfo *lf,
                           FILE *fp, int agent_id, int maintenance)
{
    size_t sn_size;
    char *saved_name;

#ifdef OSSEC_SYSCHECK_TEST
    __db_search_linear_calls++;
#endif
    fseek(fp, 0, SEEK_SET);
    while (fgetpos(fp, &sdb.init_pos) == 0 &&
           fgets(sdb.buf, OS_MAXSTR, fp) != NULL) {
        if (sdb.buf[0] == '\n' || sdb.buf[0] == '#') {
            continue;
        }

        saved_name = strchr(sdb.buf, ' ');
        if (saved_name == NULL) {
            continue;
        }
        *saved_name = '\0';
        saved_name++;

        if (*saved_name == '!') {
            saved_name = strchr(saved_name, ' ');
            if (saved_name == NULL) {
                continue;
            }
            saved_name++;
        }

        sn_size = strlen(saved_name);
        if (sn_size > 0 && saved_name[sn_size - 1] == '\n') {
            saved_name[sn_size - 1] = '\0';
        }

        if (strcmp(f_name, saved_name) != 0) {
            continue;
        }

        return DB_ProcessFoundEntry(agent_id, f_name, c_sum, lf, fp,
                                    DB_GetOrCreateIndexEntry(agent_id, f_name),
                                    maintenance);
    }

    return (-1);
}

/* Search the DB for any entry related to the file being received */
static int DB_Search(const char *f_name, const char *c_sum, Eventinfo *lf)
{
    int agent_id;
    int result = 0;
    int maintenance;
    FILE *fp;

    /* Expose filename variable for active response */
    os_strdup(f_name, lf->filename);

    /* Get db pointer (holds sk_agent_mutex[agent_id] on success) */
    fp = DB_File(lf->location, &agent_id);
    if (!fp) {
        merror("%s: Error handling integrity database.", ARGV0);
        sdb.db_err++;
        lf->data = NULL;
        return (0);
    }

    maintenance = DB_IsMaintenance(agent_id, lf->location);

    DB_BuildIndex(agent_id, fp);

    {
        sk_db_entry *db_entry = NULL;
        int linear_rc;

        if (sk_agent_index[agent_id]) {
            db_entry = (sk_db_entry *)OSHash_Get(sk_agent_index[agent_id], f_name);
        }

        if (db_entry && db_entry->prefix_sum) {
            strncpy(sdb.buf, db_entry->prefix_sum, OS_MAXSTR);
            sdb.buf[OS_MAXSTR] = '\0';
            sdb.init_pos = db_entry->pos;
            result = DB_ProcessFoundEntry(agent_id, f_name, c_sum, lf, fp,
                                          db_entry, maintenance);
            goto out;
        }

        /* The index holds every line of the file and is kept current under
         * the agent lock, so a miss means the file is new. Do not re-read the
         * whole database for it unless the index cannot be trusted (no index,
         * incomplete build, or a key whose prefix_sum was never set). */
        if (!sk_agent_index[agent_id] || sk_agent_index_incomplete[agent_id] ||
                (db_entry && !db_entry->prefix_sum)) {
            linear_rc = DB_SearchLinear(f_name, c_sum, lf, fp, agent_id,
                                        maintenance);
            if (linear_rc >= 0) {
                result = linear_rc;
                goto out;
            }
        }
    }

    /* If we reach here, this file is not present in our database.
     * Default is "+++…" (not listed by syscheck_control -i). When
     * report_new_files_as_changed is enabled and the agent DB is past
     * baseline / maintenance, store as "!+++…" so -i includes creates (#1831).
     */
    {
        int mark_changed = (!maintenance &&
                            Config.syscheck_report_new_as_changed &&
                            DB_IsCompleted(agent_id));
        const char *row_fmt = mark_changed ? "!+++%s !%ld %s\n" : "+++%s !%ld %s\n";
        const char *pfx_fmt = mark_changed ? "!+++%s" : "+++%s";
        char new_prefix[OS_MAXSTR + 1];

        fseek(fp, 0, SEEK_END);
        if (sk_agent_index[agent_id]) {
            sk_db_entry *db_entry = DB_GetOrCreateIndexEntry(agent_id, f_name);

            if (db_entry && fgetpos(fp, &db_entry->pos) == 0) {
                snprintf(new_prefix, sizeof(new_prefix), pfx_fmt, c_sum);
                DB_SetEntrySum(db_entry, new_prefix);
            } else if (db_entry) {
                /* Row will still be written; index entry lacks prefix_sum. */
                sk_agent_index_incomplete[agent_id] = 1;
            }
        }

        fprintf(fp, row_fmt, c_sum, (long int)lf->time, f_name);
        fflush(fp);
        DB_RecordStat(agent_id, fp);
    }

    if (maintenance) {
        syscheck_maint_log_accept(lf->location, "new", f_name);
        DB_BumpSilent(lf->location);
        debug1("%s: Maintenance accept new '%s' from '%s'.",
               ARGV0, f_name, lf->location);
        lf->data = NULL;
        result = 0;
        goto out;
    }

    /* Alert if configured to notify on new files (skip during maintenance). */
    /* TODO: debugging this - Scott */
    /* if ((Config.syscheck_alert_new == 1) && (DB_IsCompleted(agent_id))) { */
    if (Config.syscheck_alert_new == 1)  {
        sdb.syscheck_dec = sk_dec_new;

        char *newfilec_sum = NULL;
        char *fields[14];
        int nfields = 0;
        char *p;
        char *newfilemd5 = NULL;
        char *newfilesha1 = NULL;
        char *newfilesha256 = NULL;

        os_strdup(c_sum, newfilec_sum);
        p = newfilec_sum;
        fields[nfields++] = p;
        while (*p && nfields < 14) {
            if (*p == ':') {
                *p = '\0';
                p++;
                fields[nfields++] = p;
                continue;
            }
            p++;
        }

        if (nfields >= 1 && fields[0][0] != '\0' && strcmp(fields[0], "0") != 0) {
            os_strdup(fields[0], lf->size_after);
        }
        if (nfields >= 2 && fields[1][0] != '\0') {
            int nperm = atoi(fields[1]);
            if (nperm > 0) {
                lf->perm_after = nperm;
            }
        }
        if (nfields >= 3 && fields[2][0] != '\0') {
            os_strdup(fields[2], lf->owner_after);
        }
        if (nfields >= 4 && fields[3][0] != '\0') {
            os_strdup(fields[3], lf->gowner_after);
        }
        if (nfields >= 5 && fields[4][0] != '\0') {
            newfilemd5 = fields[4];
        }
        if (nfields >= 6 && fields[5][0] != '\0') {
            newfilesha1 = fields[5];
        }
        if (nfields >= 7 && fields[6][0] != '\0') {
            newfilesha256 = fields[6];
        }
        if (nfields >= 10 && fields[9][0] != '\0') {
            os_strdup(fields[9], lf->mtime_after);
        }
        if (nfields >= 11 && fields[10][0] != '\0') {
            os_strdup(fields[10], lf->inode_after);
        }
        if (nfields >= 12 && fields[11][0] != '\0') {
            char dec[128];
            fim_sum_decode_token(fields[11], dec, sizeof(dec));
            if (dec[0] != '\0') {
                os_strdup(dec, lf->uname_after);
            }
        }
        if (nfields >= 13 && fields[12][0] != '\0') {
            char dec[128];
            fim_sum_decode_token(fields[12], dec, sizeof(dec));
            if (dec[0] != '\0') {
                os_strdup(dec, lf->gname_after);
            }
        }

        /* SHA-256 message */
        if (newfilesha256) {
            snprintf(sdb.sha256, OS_FLSIZE,
                     "New sha256sum is : '%s'\n",
                     newfilesha256);
            os_strdup(newfilesha256, lf->sha256_after);
        } else {
            sdb.sha256[0] = '\0';
        }

        if (!newfilemd5) {
            newfilemd5 = "Unknown";
        }
        if (!newfilesha1) {
            newfilesha1 = "Unknown";
        }
        /* SHA-1 message */
        snprintf(sdb.sha1, OS_FLSIZE,
                 "New sha1sum is : '%s'\n",
                 newfilesha1);
        os_strdup(newfilesha1, lf->sha1_after);

        /* MD5 message */
        snprintf(sdb.md5, OS_FLSIZE,
                 "New md5sum is : '%s'\n",
                 newfilemd5);
        os_strdup(newfilemd5, lf->md5_after);

        /* New file message */
        snprintf(sdb.comment, OS_MAXSTR,
                 "New file '%.756s' "
                 "added to the file system.\n"
                 "%s"
                 "%s"
                 "%s",
                 f_name,
                 sdb.sha1,
                 sdb.md5,
                 sdb.sha256
                );

        /* Preserve program_name and hostname before freeing full_log */
        if (lf->program_name && !(lf->flags & EF_FREE_PNAME)) {
            /* Only duplicate if we don't already own it */
            char *tmp_pname = NULL;
            os_strdup(lf->program_name, tmp_pname);
            lf->program_name = tmp_pname;
            lf->flags |= EF_FREE_PNAME;
        }
        if (lf->hostname && !(lf->flags & EF_FREE_HNAME)) {
            /* Only duplicate if we don't already own it */
            char *tmp_hname = NULL;
            os_strdup(lf->hostname, tmp_hname);
            lf->hostname = tmp_hname;
            lf->flags |= EF_FREE_HNAME;
        }

        /* Create a new log message */
        free(lf->full_log);
        os_strdup(sdb.comment, lf->full_log);
        lf->log = lf->full_log;

        /* Set decoder */
        lf->decoder_info = sdb.syscheck_dec;
        lf->data = NULL;

        free(newfilec_sum);
        result = 1;
        goto out;
    }

    lf->data = NULL;
    result = 0;

out:
#ifndef WIN32
    os_mutex_unlock(&sk_agent_mutex[agent_id]);
#endif
    return (result);
}

/* Special decoder for syscheck
 * Not using the default decoding lib for simplicity
 * and to be less resource intensive
 */
int DecodeSyscheck(Eventinfo *lf)
{
    const char *c_sum;
    char *f_name;

#ifdef SQLITE_ENABLED
    char *p;
    char stmt[OS_MAXSTR + 1];
    sqlite3_stmt *res;
    int error = 0;
    int rec_count = 0;
    const char *tail;
#endif // SQLITE_ENABLED

    /* Every syscheck message must be in the following format:
     * checksum filename
     */
    f_name = strchr(lf->log, ' ');
    if (f_name == NULL) {
        /* If we don't have a valid syscheck message, it may be
         * a scan started or database completed message
         */
        if (strcmp(lf->log, HC_SK_DB_START) == 0) {
            DB_HandleScanStart(lf);
            return (0);
        }
        if (strcmp(lf->log, HC_SK_DB_COMPLETED) == 0) {
            DB_HandleScanCompleted(lf);
            return (0);
        }

        merror(SK_INV_MSG, ARGV0);
        return (0);
    }

    /* Zero to get the check sum */
    *f_name = '\0';
    f_name++;

    /* Get diff */
    lf->data = strchr(f_name, '\n');
    if (lf->data) {
        *lf->data = '\0';
        lf->data++;
    } else {
        lf->data = NULL;
    }

    /* Check if file is supposed to be ignored */
    if (Config.syscheck_ignore) {
        char **ff_ig = Config.syscheck_ignore;

        while (*ff_ig) {
            size_t ig_len = strlen(*ff_ig);
            while (ig_len > 1 && ((*ff_ig)[ig_len - 1] == '/' || (*ff_ig)[ig_len - 1] == '\\')) {
                ig_len--;
            }
            if (ig_len > 0 && strncasecmp(*ff_ig, f_name, ig_len) == 0 &&
                ((*ff_ig)[ig_len - 1] == '/' || (*ff_ig)[ig_len - 1] == '\\' ||
                 f_name[ig_len] == '\0' || f_name[ig_len] == '/' || f_name[ig_len] == '\\')) {
                lf->data = NULL;
                return (0);
            }

            ff_ig++;
        }
    }

    /* Checksum is at the beginning of the log */
    c_sum = lf->log;

    /* Reject non-sum payloads (e.g. legacy Windows CreateFile=/GetSecurityInfo=
     * API errors that agents used to send on the integrity channel). Without
     * a ':', DB_ProcessFoundEntry treats the whole string as a size (#1581).
     * Deleted files use checksum "-1".
     */
    if (strcmp(c_sum, "-1") != 0 && strchr(c_sum, ':') == NULL) {
        merror("%s: WARN: Ignoring invalid syscheck checksum for '%s' (%.64s).",
               ARGV0, f_name, c_sum);
        lf->data = NULL;
        return (0);
    }

    /* Extract the MD5 hash and search for it in the allowlist
     * Sample message:
     * 0:0:0:0:78f5c869675b1d09ddad870adad073f9:bd6c8d7a58b462aac86475e59af0e22954039c50
     */
#ifdef SQLITE_ENABLED
    if (Config.md5_allowlist)  {
        extern sqlite3 *conn;
        if ((p = extract_token(c_sum, ":", 4)) && strcmp(p, FIM_HASH_NONE) != 0) {
            if (!validate_md5(p)) { /* Never trust input from other origin */
                merror("%s: Not a valid MD5 hash: '%s'", ARGV0, p);
                return(0);
            }
            debug1("%s: Checking MD5 '%s' in %s", ARGV0, p, Config.md5_allowlist);
            sprintf(stmt, "select md5sum from files where md5sum = \"%s\"", p);
            error = sqlite3_prepare_v2(conn, stmt, 1000, &res, &tail);
            if (error == SQLITE_OK) {
                while (sqlite3_step(res) == SQLITE_ROW) {
                    rec_count++;
                }
                if (rec_count) {    
                    sqlite3_finalize(res);
                    //sqlite3_close(conn);
                    merror(MD5_NOT_CHECKED, ARGV0, p);
                    return(0);
                }
            }
            sqlite3_finalize(res);
        }
    }
#endif
 

    /* Search for file changes */
    return (DB_Search(f_name, c_sum, lf));
}

#ifdef OSSEC_SYSCHECK_TEST
/* Test entry for ANT-2026-8STI0Q1E: call DB_Search after SyscheckInit. */
int Syscheck_TestDBSearch(Eventinfo *lf, const char *f_name, const char *c_sum)
{
    return (DB_Search(f_name, c_sum, lf));
}

/* ANT-2026-RBAKY685: how many integrity DB slots are currently allocated. */
int Syscheck_TestSlotCount(void)
{
    int i;
    int n = 0;

    for (i = 0; i < MAX_AGENTS; i++) {
        if (sk_agent_ips[i] != NULL) {
            n++;
        }
    }
    return (n);
}

/*
 * ANT-2026-RBAKY685: try to open/allocate a DB for location and release the
 * per-agent lock DB_File holds on success (callers normally unlock in
 * DB_Search). Returns 1 if a FILE* was obtained, 0 otherwise.
 */
int Syscheck_TestOpenDB(const char *location)
{
    int agent_id = -1;
    FILE *fp;

    fp = DB_File(location, &agent_id);
    if (!fp) {
        return (0);
    }
#ifndef WIN32
    if (agent_id >= 0) {
        os_mutex_unlock(&sk_agent_mutex[agent_id]);
    }
#endif
    return (1);
}

/*
 * ANT-2026-TZMHDQ9M: an Eventinfo that already holds decoder_info must not see
 * that object's id change when the decode path handles a different event type.
 * Returns 0 if stable, 1 if the held decoder was mutated (race still present).
 */
int Syscheck_TestDecoderInfoStable(void)
{
    Eventinfo lf;
    OSDecoderInfo *held;
    int held_id;

    memset(&lf, 0, sizeof(lf));
    SyscheckInit();

    /* First event: integrity-changed */
    sdb.syscheck_dec = sk_dec_mod;
    lf.decoder_info = sdb.syscheck_dec;
    held = lf.decoder_info;
    held_id = held->id;

    /* Next message on the same decode thread: new-entry (select other object) */
    sdb.syscheck_dec = sk_dec_new;

    if (held->id != held_id) {
        return (1);
    }
    if (held == sdb.syscheck_dec) {
        return (1);
    }
    if (lf.decoder_info != held) {
        return (1);
    }
    return (0);
}
#endif

