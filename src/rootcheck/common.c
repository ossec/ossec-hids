/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "rootcheck.h"
#include "os_regex/os_regex.h"
#include "os_crypto/md5_sha1/md5_sha1_op.h"
#include "os_crypto/sha256/sha256_op.h"

/* Prototypes */
static void _add_alert_msg(const char *msg);
static void _add_alert_msg_scoped(const char *msg, const char *file_path);
static int _rk_check_file(char *file, char *pattern, int is_list);
static int _rk_check_dir(DIR *parent, const char *name, const char *dir,
                          const char *file, char *pattern);
static int rk_regex_match(const char *pattern, const char *str);
static void _rk_alert_file(const char *file);

#ifndef RK_MAX_ALERTS_PER_OWNER
/* Max findings per file owner per policy entry so one local account cannot
 * fill a shared 256-slot list or flood analysisd's rootcheck queue
 * (ANT-2026-80ZCP6U9). */
#define RK_MAX_ALERTS_PER_OWNER 256
#endif

#ifndef RK_MAX_ALERTS_TOTAL
/* Total safety cap per policy entry across all owners. */
#define RK_MAX_ALERTS_TOTAL 4096
#endif

static size_t rk_alert_cap = 0;
static size_t rk_alert_len = 0;
static OSHash *rk_alert_seen = NULL;
static OSHash *rk_owner_counts = NULL;

static void _rk_append_msg(const char *msg)
{
    if (rk_alert_len + 2 > rk_alert_cap) {
        size_t new_cap = (rk_alert_cap == 0) ? 64 : (rk_alert_cap * 2);
        char **tmp;

        os_realloc(rootcheck.alert_msg, new_cap * sizeof(char *), tmp);
        memset(tmp + rk_alert_cap, 0, (new_cap - rk_alert_cap) * sizeof(char *));
        rootcheck.alert_msg = tmp;
        rk_alert_cap = new_cap;
    }

    os_strdup(msg, rootcheck.alert_msg[rk_alert_len]);
    rk_alert_len++;
    rootcheck.alert_msg[rk_alert_len] = NULL;
}

void rk_alert_clear(void)
{
    size_t i;

    if (rootcheck.alert_msg) {
        for (i = 0; i < rk_alert_len; i++) {
            free(rootcheck.alert_msg[i]);
            rootcheck.alert_msg[i] = NULL;
        }
        /* Also clear any trailing entries if a caller populated alert_msg */
        for (; i < rk_alert_cap && rootcheck.alert_msg[i]; i++) {
            free(rootcheck.alert_msg[i]);
            rootcheck.alert_msg[i] = NULL;
        }
    }
    rk_alert_len = 0;

    if (rk_alert_seen) {
        OSHash_Free(rk_alert_seen);
        rk_alert_seen = NULL;
    }
    if (rk_owner_counts) {
        unsigned int row;
        for (row = 0; row <= rk_owner_counts->rows; row++) {
            OSHashNode *node = rk_owner_counts->table[row];
            while (node) {
                free(node->data);
                node->data = NULL;
                node = node->next;
            }
        }
        OSHash_Free(rk_owner_counts);
        rk_owner_counts = NULL;
    }
}

/* Store a finding in the dynamically grown, always NULL-terminated
 * rootcheck.alert_msg list, deduplicated via OSHash and bounded per file
 * owner (on POSIX) so one local account cannot silence other accounts'
 * directories or flood analysisd's queue (ANT-2026-80ZCP6U9).
 */
static void _add_alert_msg_scoped(const char *msg, const char *file_path)
{
    if (!msg) {
        return;
    }

    if (!rk_alert_seen) {
        rk_alert_seen = OSHash_Create();
        if (rk_alert_seen) {
            OSHash_setSize(rk_alert_seen, 1024);
        }
    }

    if (rk_alert_seen && OSHash_Get(rk_alert_seen, msg) != NULL) {
        return;
    }

    if (rk_alert_len >= RK_MAX_ALERTS_TOTAL) {
        return;
    }

#ifndef WIN32
    if (file_path) {
        struct stat st;
        char scope_key[64];
        unsigned int *cnt;

        if (lstat(file_path, &st) == 0) {
            snprintf(scope_key, sizeof(scope_key), "uid:%lu", (unsigned long)st.st_uid);
        } else {
            snprintf(scope_key, sizeof(scope_key), "global");
        }

        if (!rk_owner_counts) {
            rk_owner_counts = OSHash_Create();
        }
        if (rk_owner_counts) {
            cnt = (unsigned int *)OSHash_Get(rk_owner_counts, scope_key);
            if (!cnt) {
                os_calloc(1, sizeof(unsigned int), cnt);
                if (OSHash_Add(rk_owner_counts, scope_key, cnt) != 2) {
                    free(cnt);
                    cnt = NULL;
                }
            }
            if (cnt) {
                if (*cnt >= RK_MAX_ALERTS_PER_OWNER) {
                    if (*cnt == RK_MAX_ALERTS_PER_OWNER) {
                        char note[OS_SIZE_1024 + 1];
                        (*cnt)++;
                        merror("%s: WARN: Rootcheck policy entry reached %d findings for %s; "
                               "omitting further matches for this owner.",
                               ARGV0, RK_MAX_ALERTS_PER_OWNER, scope_key);
                        snprintf(note, OS_SIZE_1024,
                                 " File: %s (further matches for %s omitted).",
                                 file_path, scope_key);
                        _rk_append_msg(note);
                    }
                    return;
                }
                (*cnt)++;
            }
        }
    }
#else
    (void)file_path;
#endif

    if (rk_alert_seen) {
        (void)OSHash_Add(rk_alert_seen, msg, (void *)1);
    }
    _rk_append_msg(msg);
}

static void _add_alert_msg(const char *msg)
{
    _add_alert_msg_scoped(msg, NULL);
}

/* The owner of a directory we are reading can rename it, or put a symlink
 * in its place, while we walk it: the path of an entry then leads somewhere
 * else, and lstat() only refuses to follow the last component of a path.
 * So look the entry 'name' up in 'parent', the open directory it was read
 * from, via fstatat() with AT_SYMLINK_NOFOLLOW on dirfd(parent). Prefer
 * that whenever parent and name are set -- fstatat/openat only need the
 * basename, even when the joined 'path' buffer was truncated at PATH_MAX.
 * 'path' is used on Windows, and when there is no parent (directories a
 * scan starts at).
 */
int rk_lstat_entry(DIR *parent, const char *name, const char *path,
                    struct stat *statbuf)
{
#ifndef WIN32
    if (parent && name) {
        return (fstatat(dirfd(parent), name, statbuf, AT_SYMLINK_NOFOLLOW));
    }
#else
    (void)parent;
    (void)name;
#endif

    return (lstat(path, statbuf));
}

/* Same as above, to open an entry (and not whatever a link in its place
 * points to). O_NOFOLLOW is always added to 'flags' on the openat() path.
 */
int rk_open_entry(DIR *parent, const char *name, const char *path, int flags)
{
#ifndef WIN32
    if (parent && name) {
#ifdef O_CLOEXEC
        return (openat(dirfd(parent), name, flags | O_NOFOLLOW | O_CLOEXEC));
#else
        return (openat(dirfd(parent), name, flags | O_NOFOLLOW));
#endif
    }
#else
    (void)parent;
    (void)name;
#endif

    return (open(path, flags));
}

/* Same as above, for an entry that is itself a directory */
DIR *rk_opendir_entry(DIR *parent, const char *name, const char *path)
{
#ifndef WIN32
    if (parent && name) {
        int fd;
        DIR *dp;

        fd = rk_open_entry(parent, name, path, O_RDONLY | O_DIRECTORY);
        if (fd < 0) {
            return (NULL);
        }

        dp = fdopendir(fd);
        if (!dp) {
            close(fd);
        }

        return (dp);
    }
#else
    (void)parent;
    (void)name;
#endif

    return (opendir(path));
}

int rk_check_dir(const char *dir, const char *file, char *pattern)
{
#ifdef WIN32
    /* opendir() is FindFirstFile. Refuse before it contacts a
     * UNC path or a mapped drive. Return -1 (incomplete) so a
     * negated policy entry cannot treat the refusal as a match.
     */
    if (os_win_network_path(dir)) {
        merror(WIN_NETPATH, ARGV0, dir);
        return (-1);
    }
#endif
    /* A second policy directory must walk even if an earlier one
     * entered the same inodes. The seen set stops a rename cycle
     * inside this one walk (ANT-2026-01ZBFGGU).
     */
    rk_dir_seen_reset();
    return (_rk_check_dir(NULL, NULL, dir, file, pattern));
}

/* 'dir' is the entry 'name' of the already-open 'parent', unless this is
 * where the walk starts (parent == NULL, e.g. from rk_check_dir()).
 */
static int _rk_check_dir(DIR *parent, const char *name, const char *dir,
                          const char *file, char *pattern)
{
    int ret_code = 0;
    int capped = 0;
    char f_name[PATH_MAX + 2];
    struct dirent *entry;
    struct stat statbuf_local;
    DIR *dp = NULL;
    static int depth = 0;
    static int depth_warned = 0;

    f_name[PATH_MAX + 1] = '\0';

    /* Reset the once-per-walk warn flag on each top-level call */
    if (depth == 0) {
        depth_warned = 0;
    }

    /* Every level is a recursion, so do not follow a tree forever.
     * Return -1 (incomplete) so callers do not treat a capped miss as a
     * definitive "not found" (which would flip negated policy checks).
     */
    if (depth >= MAX_DIR_DEPTH) {
        if (!depth_warned) {
            debug1("%s: DEBUG: Directory '%s' is %d or more levels deep. "
                   "Not checking it.", ARGV0, dir, MAX_DIR_DEPTH);
            depth_warned = 1;
        }
        return (-1);
    }

    dp = rk_opendir_entry(parent, name, dir);
    if (!dp) {
        return (0);
    }

#ifndef WIN32
    {
        struct stat ds;

        /* dirfd stays on this directory if the path is renamed over
         * with a link. An inode we already entered is a cycle.
         */
        if (fstat(dirfd(dp), &ds) == 0 && S_ISDIR(ds.st_mode) &&
                rk_dir_seen(ds.st_dev, ds.st_ino)) {
            closedir(dp);
            return (0);
        }
    }
#endif

    while ((entry = readdir(dp)) != NULL) {
        int sub;

        /* Ignore . and ..  */
        if ((strcmp(entry->d_name, ".") == 0) ||
                (strcmp(entry->d_name, "..") == 0)) {
            continue;
        }

        /* Create new file + path string */
        snprintf(f_name, PATH_MAX + 1, "%s/%s", dir, entry->d_name);

        /* Check if the read entry matches the provided file name.
         * Pass is_list=0: a readdir() name is one path even with a comma
         * in it, and we still need the intact buffer for lstat/recursion
         * (ANT-2026-CDYKRRHO).
         */
        if (strncasecmp(file, "r:", 2) == 0) {
            if (rk_regex_match(file + 2, entry->d_name)) {
                int frc = _rk_check_file(f_name, pattern, 0);
                if (frc > 0) {
                    ret_code = 1;
                } else if (frc < 0) {
                    capped = 1;
                }
            }
        } else {
            /* ... otherwise try without regex */
            if (OS_Match2(file, entry->d_name)) {
                int frc = _rk_check_file(f_name, pattern, 0);
                if (frc > 0) {
                    ret_code = 1;
                } else if (frc < 0) {
                    capped = 1;
                }
            }
        }

        /* Check if file is a directory */
        if (rk_lstat_entry(dp, entry->d_name, f_name, &statbuf_local) == 0) {
            if (S_ISDIR(statbuf_local.st_mode)) {
                depth++;
                sub = _rk_check_dir(dp, entry->d_name, f_name, file, pattern);
                depth--;
                if (sub > 0) {
                    ret_code = 1;
                } else if (sub < 0) {
                    capped = 1;
                }
            }
        }
    }

    closedir(dp);
    if (ret_code) {
        return (1);
    }
    if (capped) {
        return (-1);
    }
    return (0);

}

static void _rk_alert_file(const char *file)
{
    char _b_msg[OS_MAXSTR + 1];

    _b_msg[OS_MAXSTR] = '\0';
    snprintf(_b_msg, OS_MAXSTR, " File: %s.", file);
    _add_alert_msg_scoped(_b_msg, file);
}

/* The file comes from a policy entry: a comma separated list of files.
 * Duplicate the list so splitting commas never mutates stored policy
 * variables (ANT-2026-GRMVOXYF).
 */
int rk_check_file(char *file, char *pattern)
{
    char *file_copy = NULL;
    int ret;

    if (file == NULL) {
        return (0);
    }

    os_strdup(file, file_copy);
    ret = _rk_check_file(file_copy, pattern, 1);
    free(file_copy);
    return (ret);
}

/* A name read from a directory is a single file, even with a comma in it,
 * and rk_check_dir() still needs it afterwards: only split (and change) a list.
 */
static int _rk_check_file(char *file, char *pattern, int is_list)
{
    char *split_file;
    int full_negate = 0;
    int pt_result = 0;
#ifdef WIN32
    int refused = 0;
#endif
    FILE *fp;
    char buf[OS_SIZE_2048 + 1];
    int can_store = 0;
    dev_t cdev = 0;
    ino_t cino = 0;

    if (file == NULL) {
        return (0);
    }

    /* Get each file (ANT-2026-GRMVOXYF: NUL-terminate every comma and check last item) */
    while (file != NULL) {
        split_file = is_list ? strchr(file, ',') : NULL;
        if (split_file) {
            *split_file = '\0';
            split_file++;
        }
#ifdef WIN32
        if (os_win_network_path(file)) {
            merror(WIN_NETPATH, ARGV0, file);
            refused = 1;
        } else
#endif
        /* If we don't have a pattern, just check if the file/dir is there */
        if (pattern == NULL) {
            if (is_file(file)) {
                char _b_msg[OS_MAXSTR + 1];

                _b_msg[OS_MAXSTR] = '\0';
                snprintf(_b_msg, OS_MAXSTR, " File: %s.",
                         file);

                _add_alert_msg_scoped(_b_msg, file);

                return (1);
            }
        } else {
            full_negate = pt_check_negate(pattern);
            /* Check for content in the file */
            debug1("checking file: %s", file);
            fp = NULL;
            can_store = 0;
#ifndef WIN32
            {
                int kind = RK_PATH_NONE;
                int fd = rk_open_nofollow(file, &kind);
                struct stat st;
                int cached_result = 0;

                /* A symlink is the name the policy asked about. Do not
                 * open what it points at: that is how a FIFO or a FUSE
                 * file stalls this scan (ANT-2026-RHFTB8ID).
                 */
                if (kind != RK_PATH_LINK && fd >= 0 &&
                        fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                        !os_pseudofs_fd(fd)) {
                    if (rk_content_lookup(st.st_dev, st.st_ino, pattern,
                                          &cached_result)) {
                        close(fd);
                        fd = -1;
                        if (cached_result) {
                            _rk_alert_file(file);
                            return (1);
                        }
                    } else {
                        int fl = fcntl(fd, F_GETFL, 0);

                        if (fl >= 0) {
                            (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
                        }
                        fp = fdopen(fd, "r");
                        if (fp != NULL) {
                            fd = -1;
                            can_store = 1;
                            cdev = st.st_dev;
                            cino = st.st_ino;
                        }
                    }
                }
                if (fd >= 0) {
                    close(fd);
                }
            }
#else
            fp = fopen(file, "r");
#endif
            if (fp) {
                unsigned int lines = 0;
                int complete = 1;
                int matched = 0;

                debug1(" starting new file: %s", file);
                buf[OS_SIZE_2048] = '\0';
                while (fgets(buf, OS_SIZE_2048, fp) != NULL) {
                    char *nbuf;

                    /* st_size does not bound procfs or a file that grows.
                     * Stop so one link cannot stall the scan. */
                    if (++lines > MAX_RK_READ_LINES) {
                        merror("%s: WARN: File too long, not checked to the "
                               "end: '%s'", ARGV0, file);
                        full_negate = 0;
                        complete = 0;
                        break;
                    }

                    /* Remove end of line */
                    nbuf = strchr(buf, '\n');
                    if (nbuf) {
                        *nbuf = '\0';
                    }
#ifdef WIN32
                    /* Remove end of line */
                    nbuf = strchr(buf, '\r');
                    if (nbuf) {
                        *nbuf = '\0';
                    }
#endif
                    /* Matched */
                    pt_result = pt_matches(buf, pattern);
                    debug1("Buf == \"%s\"", buf);
                    debug1("Pattern == \"%s\"", pattern);
                    debug1("pt_result == %d and full_negate == %d", pt_result, full_negate);
                    if ((pt_result == 1 && full_negate == 0) ) {
                        debug1("alerting file %s on line %s", file, buf);
                        matched = 1;
                        break;
                    } else if ((pt_result == 0 && full_negate == 1) ) {
                        /* Found a full+negate match so no longer need to search
                         * break out of loop and make sure the full negate does
                         * not alert.
                         */
                        debug1("found a complete match for full_negate");
                        full_negate = 0;
                        break;
                    }
                }

                fclose(fp);

                if (matched || full_negate == 1) {
                    if (can_store && complete) {
                        rk_content_store(cdev, cino, pattern, 1);
                    }
                    if (full_negate == 1) {
                        debug1("full_negate alerting - file %s", file);
                    }
                    _rk_alert_file(file);
                    return (1);
                }
                if (can_store && complete) {
                    rk_content_store(cdev, cino, pattern, 0);
                }
            }
        }

        file = split_file;
    }

#ifdef WIN32
    if (refused) {
        return (-1);
    }
#endif

    return (0);
}

/* Calculate file hash md5, sha1, sha256*/
void rk_append_file_hash(const char *file_path, char *dest, size_t dest_size)
{
    os_md5 md5;
    os_sha1 sha1;
    os_sha256 sha256;

    struct stat statbuf;
    size_t used;

    /* strnlen scans at most dest_size bytes; if it returns dest_size there
     * is no NUL terminator within the buffer (or the buffer is already full),
     * so there is nowhere safe to append. */
    used = strnlen(dest, dest_size);
    if (used >= dest_size) {
        return;
    }

#ifndef WIN32
    {
        int kind = RK_PATH_NONE;
        int fd = rk_open_nofollow(file_path, &kind);
        int ok = 0;

        /* Same rule as the content read: hash the file we opened, not
         * the target of a symlink a local user planted on the path.
         */
        if (kind != RK_PATH_LINK && fd >= 0 &&
                fstat(fd, &statbuf) == 0 && S_ISREG(statbuf.st_mode) &&
                !os_pseudofs_fd(fd) &&
                rk_hash_charge(statbuf.st_dev, statbuf.st_ino,
                               statbuf.st_size)) {
            int fl = fcntl(fd, F_GETFL, 0);
            FILE *hfp;

            if (fl >= 0) {
                (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
            }
            hfp = fdopen(fd, "r");
            if (hfp != NULL) {
                /* Cap the read at the size just reserved. A file that
                 * grows after fstat must not consume the per-file limit
                 * on top of the scan budget. An unchanged file still
                 * hashes: max_size 0 would mean no cap.
                 */
                size_t cap = statbuf.st_size > 0 ? (size_t)statbuf.st_size : 1;

                ok = (OS_MD5_SHA1_SHA256_Fp(hfp, md5, sha1, sha256, cap) == 0);
                fclose(hfp);
                fd = -1;
            }
        }
        if (fd >= 0) {
            close(fd);
        }
        snprintf(dest + used, dest_size - used,
                 " MD5=%s SHA1=%s SHA256=%s",
                 ok ? md5    : "n/a",
                 ok ? sha1   : "n/a",
                 ok ? sha256 : "n/a");
    }
#else
    if (stat(file_path, &statbuf) == 0 && S_ISREG(statbuf.st_mode) &&
            (rootcheck.file_max_size == 0 || statbuf.st_size <= 0 ||
             (size_t)statbuf.st_size <= rootcheck.file_max_size)) {
        int ok = (OS_MD5_SHA1_SHA256_File(file_path, md5, sha1, sha256,
                                          OS_BINARY, rootcheck.file_max_size) == 0);

        snprintf(dest + used, dest_size - used,
                 " MD5=%s SHA1=%s SHA256=%s",
                 ok ? md5    : "n/a",
                 ok ? sha1   : "n/a",
                 ok ? sha256 : "n/a");
    } else {
        snprintf(dest + used, dest_size - used,
                 " MD5=n/a SHA1=n/a SHA256=n/a");
    }
#endif
}

/* Check if the pattern is all negate values */
int pt_check_negate(const char *pattern)
{
    char *mypattern = NULL;
    os_strdup(pattern, mypattern);
    char *tmp_pt = mypattern;
    char *tmp_pattern = mypattern;

    while (tmp_pt != NULL) {
        /* First look for " && " */
        tmp_pt = strchr(tmp_pattern, ' ');
        if (tmp_pt && tmp_pt[1] == '&' && tmp_pt[2] == '&' && tmp_pt[3] == ' ') {
            *tmp_pt = '\0';
            tmp_pt += 4;
        } else {
            tmp_pt = NULL;
        }

        if (*tmp_pattern != '!') {
            free(mypattern);
            return 0;
        }

        tmp_pattern = tmp_pt;
    }

    debug1("pattern: %s is fill_negate", pattern);
    free(mypattern);
    return (1);
}

/* One policy file repeats the same r: clause on every line. Compiling it
 * each time is most of a scan that walks hard links (ANT-2026-QC3W35O8).
 */
#define RK_RE_CACHE 64

struct rk_re_slot {
    char pat[OS_PATTERN_MAXSIZE];
    OSRegex reg;
    int used;
    int ok;
};

static struct rk_re_slot rk_re_cache[RK_RE_CACHE];
static int rk_re_count;

void rk_regex_reset(void)
{
    int i;

    for (i = 0; i < RK_RE_CACHE; i++) {
        if (rk_re_cache[i].used && rk_re_cache[i].ok) {
            OSRegex_FreePattern(&rk_re_cache[i].reg);
        }
    }
    memset(rk_re_cache, 0, sizeof(rk_re_cache));
    rk_re_count = 0;
}

static int rk_regex_match(const char *pattern, const char *str)
{
    int i;
    size_t n;

    if (pattern == NULL || str == NULL) {
        return (0);
    }
    for (i = 0; i < rk_re_count; i++) {
        if (rk_re_cache[i].used &&
                strcmp(rk_re_cache[i].pat, pattern) == 0) {
            if (!rk_re_cache[i].ok) {
                return (0);
            }
            return (OSRegex_Execute(str, &rk_re_cache[i].reg) != NULL);
        }
    }

    /* Keep every clause compiled for this scan. Do not evict: a policy
     * with more clauses than a tiny cache would recompile them on every
     * line. Past the cap, compile once for this call and leave the
     * stored clauses in place.
     */
    if (rk_re_count >= RK_RE_CACHE) {
        return (OS_Regex(pattern, str));
    }
    n = strlen(pattern);
    if (n == 0 || n >= OS_PATTERN_MAXSIZE) {
        return (0);
    }
    i = rk_re_count;
    memset(&rk_re_cache[i], 0, sizeof(rk_re_cache[i]));
    memcpy(rk_re_cache[i].pat, pattern, n + 1);
    rk_re_cache[i].used = 1;
    rk_re_cache[i].ok = OSRegex_Compile(rk_re_cache[i].pat,
                                        &rk_re_cache[i].reg, 0);
    rk_re_count++;
    if (!rk_re_cache[i].ok) {
        return (0);
    }
    return (OSRegex_Execute(str, &rk_re_cache[i].reg) != NULL);
}

/* Checks if the specific pattern is present on str.
 * A pattern can be preceded by:
 *                                =: (for equal) - default - strcasecmp
 *                                r: (for ossec regexes)
 *                                >: (for strcmp greater)
 *                                <: (for strcmp  lower)
 *
 * Multiple patterns can be specified by using " && " between them.
 * All of them must match for it to return true.
 */
int pt_matches(const char *str, char *pattern)
{
    int neg = 0;
    int ret_code = 0;
    char *tmp_pt = pattern;
    char *tmp_ret = NULL;

    if (str == NULL) {
        return (0);
    }

    while (tmp_pt != NULL) {
        /* First look for " && " */
        tmp_pt = strchr(pattern, ' ');
        if (tmp_pt && tmp_pt[1] == '&' && tmp_pt[2] == '&' && tmp_pt[3] == ' ') {
            /* Mark pointer to clean it up */
            tmp_ret = tmp_pt;

            *tmp_pt = '\0';
            tmp_pt += 4;
        } else {
            tmp_pt = NULL;
        }

        /* Check for negate values */
        neg = 0;
        ret_code = 0;
        if (*pattern == '!') {
            pattern++;
            neg = 1;
        }

        /* Do the actual comparison */
        if (strncasecmp(pattern, "=:", 2) == 0) {
            pattern += 2;
            if (strcasecmp(pattern, str) == 0) {
                ret_code = 1;
            }
        } else if (strncasecmp(pattern, "r:", 2) == 0) {
            pattern += 2;
            if (rk_regex_match(pattern, str)) {
                debug1("pattern: %s matches %s.", pattern, str);
                ret_code = 1;
            }
        } else if (strncasecmp(pattern, "<:", 2) == 0) {
            pattern += 2;
            if (strcmp(pattern, str) < 0) {
                ret_code = 1;
            }
        } else if (strncasecmp(pattern, ">:", 2) == 0) {
            pattern += 2;
            if (strcmp(pattern, str) > 0) {
                ret_code = 1;
            }
        } else {
#ifdef WIN32
            char final_file[2048 + 1];

            /* Try to get Windows variable */
            if (*pattern == '%') {
                final_file[0] = '\0';
                final_file[2048] = '\0';

                ExpandEnvironmentStrings(pattern, final_file, 2047);
            } else {
                strncpy(final_file, pattern, 2047);
            }

            /* Compare against the expanded variable */
            if (strcasecmp(final_file, str) == 0) {
                ret_code = 1;
            }
#else
            if (strcasecmp(pattern, str) == 0) {
                ret_code = 1;
            }
#endif
        }
        /* Fix tmp_ret entry */
        if (tmp_ret != NULL) {
            *tmp_ret = ' ';
            tmp_ret = NULL;
        }

        /* If we have "!", return true if we don't match */
        if (neg == 1) {
            if (ret_code) {
                ret_code = 0;
                break;
            }
        } else {
            if (!ret_code) {
                ret_code = 0;
                break;
            }
        }

        ret_code = 1;
        pattern = tmp_pt;
    }

    return (ret_code);
}

/* Normalizes a string, removing white spaces and tabs
 * from the beginning and the end of it.
 */
char *normalize_string(char *str)
{
    size_t str_sz = strlen(str);
    /* Return zero-length str as is */
    if (str_sz == 0) {
        return str;
    } else {
        str_sz--;
    }
    /* Remove trailing spaces */
    while (str[str_sz] == ' ' || str[str_sz] == '\t') {
        if (str_sz == 0) {
            break;
        }

        str[str_sz--] = '\0';
    }
    /* ignore leading spaces */
    while (*str != '\0') {
        if (*str == ' ' || *str == '\t') {
            str++;
        } else {
            break;
        }
    }

    return (str);
}

/* Check if 'file' is present on 'dir' using readdir */
int isfile_ondir(const char *file, const char *dir)
{
    DIR *dp = NULL;
    struct dirent *entry;
    dp = opendir(dir);

    if (!dp) {
        return (0);
    }

    while ((entry = readdir(dp)) != NULL) {
        if (strcmp(entry->d_name, file) == 0) {
            closedir(dp);
            return (1);
        }
    }

    closedir(dp);
    return (0);
}

/* Check if the file is present using several methods
 * to avoid being tricked by syscall hiding
 */
int is_file(char *file_name)
{
    int ret = 0;
    struct stat statbuf;
    FILE *fp = NULL;
    DIR *dp = NULL;

#ifndef WIN32
    int fd = -1;
    char curr_dir[1024];
    char *file_dirname;
    char *file_basename;

    curr_dir[1023] = '\0';

    /* Any symlink on the path is enough to say the name exists, and
     * enough to stop. chdir and stat follow a directory component, so
     * a link to a FUSE filesystem hangs there even though the final
     * open uses O_NONBLOCK (ANT-2026-4MHCCRPX). A successful no-follow
     * open is also enough: closing it and looking the path up again
     * can follow a component that became a symlink in between. A path
     * that could not be opened still falls through to the stat/open/chdir
     * checks, which is how a file hidden from one syscall is still seen.
     */
    {
        int kind = RK_PATH_NONE;
        int nfd = rk_open_nofollow(file_name, &kind);

        if (nfd >= 0) {
            struct stat opened;
            int present = (fstat(nfd, &opened) == 0);

            close(nfd);
            if (present) {
                return (1);
            }
        }
        if (kind == RK_PATH_LINK) {
            return (1);
        }
    }

    if (!getcwd(curr_dir, 1022)) {
        return (0);
    }

    /* Get dir name */
    file_basename = strrchr(file_name, '/');
    if (!file_basename) {
        merror("%s: RK: Invalid file name: %s!", ARGV0, file_name);
        return (0);
    }

    /* If file_basename == file_name, then the file
     * only has one slash at the beginning
     */
    if (file_basename != file_name) {
        /* Dir name and base name are now set */
        *file_basename = '\0';
        file_basename++;
        file_dirname = file_name;

        /* chdir test */
        if (chdir(file_dirname) == 0) {
            if (chdir(file_basename) == 0) {
                ret = 1;
            }
            /* Check errno (if file exists, but it is not
             * a directory.
             */
            else if (errno == ENOTDIR) {
                ret = 1;
            }

            /* Trying open dir */
            dp = opendir(file_basename);
            if (dp) {
                closedir(dp);
                ret = 1;
            } else if (errno == ENOTDIR) {
                ret = 1;
            }

            /* Return to the previous directory */
            if (chdir(curr_dir) == -1) {
                merror(CHDIR_ERROR, ARGV0, curr_dir, errno, strerror(errno));
                return (0);
            }
        }

        file_basename--;
        *file_basename = '/';
    } else {
        if (chdir(file_name) == 0) {
            ret = 1;

            /* Return to the previous directory */
            if (chdir(curr_dir) == -1) {
                merror(CHDIR_ERROR, ARGV0, curr_dir, errno, strerror(errno));
                return (0);
            }
        } else if (errno == ENOTDIR) {
            ret = 1;
        }
    }

#else
    /* Each call below would authenticate the service account to the
     * server of a UNC path or mapped drive.
     */
    if (os_win_network_path(file_name)) {
        merror(WIN_NETPATH, ARGV0, file_name);
        return (0);
    }
    dp = opendir(file_name);
    if (dp) {
        closedir(dp);
        ret = 1;
    }
#endif /* WIN32 */
    /* Trying other calls. Each one looks the name up again and the
     * directory may be writable by other users (e.g. /tmp), so the
     * open must not block: a FIFO swapped in at that point would
     * otherwise wait for a writer forever (ANT-2026-KZAJSOET).
     */
    if ((stat(file_name, &statbuf) < 0) &&
#ifndef WIN32
            (access(file_name, F_OK) < 0) &&
            ((fd = open(file_name, O_RDONLY | O_NONBLOCK
#ifdef O_NOCTTY
                        | O_NOCTTY
#endif
                        )) < 0)) {
#else
            ((fp = fopen(file_name, "r")) == NULL)) {
#endif
        return (ret);
    }

#ifndef WIN32
    if (fd >= 0) {
        close(fd);
    }
#endif

    if (fp) {
        fclose(fp);
    }

    return (1);
}

/* Delete the process list */
int del_plist(OSList *p_list)
{
    OSListNode *l_node;
    OSListNode *p_node = NULL;

    if (p_list == NULL) {
        return (0);
    }

    l_node = OSList_GetFirstNode(p_list);
    while (l_node) {
        Proc_Info *pinfo;

        pinfo = (Proc_Info *)l_node->data;

        if (pinfo->p_name) {
            free(pinfo->p_name);
        }

        if (pinfo->p_path) {
            free(pinfo->p_path);
        }

        free(l_node->data);

        if (p_node) {
            free(p_node);
            p_node = NULL;
        }
        p_node = l_node;

        l_node = OSList_GetNextNode(p_list);
    }

    if (p_node) {
        free(p_node);
        p_node = NULL;
    }

    free(p_list);

    return (1);
}

/* Check if a process is running */
int is_process(char *value, OSList *p_list)
{
    OSListNode *l_node;
    if (p_list == NULL) {
        return (0);
    }
    if (!value) {
        return (0);
    }

    l_node = OSList_GetFirstNode(p_list);
    while (l_node) {
        Proc_Info *pinfo;

        pinfo = (Proc_Info *)l_node->data;

        /* Check if value matches */
        if (pt_matches(pinfo->p_path, value)) {
            char _b_msg[OS_SIZE_1024 + 1];

            _b_msg[OS_SIZE_1024] = '\0';

            snprintf(_b_msg, OS_SIZE_1024, " Process: %s.",
                     pinfo->p_path);

            _add_alert_msg(_b_msg);

            return (1);
        }

        l_node = OSList_GetNextNode(p_list);
    }

    return (0);
}


