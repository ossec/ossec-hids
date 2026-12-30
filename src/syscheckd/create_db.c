/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifdef __linux__
#define _GNU_SOURCE
#endif

#include "shared.h"
#include "syscheck.h"
#include "fim_sum_op.h"
#include "win_acl_op.h"
#include "os_crypto/md5/md5_op.h"
#include "os_crypto/sha1/sha1_op.h"
#include "os_crypto/sha256/sha256_op.h"
#include "os_crypto/md5_sha1/md5_sha1_op.h"
#ifdef WIN32
#include <aclapi.h>
#include <sddl.h>
#endif

/* Global variables */
static int __counter = 0;

/* When set, any opendir failure in this tree marks the walk incomplete
 * so callers (overflow delete reconcile) can refuse mass-delete recovery.
 * Single-threaded syscheck only: not re-entrant / not safe across threads. */
static int read_dir_track_complete = 0;
static int read_dir_incomplete = 0;

/* Levels below the directory the current walk started at */
static int read_dir_depth = 0;
static int read_dir_depth_warned = 0;

#ifndef WIN32
/* Directories the current walk has read, keyed by "device:inode". Created by
 * the top-level read_dir() call and freed on return so renamed directories
 * cannot be re-entered exponentially (ANT-2026-01ZBFGGU). */
#define FIM_DIR_SEEN_ROWS 65536
static OSHash *read_dir_seen = NULL;
#endif

static int read_file_at(DIR *parent, const char *entry_name,
                        const char *file_name, int opts, OSMatch *restriction);
#ifndef WIN32
static int read_dir_on(DIR *dp, const char *dir_name, int opts,
                       OSMatch *restriction);
#endif

int read_file(const char *file_name, int opts, OSMatch *restriction)
{
    return (read_file_at(NULL, NULL, file_name, opts, restriction));
}

/* Read and generate the integrity data of a file */
static int read_file_at(DIR *parent, const char *entry_name,
                        const char *file_name, int opts, OSMatch *restriction)
{
    char *buf;
    char sha1s;
    struct stat statbuf;

#ifdef WIN32
    (void)parent;
    (void)entry_name;
#endif

    /* Check if the file should be ignored */
    if (syscheck.ignore) {
        int i = 0;
        while (syscheck.ignore[i] != NULL) {
            if (syscheck_path_under(file_name, syscheck.ignore[i])) {
                return (0);
            }
            i++;
        }
    }

    /* Check in the regex entry */
    if (syscheck.ignore_regex) {
        int i = 0;
        while (syscheck.ignore_regex[i] != NULL) {
            if (OSMatch_Execute(file_name, strlen(file_name),
                                syscheck.ignore_regex[i])) {
                return (0);
            }
            i++;
        }
    }

#ifdef WIN32
    /* Refuse before stat(). A UNC path or mapped drive authenticates
     * the service account as soon as the path is opened.
     */
    if (os_win_network_path(file_name)) {
        merror(WIN_NETPATH, ARGV0, file_name);
        return (-1);
    }

    /* Win32 does not have lstat */
    if (fim_win_stat(file_name, &statbuf) < 0)
#else
    if (parent != NULL && entry_name != NULL) {
        if (fim_lstat_entry(parent, entry_name, file_name, &statbuf) < 0) {
            goto stat_failed;
        }
    } else if (fim_lstat_monitored(file_name, &statbuf) < 0)
#endif
    {
#ifndef WIN32
stat_failed:
#endif
        if (errno == ENOTDIR || errno == ELOOP) {
		/*Deletion message sending*/
		char alert_msg[OS_MAXSTR + 1];
		alert_msg[OS_MAXSTR] = '\0';
		snprintf(alert_msg, OS_MAXSTR, "-1 %s", fim_msg_name(file_name));
		send_syscheck_msg(alert_msg);
		seechanges_delfile(file_name);
		return (0);
	} else if (errno == ENOENT) {
		/* Common under realtime CREATE for short-lived files (#1792). */
		debug1("%s: DEBUG: File '%s' disappeared before scan.", ARGV0, file_name);
		return (0);
	} else if (errno == ENAMETOOLONG || errno == ELOOP) {
		/* Fails the same way every time, so the realtime queue must not retry it. */
		merror("%s: Error accessing '%s'.", ARGV0, file_name);
		return (0);
	}else{
		c_read_warn("%s: Error accessing '%s'.", ARGV0, file_name);
		return (-1);
	}
    }

    if (S_ISDIR(statbuf.st_mode)) {
#ifdef DEBUG
        verbose("%s: Reading dir: %s\n", ARGV0, file_name);
#endif

#ifdef WIN32
        /* Directory links are not supported */
        {
            DWORD dir_attrs = fim_win_get_file_attributes(file_name);
            if (dir_attrs != INVALID_FILE_ATTRIBUTES &&
                    (dir_attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
                merror("%s: WARN: Links are not supported: '%s'", ARGV0, file_name);
                /* Skipped for good, not a failure the realtime queue can retry */
                return (0);
            }
        }
#endif
#ifndef WIN32
        if (parent != NULL && entry_name != NULL) {
            DIR *child = fim_opendir_entry(parent, entry_name, file_name);

            if (child == NULL) {
                if (errno == ELOOP || errno == ENOTDIR || errno == ENOENT) {
                    char alert_msg[OS_MAXSTR + 1];

                    alert_msg[OS_MAXSTR] = '\0';
                    snprintf(alert_msg, OS_MAXSTR, "-1 %s", fim_msg_name(file_name));
                    send_syscheck_msg(alert_msg);
                    seechanges_delfile(file_name);
                    return (0);
                }
                merror("%s: WARN: Error opening directory: '%s': %s ",
                       ARGV0, file_name, strerror(errno));
                if (read_dir_track_complete) {
                    read_dir_incomplete = 1;
                }
                return (-1);
            }
            return (read_dir_on(child, file_name, opts, restriction));
        }
#endif
        return (read_dir(file_name, opts, restriction));
    }

    /* Restrict file types */
    if (restriction) {
        if (!OSMatch_Execute(file_name, strlen(file_name),
                             restriction)) {
            return (0);
        }
    }

    /* No S_ISLNK on Windows */
#ifdef WIN32
    if (S_ISREG(statbuf.st_mode))
#else
    if (S_ISREG(statbuf.st_mode) || S_ISLNK(statbuf.st_mode))
#endif
    {
        os_md5 mf_sum;
        os_sha1 sf_sum;
        os_sha256 sha256_sum;
        os_sha1 sf_sum2;
        os_sha1 sf_sum3;
        int checksum_failed = 0;

        /* Clean sums */
        strncpy(mf_sum,  "xxx", 4);
        strncpy(sf_sum,  "xxx", 4);
        strncpy(sha256_sum,  "xxx", 4);
        strncpy(sf_sum2, "xxx", 4);
        strncpy(sf_sum3, "xxx", 4);

        /* Known files are hashed by c_read_file() in the else branch below;
         * skip computing unused baseline hashes here (ANT-2026-Q1K5GLPP). */
        buf = (char *) OSHash_Get(syscheck.fp, file_name);
        if (!buf) {
        /* Generate checksums */
        if ((opts & CHECK_MD5SUM) || (opts & CHECK_SHA1SUM) || (opts & CHECK_SHA256SUM)) {
            /* If it is a link, check if dest is valid */
#ifndef WIN32
            if (S_ISLNK(statbuf.st_mode)) {
                /* Hash of the target path; replaced by the file hashes
                 * below when the link leads to a regular file. */
                if (c_read_link(file_name, mf_sum, sf_sum, sha256_sum) < 0) {
                    c_read_warn("%s: WARN: Unable to read link '%s' for checksum: %s",
                                ARGV0, file_name, strerror(errno));
                    checksum_failed = 1;
                }
                if (parent != NULL && entry_name != NULL) {
                    if (c_hash_entry_follow(parent, entry_name, file_name,
                                            &statbuf, mf_sum, sf_sum,
                                            sha256_sum) < 0) {
                        c_read_warn("%s: WARN: Unable to read file '%s' for checksum: %s",
                                    ARGV0, file_name, strerror(errno));
                        checksum_failed = 1;
                    }
                } else {
                    struct stat statbuf_lnk;
                    if (stat(file_name, &statbuf_lnk) == 0) {
                        if (S_ISREG(statbuf_lnk.st_mode)) {
                            if (c_hash_file_follow(file_name, &statbuf_lnk, mf_sum, sf_sum, sha256_sum) < 0) {
                                c_read_warn("%s: WARN: Unable to read file '%s' for checksum: %s",
                                            ARGV0, file_name, strerror(errno));
                                checksum_failed = 1;
                            }
                        }
                    }
                }
            } else {
                int hash_rc;

                if (parent != NULL && entry_name != NULL) {
                    hash_rc = c_hash_entry(parent, entry_name, file_name, &statbuf,
                                           mf_sum, sf_sum, sha256_sum);
                } else {
                    hash_rc = c_hash_file(file_name, &statbuf, mf_sum, sf_sum, sha256_sum);
                }
                if (hash_rc < 0) {
                    c_read_warn("%s: WARN: Unable to read file '%s' for checksum: %s",
                                ARGV0, file_name, strerror(errno));
                    checksum_failed = 1;
                }
            }
#else
            if (c_hash_file(file_name, &statbuf, mf_sum, sf_sum, sha256_sum) < 0) {
                c_read_warn("%s: WARN: Unable to read file '%s' for checksum: %s",
                            ARGV0, file_name, strerror(errno));
                checksum_failed = 1;
            }
#endif

            if (opts & CHECK_SEECHANGES) {
                /* 's' = seechanges + sha1 on; 'n' = seechanges + sha1 off */
                sha1s = (opts & CHECK_SHA1SUM) ? 's' : 'n';
            } else {
                sha1s = (opts & CHECK_SHA1SUM) ? '+' : '-';
            }
        } else {
            if (opts & CHECK_SEECHANGES) {
                sha1s = 'n';
            } else {
                sha1s = '-';
            }
        }

        /* Realtime must not keep an unreadable new file as an "xxx"
         * baseline. That would drop it from the retry queue. A scheduled
         * scan still stores the placeholder. */
        if (checksum_failed && c_read_holding_baseline()) {
            return (-1);
        }

        /* When hashing did not fail with an I/O error, an enabled hash that
         * is still "xxx" means the target has nothing to hash (dangling/non-
         * regular symlink or over file_max_size): mark it "none" so real <->
         * none is reported as a change (ANT-2026-QNP4ZHR3). */
        if (!checksum_failed) {
            if (opts & CHECK_MD5SUM) {
                fim_hash_set_none(mf_sum, sizeof(mf_sum));
            }
            if (opts & CHECK_SHA1SUM) {
                fim_hash_set_none(sf_sum, sizeof(sf_sum));
            }
            if (opts & CHECK_SHA256SUM) {
                fim_hash_set_none(sha256_sum, sizeof(sha256_sum));
            }
        }

        {
            char alert_msg[OS_MAXSTR + 1];
            char hash_entry[916 + 1];
            char ext_fields[384];
            char *hash_full = NULL;     /* optional ACL snapshot entry */
            alert_msg[OS_MAXSTR] = '\0';
            hash_entry[916] = '\0';
            hash_entry[0] = '\0';
            ext_fields[0] = '\0';
            alert_msg[0] = '\0';

            /* Create initial report_changes snapshot on baseline */
            if (opts & CHECK_SEECHANGES) {
                char *alertdump = seechanges_addfile(file_name);
                if (alertdump) {
                    free(alertdump);
                    alertdump = NULL;
                }
            }

#ifdef WIN32
            {
                DWORD win_attrs = 0;
                char acl_digest[33];
                char *acl_snap = NULL;
                fim_acl_t acl;
                int have_acl = 0;
                const char *uid_str;
                HANDLE hFile;
                PSID pSidOwner = NULL;
                PSECURITY_DESCRIPTOR pSD = NULL;
                DWORD dwRtnCode;
                LPSTR szSID = NULL;
                char *st_uid = NULL;

                acl_digest[0] = '\0';
                memset(&acl, 0, sizeof(acl));

                if (opts & CHECK_ATTRS) {
                    win_attrs = fim_win_get_file_attributes(file_name);
                    if (win_attrs == INVALID_FILE_ATTRIBUTES) {
                        merror("%s: WARN: Unable to get attributes for '%s' (%lu); "
                               "continuing without attribute baseline",
                               ARGV0, file_name, (unsigned long)GetLastError());
                        win_attrs = 0;
                    }
                }

                if (opts & CHECK_ACL) {
                    if (fim_win_acl_read(file_name, &acl) != 0) {
                        fim_acl_free(&acl);
                        merror("%s: WARN: Unable to read ACL for '%s'; "
                               "continuing without ACL baseline",
                               ARGV0, file_name);
                    } else if (fim_win_acl_digest(&acl, acl_digest) != 0) {
                        fim_acl_free(&acl);
                        merror("%s: WARN: Unable to digest ACL for '%s'; "
                               "continuing without ACL baseline",
                               ARGV0, file_name);
                        acl_digest[0] = '\0';
                    } else {
                        have_acl = 1;
                    }
                }

                if (have_acl) {
                    /* 9-flag format: attrs slot always present (0 if unchecked). */
                    snprintf(hash_entry, 916,
                             "%c%c%c%c%c%c%c%c+%ld:%d:%d:%d:%s:%s:%s:%lu:%s",
                             opts & CHECK_SIZE ? '+' : '-',
                             opts & CHECK_PERM ? '+' : '-',
                             opts & CHECK_OWNER ? '+' : '-',
                             opts & CHECK_GROUP ? '+' : '-',
                             opts & CHECK_MD5SUM ? '+' : '-',
                             sha1s,
                             opts & CHECK_SHA256SUM ? '+' : '-',
                             opts & CHECK_ATTRS ? '+' : '-',
                             opts & CHECK_SIZE ? (long)statbuf.st_size : 0,
                             opts & CHECK_PERM ? (int)statbuf.st_mode : 0,
                             opts & CHECK_OWNER ? (int)statbuf.st_uid : 0,
                             opts & CHECK_GROUP ? (int)statbuf.st_gid : 0,
                             opts & CHECK_MD5SUM ? mf_sum : "xxx",
                             opts & CHECK_SHA1SUM ? sf_sum : "xxx",
                             opts & CHECK_SHA256SUM ? sha256_sum : "xxx",
                             (opts & CHECK_ATTRS) ? (unsigned long)win_attrs : 0UL,
                             acl_digest);
                    /* Bound the cached ACL snapshot to OS_MAXSTR (matching
                     * c_read_file()) so large inheritable DACLs cannot
                     * exhaust agent memory (ANT-2026-BWI3SKMH). */
                    {
                        size_t he_len = strlen(hash_entry);
                        size_t snap_cap = (he_len + 2 < (size_t)OS_MAXSTR)
                                          ? ((size_t)OS_MAXSTR - he_len - 1) : 0;

                        if (snap_cap > 1) {
                            os_calloc(snap_cap, sizeof(char), acl_snap);
                            if (fim_win_acl_snapshot(&acl, acl_snap, snap_cap) != 0) {
                                free(acl_snap);
                                acl_snap = NULL;
                            }
                        }
                        fim_acl_free(&acl);

                        {
                            size_t snap_len = acl_snap ? strlen(acl_snap) : 0;

                            os_calloc(he_len + (snap_len ? (1 + snap_len) : 0) + 1,
                                      sizeof(char), hash_full);
                            memcpy(hash_full, hash_entry, he_len);
                            if (snap_len > 0) {
                                hash_full[he_len] = '\n';
                                memcpy(hash_full + he_len + 1, acl_snap, snap_len + 1);
                            } else {
                                hash_full[he_len] = '\0';
                            }
                        }
                    }
                } else if (opts & CHECK_ATTRS) {
                    snprintf(hash_entry, 916,
                             "%c%c%c%c%c%c%c+%ld:%d:%d:%d:%s:%s:%s:%lu",
                             opts & CHECK_SIZE ? '+' : '-',
                             opts & CHECK_PERM ? '+' : '-',
                             opts & CHECK_OWNER ? '+' : '-',
                             opts & CHECK_GROUP ? '+' : '-',
                             opts & CHECK_MD5SUM ? '+' : '-',
                             sha1s,
                             opts & CHECK_SHA256SUM ? '+' : '-',
                             opts & CHECK_SIZE ? (long)statbuf.st_size : 0,
                             opts & CHECK_PERM ? (int)statbuf.st_mode : 0,
                             opts & CHECK_OWNER ? (int)statbuf.st_uid : 0,
                             opts & CHECK_GROUP ? (int)statbuf.st_gid : 0,
                             opts & CHECK_MD5SUM ? mf_sum : "xxx",
                             opts & CHECK_SHA1SUM ? sf_sum : "xxx",
                             opts & CHECK_SHA256SUM ? sha256_sum : "xxx",
                             (unsigned long)win_attrs);
                } else {
                    snprintf(hash_entry, 916, "%c%c%c%c%c%c%c%ld:%d:%d:%d:%s:%s:%s",
                             opts & CHECK_SIZE ? '+' : '-',
                             opts & CHECK_PERM ? '+' : '-',
                             opts & CHECK_OWNER ? '+' : '-',
                             opts & CHECK_GROUP ? '+' : '-',
                             opts & CHECK_MD5SUM ? '+' : '-',
                             sha1s,
                             opts & CHECK_SHA256SUM ? '+' : '-',
                             opts & CHECK_SIZE ? (long)statbuf.st_size : 0,
                             opts & CHECK_PERM ? (int)statbuf.st_mode : 0,
                             opts & CHECK_OWNER ? (int)statbuf.st_uid : 0,
                             opts & CHECK_GROUP ? (int)statbuf.st_gid : 0,
                             opts & CHECK_MD5SUM ? mf_sum : "xxx",
                             opts & CHECK_SHA1SUM ? sf_sum : "xxx",
                             opts & CHECK_SHA256SUM ? sha256_sum : "xxx");
                }

                /* Owner SID for the manager alert (reuse attrs/ACL above).
                 * Never send CreateFile=/GetSecurityInfo= on the integrity
                 * channel (#1581); log and skip this file for the scan. */
                alert_msg[OS_MAXSTR] = '\0';
                hFile = fim_win_create_file(file_name, GENERIC_READ,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hFile == INVALID_HANDLE_VALUE) {
                    c_read_warn("%s: WARN: CreateFile failed for '%s' (%lu); "
                                "skipping file this scan",
                                ARGV0, file_name, (unsigned long)GetLastError());
                    free(hash_full);
                    free(acl_snap);
                    return -1;
                }

                dwRtnCode = GetSecurityInfo(hFile, SE_FILE_OBJECT,
                                            OWNER_SECURITY_INFORMATION,
                                            &pSidOwner, NULL, NULL, NULL, &pSD);
                if (dwRtnCode != ERROR_SUCCESS) {
                    c_read_warn("%s: WARN: GetSecurityInfo failed for '%s' (%lu); "
                                "skipping file this scan",
                                ARGV0, file_name, (unsigned long)dwRtnCode);
                    CloseHandle(hFile);
                    free(hash_full);
                    free(acl_snap);
                    return -1;
                }

                ConvertSidToStringSid(pSidOwner, &szSID);
                if (szSID) {
                    st_uid = (char *)calloc(strlen(szSID) + 1, 1);
                    memcpy(st_uid, szSID, strlen(szSID));
                }
                LocalFree(szSID);
                fim_format_ext_fields(&statbuf, hFile, pSidOwner,
                                      (opts & CHECK_OWNER) ? 1 : 0,
                                      (opts & CHECK_GROUP) ? 1 : 0,
                                      (opts & CHECK_MTIME) ? 1 : 0,
                                      (opts & CHECK_INODE) ? 1 : 0,
                                      have_acl ? 0 : ((opts & CHECK_ATTRS) ? 1 : 2),
                                      ext_fields, sizeof(ext_fields));
                if (pSD) {
                    LocalFree(pSD);
                }
                CloseHandle(hFile);

                /* Keep cached baseline aligned with c_read_file() extended fields. */
                if (ext_fields[0] != '\0') {
                    size_t he_len = strlen(hash_entry);
                    size_t ext_len = strlen(ext_fields);

                    if (he_len + ext_len < sizeof(hash_entry)) {
                        memcpy(hash_entry + he_len, ext_fields, ext_len + 1);
                    }
                    if (hash_full) {
                        char *nl = strchr(hash_full, '\n');
                        size_t base_len = nl ? (size_t)(nl - hash_full) : strlen(hash_full);
                        size_t tail_len = nl ? strlen(nl) : 0;
                        char *rebuilt = NULL;

                        os_calloc(base_len + ext_len + tail_len + 1, sizeof(char), rebuilt);
                        memcpy(rebuilt, hash_full, base_len);
                        memcpy(rebuilt + base_len, ext_fields, ext_len);
                        if (tail_len > 0) {
                            memcpy(rebuilt + base_len + ext_len, nl, tail_len + 1);
                        } else {
                            rebuilt[base_len + ext_len] = '\0';
                        }
                        free(hash_full);
                        hash_full = rebuilt;
                    }
                }

                uid_str = (opts & CHECK_OWNER) ? (st_uid ? st_uid : "0") : "0";

                if (have_acl) {
                    snprintf(alert_msg, OS_MAXSTR, "%ld:%d:%s:%d:%s:%s:%s:%lu:%s%s %s",
                             opts & CHECK_SIZE ? (long)statbuf.st_size : 0,
                             opts & CHECK_PERM ? (int)statbuf.st_mode : 0,
                             uid_str,
                             opts & CHECK_GROUP ? (int)statbuf.st_gid : 0,
                             opts & CHECK_MD5SUM ? mf_sum : "xxx",
                             opts & CHECK_SHA1SUM ? sf_sum : "xxx",
                             opts & CHECK_SHA256SUM ? sha256_sum : "xxx",
                             (opts & CHECK_ATTRS) ? (unsigned long)win_attrs : 0UL,
                             acl_digest,
                             ext_fields,
                             fim_msg_name(file_name));
                } else if (opts & CHECK_ATTRS) {
                    snprintf(alert_msg, OS_MAXSTR, "%ld:%d:%s:%d:%s:%s:%s:%lu%s %s",
                             opts & CHECK_SIZE ? (long)statbuf.st_size : 0,
                             opts & CHECK_PERM ? (int)statbuf.st_mode : 0,
                             uid_str,
                             opts & CHECK_GROUP ? (int)statbuf.st_gid : 0,
                             opts & CHECK_MD5SUM ? mf_sum : "xxx",
                             opts & CHECK_SHA1SUM ? sf_sum : "xxx",
                             opts & CHECK_SHA256SUM ? sha256_sum : "xxx",
                             (unsigned long)win_attrs,
                             ext_fields,
                             fim_msg_name(file_name));
                } else {
                    snprintf(alert_msg, OS_MAXSTR, "%ld:%d:%s:%d:%s:%s:%s%s %s",
                             opts & CHECK_SIZE ? (long)statbuf.st_size : 0,
                             opts & CHECK_PERM ? (int)statbuf.st_mode : 0,
                             uid_str,
                             opts & CHECK_GROUP ? (int)statbuf.st_gid : 0,
                             opts & CHECK_MD5SUM ? mf_sum : "xxx",
                             opts & CHECK_SHA1SUM ? sf_sum : "xxx",
                             opts & CHECK_SHA256SUM ? sha256_sum : "xxx",
                             ext_fields,
                             fim_msg_name(file_name));
                }
                free(st_uid);
                free(acl_snap);
                acl_snap = NULL;
            }
#else
            fim_format_ext_fields(&statbuf,
                                  (opts & CHECK_OWNER) ? 1 : 0,
                                  (opts & CHECK_GROUP) ? 1 : 0,
                                  (opts & CHECK_MTIME) ? 1 : 0,
                                  (opts & CHECK_INODE) ? 1 : 0,
                                  ext_fields, sizeof(ext_fields));

            snprintf(hash_entry, 916, "%c%c%c%c%c%c%c%ld:%d:%d:%d:%s:%s:%s%s",
                     opts & CHECK_SIZE ? '+' : '-',
                     opts & CHECK_PERM ? '+' : '-',
                     opts & CHECK_OWNER ? '+' : '-',
                     opts & CHECK_GROUP ? '+' : '-',
                     opts & CHECK_MD5SUM ? '+' : '-',
                     sha1s,
                     opts & CHECK_SHA256SUM ? '+' : '-',
                     opts & CHECK_SIZE ? (long)statbuf.st_size : 0,
                     opts & CHECK_PERM ? (int)statbuf.st_mode : 0,
                     opts & CHECK_OWNER ? (int)statbuf.st_uid : 0,
                     opts & CHECK_GROUP ? (int)statbuf.st_gid : 0,
                     opts & CHECK_MD5SUM ? mf_sum : "xxx",
                     opts & CHECK_SHA1SUM ? sf_sum : "xxx",
                     opts & CHECK_SHA256SUM ? sha256_sum : "xxx",
                     ext_fields);

            snprintf(alert_msg, OS_MAXSTR, "%ld:%d:%d:%d:%s:%s:%s%s %s",
                     opts & CHECK_SIZE ? (long)statbuf.st_size : 0,
                     opts & CHECK_PERM ? (int)statbuf.st_mode : 0,
                     opts & CHECK_OWNER ? (int)statbuf.st_uid : 0,
                     opts & CHECK_GROUP ? (int)statbuf.st_gid : 0,
                     opts & CHECK_MD5SUM ? mf_sum : "xxx",
                     opts & CHECK_SHA1SUM ? sf_sum : "xxx",
                     opts & CHECK_SHA256SUM ? sha256_sum : "xxx",
                     ext_fields,
                     fim_msg_name(file_name));
#endif
            if (send_syscheck_msg(alert_msg) == 0) {
                char *to_store = hash_full ? hash_full : strdup(hash_entry);
                hash_full = NULL;
                if (!to_store || OSHash_Add(syscheck.fp, file_name, to_store) <= 0) {
                    free(to_store);
                    merror("%s: ERROR: Unable to add file to db: %s", ARGV0, file_name);
                }
            } else {
                free(hash_full);
                merror("%s: WARN: Failed to send syscheck baseline for '%s'. "
                      "File will be retried on the next scan.", ARGV0, file_name);
            }
        }
        } else {
            char alert_msg[OS_MAXSTR + 1];
            char c_sum[OS_MAXSTR + 1];

            c_sum[0] = '\0';
            c_sum[OS_MAXSTR] = '\0';
            alert_msg[0] = '\0';
            alert_msg[OS_MAXSTR] = '\0';

#ifdef WIN32
            /* Keep local cache flag format aligned with current directory opts. */
            {
                int cur_off = fim_sum_data_offset(buf);
                int want_attrs = (opts & CHECK_ATTRS) ? 1 : 0;
                int want_acl = (opts & CHECK_ACL) ? 1 : 0;
                int need = 7;

                if (want_acl) {
                    need = 9;
                } else if (want_attrs) {
                    need = 8;
                }

                if (cur_off != need ||
                        (need >= 8 && ((buf[7] == '+') != want_attrs)) ||
                        (need >= 9 && ((buf[8] == '+') != want_acl))) {
                    char *upgraded;
                    size_t blen = strlen(buf);
                    size_t data_len = (blen > (size_t)cur_off) ? (blen - (size_t)cur_off) : 0;

                    os_calloc((size_t)need + data_len + 1, sizeof(char), upgraded);
                    /* Copy only the old flag prefix — never pull size digits
                     * from legacy 6-flag entries into the flag slots. */
                    {
                        size_t flag_copy = (cur_off < 7) ? (size_t)cur_off : 7;

                        memcpy(upgraded, buf, flag_copy);
                        if (cur_off < 7) {
                            upgraded[6] = (opts & CHECK_SHA256SUM) ? '+' : '-';
                        }
                    }
                    if (need >= 8) {
                        upgraded[7] = want_attrs ? '+' : '-';
                    }
                    if (need >= 9) {
                        upgraded[8] = want_acl ? '+' : '-';
                    }
                    if (data_len > 0) {
                        memcpy(upgraded + need, buf + cur_off, data_len + 1);
                    } else {
                        upgraded[need] = '\0';
                    }
                    if (OSHash_Update(syscheck.fp, file_name, upgraded) == 1) {
                        free(buf);
                        buf = upgraded;
                    } else {
                        free(upgraded);
                    }
                }
            }
#endif

            /* If it returns < 0, we have already alerted (missing file) or
             * skipped (checksum read failure). */
            if (c_read_file(file_name, buf, c_sum) < 0) {
                return (0);
            }

            {
                int sum_off = fim_sum_data_offset(buf);

                if (!fim_sum_equal(c_sum, buf + sum_off)) {
                    /* Send every difference to the manager, including xxx -> real
                     * after a restart (ANT-2026-0OLUX565); analysisd decides
                     * whether to alert or update quietly. */
                    seechanges_txn_t *diff_txn = NULL;
                    alert_msg[OS_MAXSTR] = '\0';
                    #ifdef WIN32
                    {
                        char *sum_only = NULL;
                        char *acl_txt = NULL;
                        char *fullalert = NULL;
                        int has_acl = 0;
                        size_t slen = fim_sum_data_len(c_sum);

                        os_calloc(OS_MAXSTR + 1, sizeof(char), sum_only);
                        os_calloc(OS_MAXSTR + 1, sizeof(char), acl_txt);
                        if (slen > (size_t)OS_MAXSTR) {
                            slen = (size_t)OS_MAXSTR;
                        }
                        memcpy(sum_only, c_sum, slen);
                        sum_only[slen] = '\0';

                        /* fim_win_acl_change_text() already no-ops unless the
                         * new sum carries an ACL digest/snapshot that changed,
                         * so do not gate on sum_off (legacy 7/8-flag cache).
                         * Cap ACL diff text at 4096 bytes so alerts stay under
                         * OS_MAXSTR - OS_HEADER_SIZE (ANT-2026-BWI3SKMH). */
                        has_acl = (fim_win_acl_change_text(buf + sum_off, c_sum,
                                                           acl_txt, 4096) > 0);
                        if (buf[5] == 's' || buf[5] == 'n') {
                            fullalert = seechanges_addfile_txn(file_name, &diff_txn);
                        }
                        if (has_acl && fullalert) {
                            const char *trunc_marker = "\n... diff was truncated ...";
                            int max_msg = OS_MAXSTR - OS_HEADER_SIZE;
                            int prefix_len = snprintf(alert_msg, (size_t)max_msg + 1,
                                                      "%s %s\n%s\nWhat changed:\n",
                                                      sum_only, fim_msg_name(file_name), acl_txt);
                            if (prefix_len > 0 && prefix_len < max_msg) {
                                size_t avail = (size_t)(max_msg - prefix_len);
                                size_t flen = strlen(fullalert);
                                if (flen <= avail) {
                                    memcpy(alert_msg + prefix_len, fullalert, flen + 1);
                                } else if (avail > strlen(trunc_marker)) {
                                    size_t keep = avail - strlen(trunc_marker);
                                    char *nl;
                                    memcpy(alert_msg + prefix_len, fullalert, keep);
                                    alert_msg[prefix_len + keep] = '\0';
                                    nl = strrchr(alert_msg + prefix_len, '\n');
                                    if (nl) {
                                        *nl = '\0';
                                    }
                                    strncat(alert_msg, trunc_marker,
                                            (size_t)max_msg - strlen(alert_msg));
                                }
                            }
                        } else if (has_acl) {
                            snprintf(alert_msg, OS_MAXSTR, "%s %s\n%s",
                                     sum_only, fim_msg_name(file_name), acl_txt);
                        } else if (fullalert) {
                            snprintf(alert_msg, OS_MAXSTR, "%s %s\n%s",
                                     sum_only, fim_msg_name(file_name), fullalert);
                        } else {
                            snprintf(alert_msg, OS_MAXSTR, "%s %s",
                                     sum_only, fim_msg_name(file_name));
                        }
                        free(fullalert);
                        free(sum_only);
                        free(acl_txt);
                    }
                    #else
                    {
                        char *fullalert = NULL;
                        if (buf[5] == 's' || buf[5] == 'n') {
                            fullalert = seechanges_addfile_txn(file_name, &diff_txn);
                            if (fullalert) {
                                snprintf(alert_msg, OS_MAXSTR, "%s %s\n%s",
                                         c_sum, fim_msg_name(file_name), fullalert);
                                free(fullalert);
                                fullalert = NULL;
                            } else {
                                snprintf(alert_msg, OS_MAXSTR, "%s %s",
                                         c_sum, fim_msg_name(file_name));
                            }
                        } else {
                            snprintf(alert_msg, OS_MAXSTR, "%s %s",
                                     c_sum, fim_msg_name(file_name));
                        }
                    }
                    #endif
                    if (send_syscheck_msg(alert_msg) != 0) {
                        seechanges_txn_rollback(diff_txn);
                        merror("%s: WARN: Failed to send syscheck update for '%s'. "
                              "Change will be retried on the next scan.", ARGV0, file_name);
                        return (0);
                    }
                    seechanges_txn_commit(diff_txn);

                    /* Refresh local cache only after successful send. */
                    {
                        char *updated;
                        char *old_data = buf;
                        int nflags;
                        int fields = 1;
                        size_t clen = fim_sum_data_len(c_sum);
                        size_t i;

                        for (i = 0; i < clen; i++) {
                            if (c_sum[i] == ':') {
                                fields++;
                            }
                        }
                        if (fields >= 9) {
                            nflags = 9;
                        } else if (fields >= 8) {
                            nflags = 8;
                        } else {
                            nflags = 7;
                        }

                        os_calloc((size_t)nflags + strlen(c_sum) + 1, sizeof(char), updated);
                        /* Copy only the old flag prefix — never pull size digits
                         * from legacy 6-flag entries into the flag slots. */
                        {
                            size_t flag_copy = (sum_off < 7) ? (size_t)sum_off : 7;

                            memcpy(updated, buf, flag_copy);
                            if (sum_off < 7) {
                                /* Legacy cache had no sha256 enable flag. */
                                updated[6] = '-';
                            }
                        }
                        if (nflags >= 8) {
                            updated[7] = (fields >= 8) ? '+' : '-';
                            /* When only ACL forced the attrs slot, keep the slot
                             * disabled unless the old entry marked attrs enabled. */
                            if (fields == 9 && (sum_off < 8 || buf[7] != '+')) {
                                updated[7] = '-';
                            }
                        }
                        if (nflags >= 9) {
                            updated[8] = '+';
                        }
                        memcpy(updated + nflags, c_sum, strlen(c_sum) + 1);
                        if (OSHash_Update(syscheck.fp, file_name, updated) == 1) {
                            free(old_data);
                        } else {
                            free(updated);
                        }
                    }
                }
            }
        }

        /* Sleep here too (skip during realtime processing so directory events
         * cannot stall the single-threaded realtime loop, ANT-2026-G616UKHO). */
        if (!c_read_holding_baseline() && __counter >= (syscheck.sleep_after)) {
            sleep(syscheck.tsleep);
            __counter = 0;
        }
        __counter++;

#ifdef DEBUG
        verbose("%s: file '%s %s'", ARGV0, file_name, mf_sum);
#endif
    } else {
#ifdef DEBUG
        verbose("%s: *** IRREG file: '%s'\n", ARGV0, file_name);
#endif
    }

    return (0);
}

#ifdef WIN32
static int win_is_default_optional_path(const char *dir_name)
{
    int di = 0;
    const char *defaultfilesn[] = {
        "C:/autoexec.bat",
        "C:/config.sys",
        "C:/WINDOWS/System32/eventcreate.exe",
        "C:/WINDOWS/System32/eventtriggers.exe",
        "C:/WINDOWS/System32/tlntsvr.exe",
        "C:/WINDOWS/System32/Tasks",
        NULL
    };

    while (defaultfilesn[di] != NULL) {
        if (strcmp(defaultfilesn[di], dir_name) == 0) {
            return (1);
        }
        di++;
    }
    return (0);
}

int read_dir(const char *dir_name, int opts, OSMatch *restriction)
{
    size_t dir_size;
    size_t wlen = 0;
    WCHAR *wdir;
    WCHAR *wpat;
    DWORD attrs;
    DWORD err;
    WIN32_FIND_DATAW fdata;
    HANDLE hfind;
    char f_name[PATH_MAX + 2];
    char entry_utf8[MAX_PATH * 3 + 1];
    int warned_long = 0;

    /* FindFirstFileW contacts the target immediately; refuse UNC / mapped drives. */
    if (os_win_network_path(dir_name)) {
        merror(WIN_NETPATH, ARGV0, dir_name);
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    /* Directory should be valid */
    dir_size = strlen(dir_name);
    if (dir_size > PATH_MAX) {
        merror(NULL_ERROR, ARGV0);
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    /* Every level is a recursion, so do not follow a tree forever */
    if (read_dir_depth >= MAX_DIR_DEPTH) {
        if (!read_dir_depth_warned) {
            merror("%s: WARN: Directory '%s' is %d or more levels deep. "
                   "Not scanning it.", ARGV0, dir_name, MAX_DIR_DEPTH);
            read_dir_depth_warned = 1;
        }
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    if (syscheck.skip_nfs) {
        short is_nfs = IsNFS(dir_name);
        if (is_nfs != 0) {
            if (read_dir_track_complete) {
                read_dir_incomplete = 1;
            }
            return (is_nfs);
        }
    }

    wdir = os_win_utf8_to_wide(dir_name);
    if (wdir == NULL) {
        merror("%s: WARN: Unable to convert directory path '%s' to UTF-16 (error %lu).",
               ARGV0, dir_name, (unsigned long)GetLastError());
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    attrs = GetFileAttributesW(wdir);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        err = GetLastError();
        free(wdir);
        if (!win_is_default_optional_path(dir_name)) {
            merror("%s: WARN: Error opening directory: '%s': error %lu",
                   ARGV0, dir_name, (unsigned long)err);
        }
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    /* Configured <directories> entry can be a single file (ENOTDIR on POSIX). */
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        free(wdir);
        if (read_file(dir_name, opts, restriction) == 0) {
            return (0);
        }
        if (!win_is_default_optional_path(dir_name)) {
            merror("%s: WARN: Error opening directory: '%s': %s ",
                   ARGV0, dir_name, strerror(errno));
        }
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    /* Build wide wildcard search pattern: "<wdir>\*" (or "<wdir>*" if trailing sep). */
    while (wdir[wlen] != 0) {
        wlen++;
    }
    os_calloc(wlen + 3, sizeof(WCHAR), wpat);
    memcpy(wpat, wdir, wlen * sizeof(WCHAR));
    if (wlen > 0 && wpat[wlen - 1] != (WCHAR)'\\' && wpat[wlen - 1] != (WCHAR)'/') {
        wpat[wlen++] = (WCHAR)'\\';
    }
    wpat[wlen++] = (WCHAR)'*';
    wpat[wlen] = 0;

    hfind = FindFirstFileW(wpat, &fdata);
    err = GetLastError();
    free(wpat);
    free(wdir);

    if (hfind == INVALID_HANDLE_VALUE) {
        /* Empty root directory (e.g. drive root without '.' / '..'). */
        if (err == ERROR_FILE_NOT_FOUND) {
            if (opts & CHECK_REALTIME) {
                realtime_adddir(dir_name, opts);
            }
            return (0);
        }
        if (!win_is_default_optional_path(dir_name)) {
            merror("%s: WARN: Error opening directory: '%s': error %lu",
                   ARGV0, dir_name, (unsigned long)err);
        }
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    /* Check for real time flag. On Windows, ReadDirectoryChangesW is armed
     * with bWatchSubtree=TRUE, so once the root watch is installed do not
     * re-register every subdirectory (ANT-2026-OT0004UB). */
    if (opts & CHECK_REALTIME) {
        if (realtime_adddir(dir_name, opts) > 0) {
            opts &= ~CHECK_REALTIME;
        }
    }

    f_name[PATH_MAX + 1] = '\0';
    do {
        /* Ignore . and .. */
        if (fdata.cFileName[0] == (WCHAR)'.' &&
                (fdata.cFileName[1] == 0 ||
                 (fdata.cFileName[1] == (WCHAR)'.' && fdata.cFileName[2] == 0))) {
            continue;
        }

        if (os_win_wide_to_utf8(fdata.cFileName, -1,
                                entry_utf8, sizeof(entry_utf8)) < 0) {
            merror("%s: WARN: Unable to convert filename under '%s' to UTF-8 "
                   "(error %lu); skipping entry.",
                   ARGV0, dir_name, (unsigned long)GetLastError());
            if (read_dir_track_complete) {
                read_dir_incomplete = 1;
            }
            continue;
        }

        if (strchr(entry_utf8, '/') != NULL || strchr(entry_utf8, '\\') != NULL) {
            continue;
        }

        if (OS_SyscheckJoinEntryPath(f_name, sizeof(f_name), dir_name, dir_size,
                                     entry_utf8) != 0) {
            if (!warned_long) {
                merror("%s: WARN: Path too long, skipping entries under '%s'",
                       ARGV0, dir_name);
                warned_long = 1;
            }
            if (read_dir_track_complete) {
                read_dir_incomplete = 1;
            }
            continue;
        }

        if ((opts & CHECK_NORECURSE) &&
                (fdata.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            continue;
        }

        read_dir_depth++;
        read_file_at(NULL, NULL, f_name, opts, restriction);
        read_dir_depth--;
    } while (FindNextFileW(hfind, &fdata));

    err = GetLastError();
    FindClose(hfind);
    if (err != ERROR_NO_MORE_FILES) {
        merror("%s: WARN: Error reading directory: '%s': error %lu",
               ARGV0, dir_name, (unsigned long)err);
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    return (0);
}
#else /* !WIN32 */

int read_dir(const char *dir_name, int opts, OSMatch *restriction)
{
    short is_nfs;
    DIR *dp;

    /* Directory should be valid */
    if (strlen(dir_name) > PATH_MAX) {
        merror(NULL_ERROR, ARGV0);
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    /* Every level is a recursion, so do not follow a tree forever */
    if (read_dir_depth >= MAX_DIR_DEPTH) {
        if (!read_dir_depth_warned) {
            merror("%s: WARN: Directory '%s' is %d or more levels deep. "
                   "Not scanning it.", ARGV0, dir_name, MAX_DIR_DEPTH);
            read_dir_depth_warned = 1;
        }
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    /* Should we check for NFS? */
    if(syscheck.skip_nfs)
    {
        is_nfs = IsNFS(dir_name);
        if(is_nfs != 0)
        {
            // Error will be -1, and 1 means skipped
            if (read_dir_track_complete) {
                read_dir_incomplete = 1;
            }
            return(is_nfs);
        }
    }


    /* Open the directory without following symlinks past the literal
     * configured prefix (ANT-2026-JT5K9E27). */
    dp = fim_opendir_monitored(dir_name);
    if (!dp) {
        if (errno == ENOTDIR || errno == ELOOP) {
            if (read_file(dir_name, opts, restriction) == 0) {
                return (0);
            }
        }

        merror("%s: WARN: Error opening directory: '%s': %s ",
               ARGV0,
               dir_name,
               strerror(errno));
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        return (-1);
    }

    /* A walk starts here. Nested directories go straight to read_dir_on(). */
    if (read_dir_seen == NULL) {
        int rc;

        read_dir_seen = OSHash_Create();
        if (read_dir_seen != NULL) {
            OSHash_setSize(read_dir_seen, FIM_DIR_SEEN_ROWS);
        }
        rc = read_dir_on(dp, dir_name, opts, restriction);
        if (read_dir_seen != NULL) {
            read_dir_seen = (OSHash *)OSHash_Free(read_dir_seen);
        }
        return (rc);
    }

    return (read_dir_on(dp, dir_name, opts, restriction));
}

static int read_dir_on(DIR *dp, const char *dir_name, int opts,
                       OSMatch *restriction)
{
    size_t dir_size;
    char f_name[PATH_MAX + 2];
    int warned_long = 0;
    struct dirent *entry;

    f_name[PATH_MAX + 1] = '\0';
    dir_size = strlen(dir_name);

    /* Nested directories enter here without going through read_dir(),
     * which is where the depth cap and NFS skip used to run. */
    if (read_dir_depth >= MAX_DIR_DEPTH) {
        if (!read_dir_depth_warned) {
            merror("%s: WARN: Directory '%s' is %d or more levels deep. "
                   "Not scanning it.", ARGV0, dir_name, MAX_DIR_DEPTH);
            read_dir_depth_warned = 1;
        }
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        closedir(dp);
        return (-1);
    }

    if (syscheck.skip_nfs) {
        short is_nfs = IsNFS(dir_name);

        if (is_nfs != 0) {
            if (read_dir_track_complete) {
                read_dir_incomplete = 1;
            }
            closedir(dp);
            return (is_nfs);
        }
    }

    /* Check for real time flag (watch the open directory fd, ANT-2026-37849G6U) */
    if (opts & CHECK_REALTIME) {
#if defined(INOTIFY_ENABLED)
        realtime_adddir_fd(dirfd(dp), dir_name, opts);
#else
        merror("%s: WARN: realtime monitoring request on unsupported system for '%s'",
                ARGV0,
                dir_name
        );
#endif
    }

    /* Read each directory at most once per walk so a local user cannot stall
     * syscheckd by renaming a scanned directory ahead of readdir()
     * (ANT-2026-01ZBFGGU). Runs after realtime_adddir_fd() so the watch
     * still tracks the new name. On Linux 5.8+, include STATX_MNT_ID so
     * distinct bind mounts of the same directory are still scanned. */
    if (read_dir_seen != NULL) {
        struct stat dir_sb;
        unsigned long long mnt_id = 0;
        char dir_id[96];

        if (fstat(dirfd(dp), &dir_sb) == 0) {
#if defined(__linux__) && defined(STATX_MNT_ID) && defined(AT_EMPTY_PATH)
            struct statx dir_stx;

            if (statx(dirfd(dp), "", AT_EMPTY_PATH, STATX_MNT_ID, &dir_stx) == 0 &&
                    (dir_stx.stx_mask & STATX_MNT_ID)) {
                mnt_id = (unsigned long long)dir_stx.stx_mnt_id;
            }
#endif
            snprintf(dir_id, sizeof(dir_id), "%llu:%llu:%llu",
                     (unsigned long long)dir_sb.st_dev,
                     (unsigned long long)dir_sb.st_ino,
                     mnt_id);
            if (OSHash_Add(read_dir_seen, dir_id, NULL) == 1) {
                debug1("%s: DEBUG: Directory '%s' was already read by this "
                       "scan. Not reading it again.", ARGV0, dir_name);
                closedir(dp);
                return (0);
            }
        }
    }

    errno = 0;
    while ((entry = readdir(dp)) != NULL) {
        /* Ignore . and ..  */
        if ((strcmp(entry->d_name, ".") == 0) ||
                (strcmp(entry->d_name, "..") == 0) ||
                strchr(entry->d_name, '/') != NULL) {
            continue;
        }

        /* Skip entries that do not fit; avoids unsigned wrap in the old
         * PATH_MAX - dir_size - 2 strncpy size (ANT-2026-1UF4D24F). */
        if (OS_SyscheckJoinEntryPath(f_name, sizeof(f_name), dir_name, dir_size,
                                     entry->d_name) != 0) {
            static fim_warn_rl_t path_long_rl = {0, 0, 0};
            if (!warned_long &&
                    fim_warn_ratelimit(&path_long_rl, "paths too long to scan")) {
                merror("%s: WARN: Path too long, skipping entries under '%s'",
                       ARGV0, dir_name);
            }
            warned_long = 1;
            if (read_dir_track_complete) {
                read_dir_incomplete = 1;
            }
            errno = 0;
            continue;
        }

        /* Check if the file is a directory */
        if(opts & CHECK_NORECURSE) {
            struct stat recurse_sb;
            if (fim_lstat_entry(dp, entry->d_name, f_name, &recurse_sb) < 0) {
                merror("%s: ERR: Cannot stat %s: %s", ARGV0, f_name, strerror(errno));
            } else {
                switch (recurse_sb.st_mode & S_IFMT) {
                    case S_IFDIR:
                        continue;
                        break;
                }
            }
        }


        /* Check integrity of the file. The entry is resolved on dp, not
         * by rebuilding the path from / (ANT-2026-MBH20U16). */
        read_dir_depth++;
        read_file_at(dp, entry->d_name, f_name, opts, restriction);
        read_dir_depth--;
        errno = 0;
    }

    /* readdir() returns NULL on EOF and on error; distinguish via errno. */
    if (errno != 0) {
        merror("%s: WARN: Error reading directory: '%s': %s ",
               ARGV0, dir_name, strerror(errno));
        if (read_dir_track_complete) {
            read_dir_incomplete = 1;
        }
        closedir(dp);
        return (-1);
    }

    closedir(dp);
    return (0);
}
#endif /* WIN32 */

/* Like read_dir(), but returns -1 if any directory in the tree could not
 * be opened (including nested dirs). Used when a failed walk must not be
 * treated as evidence that cached paths were deleted. */
int read_dir_complete(const char *dir_name, int opts, OSMatch *restriction)
{
    int rc;

    read_dir_track_complete = 1;
    read_dir_incomplete = 0;
    read_dir_depth = 0;
    read_dir_depth_warned = 0;
    rc = read_dir(dir_name, opts, restriction);
    read_dir_track_complete = 0;

    if (rc != 0 || read_dir_incomplete) {
        return (-1);
    }
    return (0);
}

int run_dbcheck()
{
    int i = 0;

    __counter = 0;
    fim_hash_cache_begin();
    while (syscheck.dir[i] != NULL) {
        /* Periodic walks only see names that still exist. After a complete
         * tree pass, drop cached paths that are gone (Windows FindFirstFile
         * and Unix readdir share this gap without realtime). An incomplete
         * walk must not look like a mass delete. */
        if (read_dir_complete(syscheck.dir[i], syscheck.opts[i],
                              syscheck.filerestrict[i]) == 0) {
            syscheck_reconcile_missing(syscheck.dir[i]);
        } else {
            merror("%s: WARN: syscheck scan of '%s' incomplete; "
                   "skipping delete reconciliation.",
                   ARGV0, syscheck.dir[i]);
        }
        i++;
    }
    fim_hash_cache_end();

    return (0);
}

int create_db()
{
    int i = 0;

    /* Create store data */
    syscheck.fp = OSHash_Create();
    if (!syscheck.fp) {
        ErrorExit("%s: Unable to create syscheck database."
                  ". Exiting.", ARGV0);
    }

    if (!OSHash_setSize(syscheck.fp, 2048)) {
        merror(LIST_ERROR, ARGV0);
        return (0);
    }

    if ((syscheck.dir == NULL) || (syscheck.dir[0] == NULL)) {
        merror("%s: No directories to check.", ARGV0);
        return (-1);
    }

    merror("%s: INFO: Starting syscheck database (pre-scan).", ARGV0);

    /* Read all available directories */
    __counter = 0;
    fim_hash_cache_begin();
    do {
        read_dir_depth = 0;
        read_dir_depth_warned = 0;
        if (read_dir(syscheck.dir[i], syscheck.opts[i], syscheck.filerestrict[i]) == 0) {
            debug2("%s: Directory loaded from syscheck db: %s", ARGV0, syscheck.dir[i]);
        }
        i++;
    } while (syscheck.dir[i] != NULL);
    fim_hash_cache_end();

#if defined (INOTIFY_ENABLED) || defined (WIN32)
    if (syscheck.realtime && (syscheck.realtime->fd >= 0)) {
        verbose("%s: INFO: Real time file monitoring started.", ARGV0);
    }
#endif
    merror("%s: INFO: Finished creating syscheck database (pre-scan "
           "completed).", ARGV0);
    return (0);
}

