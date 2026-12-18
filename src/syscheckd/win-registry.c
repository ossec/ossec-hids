/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifdef WIN32

#include "shared.h"
#include "syscheck.h"
#include "os_crypto/md5/md5_op.h"
#include "os_crypto/sha1/sha1_op.h"
#include "os_crypto/md5_sha1/md5_sha1_op.h"
#include "winreg_path.h"

/* Default values */
#define MAX_KEY_LENGTH   255
#define MAX_KEY         2048
#define MAX_VALUE_NAME 16383
#define MAX_VALUE_DATA (1024 * 1024)

/* Places to story the registry values */
#define SYS_WIN_REG      "syscheck/syscheckregistry.db"
#define SYS_REG_TMP      "syscheck/syscheck_sum.tmp"
/* Escaped tagged key ("arch64:" + escaped path) and alert/DB line */
#define SYS_REG_KEY_SIZE (MAX_KEY * 2 + 16)
#define SYS_REG_MSG_SIZE (SYS_REG_KEY_SIZE + 128)

/* Global variables */
HKEY sub_tree;
int ig_count = 0;
int run_count = 0;

/* Tagged keys successfully hashed during the current os_winreg_check().
 * Entries in syscheckregistry.db that are still monitored but absent from
 * this set are candidates for Rule 597 deletion alerts. */
static OSHash *reg_seen = NULL;

/* Prototypes */
void os_winreg_open_key(char *subkey, char *fullkey_name, int arch);
static void os_winreg_open_subkey(HKEY parent_hkey, const WCHAR *wsubkey,
                                  char *subkey, char *full_key_name,
                                  int arch, DWORD options);
char *os_winreg_sethkey(char *reg_entry);
int notify_registry(char *msg, int send_now);

/* Convert UTF-8 string to newly allocated UTF-16LE buffer. Caller frees. */
static WCHAR *os_winreg_utf8_to_wide(const char *utf8)
{
    int wlen;
    WCHAR *wbuf;

    if (utf8 == NULL || utf8[0] == '\0') {
        os_calloc(1, sizeof(WCHAR), wbuf);
        return (wbuf);
    }

    wlen = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (wlen <= 0) {
        return (NULL);
    }

    os_calloc((size_t)wlen, sizeof(WCHAR), wbuf);
    if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wbuf, wlen) <= 0) {
        free(wbuf);
        return (NULL);
    }

    return (wbuf);
}

/* Convert counted UTF-16LE buffer (wlen WCHARs) to UTF-8. Returns byte length
 * (excluding NUL) on success, or -1 on error/overflow. */
static int os_winreg_wide_to_utf8(const WCHAR *wstr, int wlen,
                                  char *out, size_t out_size,
                                  size_t *out_len)
{
    int n;

    if (out == NULL || out_size == 0) {
        return (-1);
    }

    if (wlen == 0) {
        out[0] = '\0';
        if (out_len) {
            *out_len = 0;
        }
        return (0);
    }

    if (wstr == NULL || wlen < 0) {
        return (-1);
    }

    n = WideCharToMultiByte(CP_UTF8, 0, wstr, wlen, out,
                            (int)(out_size - 1), NULL, NULL);
    if (n <= 0 || (size_t)n >= out_size) {
        return (-1);
    }

    out[n] = '\0';
    if (out_len) {
        *out_len = (size_t)n;
    }
    return (n);
}

/* True for HKEY_LOCAL_MACHINE\Security\SAM (with or without trailing '\').
 * Windows implements this key as a built-in registry symlink that OSSEC
 * monitors by default, so we follow it instead of passing REG_OPTION_OPEN_LINK
 * (ANT-2026-8NMT3TFX). */
static int os_winreg_is_sam_link(const char *full_key_name)
{
    static const char sam_path[] = "HKEY_LOCAL_MACHINE\\Security\\SAM";
    size_t len = sizeof(sam_path) - 1;

    if (full_key_name == NULL) {
        return (0);
    }

    if (strncasecmp(full_key_name, sam_path, len) != 0) {
        return (0);
    }

    return (full_key_name[len] == '\0' ||
            (full_key_name[len] == '\\' && full_key_name[len + 1] == '\0'));
}

/* DB/alert identity: 32-bit view stays untagged (legacy baseline compatible).
 * 64-bit view uses a reserved "arch64:" prefix. A trailing " [x64]" suffix can
 * collide with a real key name; configured paths always start with HKEY_*, so
 * the prefix cannot match an untagged identity. Ignore matching uses the raw
 * path before this transform.
 *
 * Escape '\n' and '\r' so a key name containing line breaks cannot forge
 * additional records in syscheckregistry.db (ANT-2026-0OYTR9OM).
 * Returns 0 on success, -1 if the escaped identifier does not fit in n bytes.
 */
static int os_winreg_arch_key(char *out, size_t n, const char *path, int arch)
{
    size_t pos = 0;
    const unsigned char *p;

    if (out == NULL || n == 0 || path == NULL) {
        return (-1);
    }

    if (arch == ARCH_64BIT) {
        if (n <= 7) {
            return (-1);
        }
        memcpy(out, "arch64:", 7);
        pos = 7;
    }

    for (p = (const unsigned char *)path; *p != '\0'; p++) {
        if (*p == '\n' || *p == '\r') {
            if (pos + 2 >= n) {
                return (-1);
            }
            out[pos++] = '\\';
            out[pos++] = (*p == '\n') ? 'n' : 'r';
        } else {
            if (pos + 1 >= n) {
                return (-1);
            }
            out[pos++] = (char)*p;
        }
    }

    out[pos] = '\0';
    return (0);
}

/* Reset the per-scan "seen" set. */
static void os_winreg_seen_begin(void)
{
    if (reg_seen != NULL) {
        OSHash_Free(reg_seen);
        reg_seen = NULL;
    }
    reg_seen = OSHash_Create();
    if (reg_seen != NULL) {
        (void)OSHash_setSize(reg_seen, 2048);
    }
}

static void os_winreg_seen_mark(const char *tagged_key)
{
    if (reg_seen == NULL || tagged_key == NULL || tagged_key[0] == '\0') {
        return;
    }
    if (OSHash_Get(reg_seen, tagged_key) == NULL) {
        (void)OSHash_Add(reg_seen, tagged_key, (void *)1);
    }
}

static int os_winreg_seen_has(const char *tagged_key)
{
    return (reg_seen != NULL && tagged_key != NULL &&
            OSHash_Get(reg_seen, tagged_key) != NULL);
}

/* full_path is under configured root (case-insensitive; trailing '\\' ok). */
static int os_winreg_under_root(const char *full_path, const char *root)
{
    size_t len;

    if (full_path == NULL || root == NULL || root[0] == '\0') {
        return (0);
    }

    len = strlen(root);
    while (len > 1 && root[len - 1] == '\\') {
        len--;
    }
    if (strncasecmp(full_path, root, len) != 0) {
        return (0);
    }
    return (full_path[len] == '\0' || full_path[len] == '\\');
}

/* Strip optional arch64: tag. Sets *arch_out and *path_out into tagged. */
static void os_winreg_untag(const char *tagged, int *arch_out,
                            const char **path_out)
{
    if (strncmp(tagged, "arch64:", 7) == 0) {
        *arch_out = ARCH_64BIT;
        *path_out = tagged + 7;
    } else {
        *arch_out = ARCH_32BIT;
        *path_out = tagged;
    }
}

/* 1 if tagged key matches a configured <windows_registry> entry+arch. */
static int os_winreg_is_monitored(const char *tagged)
{
    int arch;
    const char *path;
    int i;

    os_winreg_untag(tagged, &arch, &path);

    for (i = 0; syscheck.registry && syscheck.registry[i] != NULL; i++) {
        int cfg_arch;

        if (syscheck.registry[i][0] == '\0') {
            continue;
        }
        cfg_arch = (syscheck.registry_arch &&
                    syscheck.registry_arch[i] == ARCH_64BIT)
                   ? ARCH_64BIT : ARCH_32BIT;
        if (cfg_arch != arch) {
            continue;
        }
        if (os_winreg_under_root(path, syscheck.registry[i])) {
            return (1);
        }
    }
    return (0);
}

/* 1 if the key can still be opened (or status is uncertain). 0 if gone. */
static int os_winreg_key_present(const char *full_path, int arch)
{
    char path_copy[MAX_KEY + 1];
    char *rk;
    WCHAR *wrk;
    HKEY oshkey;
    HKEY saved_tree = sub_tree;
    REGSAM access;
    DWORD open_opts;
    LONG rc;

    if (full_path == NULL || full_path[0] == '\0' ||
            strlen(full_path) >= sizeof(path_copy)) {
        return (1);
    }

    memcpy(path_copy, full_path, strlen(full_path) + 1);
    rk = os_winreg_sethkey(path_copy);
    if (sub_tree == NULL) {
        sub_tree = saved_tree;
        return (1);
    }

    access = KEY_READ |
             ((arch == ARCH_64BIT) ? KEY_WOW64_64KEY : KEY_WOW64_32KEY);

    /* If a HKEY_USERS\<SID>\... subkey is missing because that user logged
     * off and their hive was unloaded, do not emit false Rule 597 alerts
     * for every key in the hive (ANT-2026-4IROM7PR). */
    if (sub_tree == HKEY_USERS && rk != NULL && rk[0] != '\0') {
        char *slash = strchr(rk, '\\');

        if (slash != NULL && slash > rk) {
            char sid_buf[MAX_KEY_LENGTH + 2];
            size_t sid_len = (size_t)(slash - rk);

            if (sid_len < sizeof(sid_buf)) {
                WCHAR *wsid;
                HKEY sid_hkey;
                LONG sid_rc;

                memcpy(sid_buf, rk, sid_len);
                sid_buf[sid_len] = '\0';
                wsid = os_winreg_utf8_to_wide(sid_buf);
                if (wsid != NULL) {
                    sid_rc = RegOpenKeyExW(HKEY_USERS, wsid, 0, access, &sid_hkey);
                    free(wsid);
                    if (sid_rc == ERROR_SUCCESS) {
                        RegCloseKey(sid_hkey);
                    } else if (sid_rc == ERROR_FILE_NOT_FOUND ||
                               sid_rc == ERROR_PATH_NOT_FOUND) {
                        sub_tree = saved_tree;
                        return (1);
                    }
                }
            }
        }
    }

    wrk = os_winreg_utf8_to_wide(rk ? rk : "");
    if (wrk == NULL) {
        sub_tree = saved_tree;
        return (1);
    }

    open_opts = os_winreg_is_sam_link(full_path) ? 0 : REG_OPTION_OPEN_LINK;
    rc = RegOpenKeyExW(sub_tree, wrk, open_opts, access, &oshkey);
    free(wrk);
    sub_tree = saved_tree;

    if (rc == ERROR_SUCCESS) {
        RegCloseKey(oshkey);
        return (1);
    }
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) {
        return (0);
    }
    /* Access denied / transient: do not treat as a deletion. */
    return (1);
}

/* After a full registry walk, emit -1 for monitored DB keys that are gone
 * and rewrite syscheckregistry.db without them (Antigravity Defect 7). */
static void os_winreg_reconcile_missing(void)
{
    char buf[SYS_REG_MSG_SIZE + 1];
    char **keep = NULL;
    size_t nkeep = 0;
    size_t cap = 0;
    size_t i;

    if (syscheck.reg_fp == NULL) {
        return;
    }

    fseek(syscheck.reg_fp, 0, SEEK_SET);
    while (fgets(buf, sizeof(buf), syscheck.reg_fp) != NULL) {
        char *nl;
        char *sp;
        char *dup;
        int arch;
        const char *path;
        int keep_line = 0;

        if (buf[0] == '#' || buf[0] == ' ' || buf[0] == '\n') {
            continue;
        }

        nl = strchr(buf, '\n');
        if (nl != NULL) {
            *nl = '\0';
        }

        sp = strchr(buf, ' ');
        if (sp == NULL || sp[1] == '\0') {
            continue;
        }

        if (os_winreg_seen_has(sp + 1)) {
            keep_line = 1;
        } else if (!os_winreg_is_monitored(sp + 1)) {
            /* Removed from config: drop quietly, do not alert. */
            keep_line = 0;
        } else {
            os_winreg_untag(sp + 1, &arch, &path);
            if (os_winreg_key_present(path, arch)) {
                /* Still present (e.g. empty key skipped by value scan). */
                keep_line = 1;
            } else {
                char del_msg[SYS_REG_MSG_SIZE + 1];

                del_msg[SYS_REG_MSG_SIZE] = '\0';
                snprintf(del_msg, sizeof(del_msg), "-1 %s", sp + 1);
                notify_registry(del_msg, 1);
                keep_line = 0;
            }
        }

        if (!keep_line) {
            continue;
        }

        if (nkeep >= cap) {
            size_t ncap = (cap == 0) ? 32 : (cap * 2);
            char **nk = (char **)realloc(keep, ncap * sizeof(char *));

            if (nk == NULL) {
                merror("%s: WARN: Unable to allocate registry DB rewrite "
                       "list; leaving database unchanged.", ARGV0);
                for (i = 0; i < nkeep; i++) {
                    free(keep[i]);
                }
                free(keep);
                return;
            }
            keep = nk;
            cap = ncap;
        }

        dup = strdup(buf);
        if (dup == NULL) {
            merror("%s: WARN: Unable to duplicate registry DB line; "
                   "leaving database unchanged.", ARGV0);
            for (i = 0; i < nkeep; i++) {
                free(keep[i]);
            }
            free(keep);
            return;
        }
        keep[nkeep++] = dup;
    }

    /* Rewrite without deleted / demoted entries. */
    fclose(syscheck.reg_fp);
    syscheck.reg_fp = fopen(SYS_WIN_REG, "w+b");
    if (syscheck.reg_fp == NULL) {
        merror(FOPEN_ERROR, ARGV0, SYS_WIN_REG, errno, strerror(errno));
        for (i = 0; i < nkeep; i++) {
            free(keep[i]);
        }
        free(keep);
        return;
    }

    for (i = 0; i < nkeep; i++) {
        fprintf(syscheck.reg_fp, "%s\n", keep[i]);
        free(keep[i]);
    }
    free(keep);
    fflush(syscheck.reg_fp);
}

/* OS is 64-bit (WoW64 host), not merely that this agent binary is 64-bit. */
static int os_winreg_os_is_64bit(void)
{
#ifdef _WIN64
    return (1);
#else
    {
        static int cached = -1;
        BOOL wow64 = FALSE;
        typedef BOOL (WINAPI *fn_IsWow64Process)(HANDLE, PBOOL);
        fn_IsWow64Process fn;
        FARPROC proc;

        if (cached != -1) {
            return (cached);
        }

        proc = GetProcAddress(GetModuleHandle("kernel32.dll"),
                              "IsWow64Process");
        /* void* hop avoids -Wcast-function-type on FARPROC → typed pointer */
        fn = (fn_IsWow64Process)(void *)proc;
        if (fn && fn(GetCurrentProcess(), &wow64) && wow64) {
            cached = 1;
        } else {
            cached = 0;
        }
        return (cached);
    }
#endif
}


int os_winreg_changed(char *key, char *md5, char *sha1)
{
    char buf[SYS_REG_MSG_SIZE + 1];
    long line_start;

    buf[SYS_REG_MSG_SIZE] = '\0';

    /* Seek to the beginning of the db */
    fseek(syscheck.reg_fp, 0, SEEK_SET);

    while ((line_start = ftell(syscheck.reg_fp)),
           fgets(buf, sizeof(buf), syscheck.reg_fp) != NULL) {
        if ((buf[0] != '#') && (buf[0] != ' ') && (buf[0] != '\n')) {
            char *n_buf;

            /* Remove the \n before reading */
            n_buf = strchr(buf, '\n');
            if (n_buf == NULL) {
                continue;
            }

            *n_buf = '\0';

            n_buf = strchr(buf, ' ');
            if (n_buf == NULL) {
                continue;
            }

            if (strcmp(n_buf + 1, key) != 0) {
                continue;
            }

            /* Entry found, check if checksum is the same */
            *n_buf = '\0';
            if ((strncmp(buf, md5, sizeof(os_md5) - 1) == 0) &&
                    (strcmp(buf + sizeof(os_md5) - 1, sha1) == 0)) {
                /* File didn't change */
                return (0);
            }

            /* Overwrite stored checksum in-place so revert and subsequent
             * changes are detected rather than alerting forever against a
             * stale baseline (ANT-2026-9H0MKQF5). */
            if (line_start >= 0 &&
                    (size_t)(n_buf - buf) == strlen(md5) + strlen(sha1)) {
                if (fseek(syscheck.reg_fp, line_start, SEEK_SET) == 0) {
                    fprintf(syscheck.reg_fp, "%s%s", md5, sha1);
                    fflush(syscheck.reg_fp);
                }
            }

            /* File did change */
            return (1);
        }
    }

    fseek(syscheck.reg_fp, 0, SEEK_END);
    fprintf(syscheck.reg_fp, "%s%s %s\n", md5, sha1, key);
    fflush(syscheck.reg_fp);
    return (1);
}

/* Notify of registry changes */
int notify_registry(char *msg, __attribute__((unused)) int send_now)
{
    if (SendMSG(syscheck.queue, msg,
                SYSCHECK_REG, SYSCHECK_MQ) < 0) {
        merror(QUEUE_SEND, ARGV0);

        if ((syscheck.queue = StartMQ(DEFAULTQPATH, WRITE)) < 0) {
            ErrorExit(QUEUE_FATAL, ARGV0, DEFAULTQPATH);
        }

        /* If we reach here, we can try to send it again */
        SendMSG(syscheck.queue, msg, SYSCHECK_REG, SYSCHECK_MQ);
    }

    return (0);
}

/* Check if the registry entry is valid */
char *os_winreg_sethkey(char *reg_entry)
{
    char *ret = NULL;
    char *tmp_str;

    /* Get only the sub tree first */
    tmp_str = strchr(reg_entry, '\\');
    if (tmp_str) {
        *tmp_str = '\0';
        ret = tmp_str + 1;
    }

    /* Set sub tree */
    if (strcmp(reg_entry, "HKEY_LOCAL_MACHINE") == 0) {
        sub_tree = HKEY_LOCAL_MACHINE;
    } else if (strcmp(reg_entry, "HKEY_CLASSES_ROOT") == 0) {
        sub_tree = HKEY_CLASSES_ROOT;
    } else if (strcmp(reg_entry, "HKEY_CURRENT_CONFIG") == 0) {
        sub_tree = HKEY_CURRENT_CONFIG;
    } else if (strcmp(reg_entry, "HKEY_USERS") == 0) {
        sub_tree = HKEY_USERS;
    } else {
        /* Return tmp_str to the previous value */
        if (tmp_str && (*tmp_str == '\0')) {
            *tmp_str = '\\';
        }
        return (NULL);
    }

    /* Check if ret has nothing else */
    if (ret && (*ret == '\0')) {
        ret = NULL;
    }

    /* Fix tmp_str and the real name of the registry */
    if (tmp_str && (*tmp_str == '\0')) {
        *tmp_str = '\\';
    }

    return (ret);
}

/* Hash the values of a key and notify if it changed. Kept apart from
 * os_winreg_querykey() because that one recurses once per key level (Windows
 * allows 512) and the RegEnumValue buffers are far too large for every frame
 * of it; this function does not recurse, so they only live on the stack once.
 * ANT-2026-583M5XOX.
 */
static void __attribute__((noinline))
os_winreg_queryvalues(HKEY hKey, char *full_key_name, int arch,
                      DWORD value_count)
{
    LONG rc;
    DWORD i;

    /* Heap-allocated buffers for wide RegEnumValueW (ANT-2026-NW6LQ85K,
     * ANT-2026-R5VQ2EQT, ANT-2026-ZDSWZKT7). */
    WCHAR *value_buffer_w = NULL;
    char *value_utf8 = NULL;
    unsigned char *data_buffer = NULL;
    size_t data_cap = MAX_VALUE_NAME + 1;
    DWORD value_size;
    DWORD data_size;

    /* Data type for RegEnumValueW */
    DWORD data_type = 0;

    /* md5 and sha1 sum */
    os_md5 mf_sum;
    os_sha1 sf_sum;
    FILE *checksum_fp;

    checksum_fp = fopen(SYS_REG_TMP, "wb");
    if (!checksum_fp) {
        merror(FOPEN_ERROR, ARGV0, SYS_REG_TMP, errno, strerror(errno));
        return;
    }

    if (value_count > 0) {
        os_calloc(MAX_VALUE_NAME + 2, sizeof(WCHAR), value_buffer_w);
        os_calloc(MAX_VALUE_NAME * 3 + 2, sizeof(char), value_utf8);
        os_calloc(data_cap + 1, sizeof(unsigned char), data_buffer);
    }

    /* Get each value */
    for (i = 0; i < value_count; i++) {
        size_t utf8_len = 0;

        value_size = MAX_VALUE_NAME + 1;
        data_size = (DWORD)data_cap;

        value_buffer_w[0] = 0;
        data_buffer[0] = 0;

        rc = RegEnumValueW(hKey, i, value_buffer_w, &value_size,
                           NULL, &data_type, (LPBYTE)data_buffer, &data_size);

        /* Grow data buffer on ERROR_MORE_DATA up to MAX_VALUE_DATA; if larger,
         * record its index/size and continue so later values are still hashed
         * (ANT-2026-R5VQ2EQT). */
        if (rc == ERROR_MORE_DATA) {
            if (data_size > (DWORD)data_cap && data_size <= MAX_VALUE_DATA) {
                unsigned char *nbuf = (unsigned char *)realloc(data_buffer,
                                                               (size_t)data_size + 1);
                if (nbuf != NULL) {
                    data_buffer = nbuf;
                    data_cap = (size_t)data_size;
                    value_size = MAX_VALUE_NAME + 1;
                    data_size = (DWORD)data_cap;
                    rc = RegEnumValueW(hKey, i, value_buffer_w, &value_size,
                                       NULL, &data_type, (LPBYTE)data_buffer,
                                       &data_size);
                }
            }
            if (rc == ERROR_MORE_DATA) {
                fprintf(checksum_fp, "#%lu=(%lu bytes)\n",
                        (unsigned long)i, (unsigned long)data_size);
                continue;
            }
        }

        if (rc == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (rc != ERROR_SUCCESS) {
            merror(SK_REG_ENUM, ARGV0, full_key_name, (unsigned long)rc);
            continue;
        }

        if (value_size == 0) {
            value_utf8[0] = '@';
            value_utf8[1] = '\0';
            utf8_len = 1;
        } else if (os_winreg_wide_to_utf8(value_buffer_w, (int)value_size,
                                          value_utf8, MAX_VALUE_NAME * 3 + 2,
                                          &utf8_len) < 0) {
            merror(SK_REG_ENUM, ARGV0, full_key_name, (unsigned long)GetLastError());
            continue;
        }

        /* Write unambiguous type-tagged, length-prefixed record so value type
         * changes, all 4 bytes of REG_DWORD, embedded NULs, and unterminated
         * REG_MULTI_SZ are hashed safely without OOB reads (ANT-2026-KAWIB2Q5). */
        fprintf(checksum_fp, "T=%lu;NL=%lu;N=",
                (unsigned long)data_type, (unsigned long)utf8_len);
        if (utf8_len > 0) {
            fwrite(value_utf8, 1, utf8_len, checksum_fp);
        }
        fprintf(checksum_fp, ";DL=%lu;D=", (unsigned long)data_size);
        if (data_size > 0) {
            fwrite(data_buffer, 1, (size_t)data_size, checksum_fp);
        }
        fputc('\n', checksum_fp);
    }

    free(value_buffer_w);
    free(value_utf8);
    free(data_buffer);

    /* Generate checksum of the values. Value names and strings may hold any
     * byte, and in text mode a Ctrl-Z (0x1a) ends the file. ANT-2026-QL3RS46Y.
     */
    fclose(checksum_fp);

    if (OS_MD5_SHA1_File(SYS_REG_TMP, mf_sum, sf_sum, OS_BINARY) == -1) {
        merror(FOPEN_ERROR, ARGV0, SYS_REG_TMP, errno, strerror(errno));
        return;
    }

    /* Look for tagged key on the reg db */
    {
        char tagged_key[SYS_REG_KEY_SIZE];

        if (os_winreg_arch_key(tagged_key, sizeof(tagged_key),
                               full_key_name, arch) < 0) {
            merror(SK_REG_LONG_ID, ARGV0, full_key_name);
            return;
        }

        /* Always record presence so a later pass can spot deletions. */
        os_winreg_seen_mark(tagged_key);

        if (os_winreg_changed(tagged_key, mf_sum, sf_sum)) {
            char reg_changed[SYS_REG_MSG_SIZE + 1];
            snprintf(reg_changed, sizeof(reg_changed),
                     "0:0:0:0:%s:%s %s",
                     mf_sum, sf_sum, tagged_key);

            /* Notify server */
            notify_registry(reg_changed, 0);
        }
    }

    ig_count++;
}

/* Query the key and get all its values */
void os_winreg_querykey(HKEY hKey, char *p_key, char *full_key_name, int arch)
{
    LONG rc;
    DWORD i;

    /* Number of sub keys */
    DWORD subkey_count = 0;

    /* Number of values */
    DWORD value_count = 0;

    /* Do not request the unused key class name; keys with >= MAX_PATH class
     * names fail RegQueryInfoKey with ERROR_MORE_DATA (ANT-2026-1P2UHD4U). */
    rc = RegQueryInfoKeyW(hKey, NULL, NULL, NULL,
                          &subkey_count, NULL, NULL, &value_count,
                          NULL, NULL, NULL, NULL);

    /* Check return code of QueryInfo */
    if (rc != ERROR_SUCCESS) {
        merror(SK_REG_QUERY, ARGV0, full_key_name, (unsigned long)rc);
        return;
    }

    /* Check if we have sub keys */
    if (subkey_count) {
        WCHAR *sub_key_name_w;
        char *sub_key_utf8;
        char *new_key;
        char *new_key_full;

        /* Live across the recursive call, so allocated rather than on the stack */
        os_calloc(MAX_KEY_LENGTH + 2, sizeof(WCHAR), sub_key_name_w);
        os_calloc(MAX_KEY_LENGTH * 3 + 2, sizeof(char), sub_key_utf8);
        os_calloc(MAX_KEY + 2, sizeof(char), new_key);
        os_calloc(MAX_KEY + 2, sizeof(char), new_key_full);

        /* Open each subkey and call open_subkey */
        for (i = 0; i < subkey_count; i++) {
            DWORD sub_key_name_s = MAX_KEY_LENGTH + 1;
            size_t utf8_len = 0;
            DWORD k;
            int has_nul = 0;
            int path_rc;

            rc = RegEnumKeyExW(hKey, i, sub_key_name_w, &sub_key_name_s,
                               NULL, NULL, NULL, NULL);

            if (rc == ERROR_NO_MORE_ITEMS) {
                break;
            }
            if (rc != ERROR_SUCCESS) {
                merror(SK_REG_ENUM, ARGV0, full_key_name, (unsigned long)rc);
                continue;
            }

            /* Reject counted subkey names with embedded NULs (ANT-2026-3KA1NGQM). */
            for (k = 0; k < sub_key_name_s; k++) {
                if (sub_key_name_w[k] == 0) {
                    has_nul = 1;
                    break;
                }
            }
            if (has_nul) {
                merror(SK_REG_NUL, ARGV0, full_key_name);
                continue;
            }

            sub_key_name_w[sub_key_name_s] = 0;

            if (os_winreg_wide_to_utf8(sub_key_name_w, (int)sub_key_name_s,
                                       sub_key_utf8, MAX_KEY_LENGTH * 3 + 2,
                                       &utf8_len) < 0) {
                merror(SK_REG_ENUM, ARGV0, full_key_name, (unsigned long)GetLastError());
                continue;
            }

            path_rc = os_winreg_build_subkey_paths(new_key, new_key_full,
                                                   MAX_KEY, p_key,
                                                   full_key_name,
                                                   sub_key_utf8, utf8_len);
            if (path_rc == -2) {
                merror(SK_REG_NUL, ARGV0, full_key_name);
                continue;
            }
            if (path_rc < 0) {
                merror(SK_REG_LONG, ARGV0, full_key_name, sub_key_utf8);
                continue;
            }

            /* Open subkey relative to parent handle using REG_OPTION_OPEN_LINK
             * (except HKLM\Security\SAM) so user-created registry symlinks
             * cannot induce exponential loops (ANT-2026-8NMT3TFX, ANT-2026-NW6LQ85K). */
            os_winreg_open_subkey(hKey, sub_key_name_w, new_key, new_key_full,
                                  arch, os_winreg_is_sam_link(new_key_full)
                                        ? 0 : REG_OPTION_OPEN_LINK);
        }

        free(sub_key_name_w);
        free(sub_key_utf8);
        free(new_key);
        free(new_key_full);
    }

    /* Baseline every opened key, including those with no values. An empty
     * dump hashes to a stable sum so create/delete of empty keys is
     * visible (Antigravity Defect 8); adding the first value then looks
     * like a normal checksum change. */
    os_winreg_queryvalues(hKey, full_key_name, arch, value_count);
}

/* Open a registry key relative to parent_hkey using wide name and options */
static void os_winreg_open_subkey(HKEY parent_hkey, const WCHAR *wsubkey,
                                  char *subkey, char *full_key_name,
                                  int arch, DWORD options)
{
    int i = 0;
    HKEY oshkey;
    REGSAM access;
    LONG rc;

    /* Sleep X every Y files */
    if (ig_count >= syscheck.sleep_after) {
        sleep(syscheck.tsleep + 1);
        ig_count = 1;
    }
    ig_count++;

    /* Registry ignore lists (exact and sregex are independent; do not
     * else-if them — default ossec.conf ships both, and the sregex
     * \Enum$ was never consulted when any exact entry existed (#851).
     * Match the configured path before arch tagging.
     */
    if (full_key_name && syscheck.registry_ignore) {
        while (syscheck.registry_ignore[i] != NULL) {
            if (strcasecmp(syscheck.registry_ignore[i], full_key_name) == 0) {
                return;
            }
            i++;
        }
    }

    if (full_key_name && syscheck.registry_ignore_regex) {
        i = 0;
        while (syscheck.registry_ignore_regex[i] != NULL) {
            if (OSMatch_Execute(full_key_name, strlen(full_key_name),
                                syscheck.registry_ignore_regex[i])) {
                return;
            }
            i++;
        }
    }

    access = KEY_READ |
             ((arch == ARCH_64BIT) ? KEY_WOW64_64KEY : KEY_WOW64_32KEY);

    {
        static const WCHAR empty_wstr[1] = { 0 };

        rc = RegOpenKeyExW(parent_hkey, wsubkey ? wsubkey : empty_wstr,
                           options, access, &oshkey);
    }
    if (rc != ERROR_SUCCESS) {
        /* Absent in this view is common with arch=both; not an error */
        if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) {
            debug1("%s: DEBUG: Registry key not present (%s): '%s'",
                   ARGV0,
                   (arch == ARCH_64BIT) ? "64bit" : "32bit",
                   subkey ? subkey : "");
            return;
        }
        if (arch == ARCH_64BIT) {
            merror(SK_REG_OPEN64, ARGV0, subkey ? subkey : "");
        } else {
            merror(SK_REG_OPEN, ARGV0, subkey ? subkey : "");
        }
        return;
    }

    os_winreg_querykey(oshkey, subkey, full_key_name, arch);
    RegCloseKey(oshkey);
    return;
}

/* Open a configured root registry key */
void os_winreg_open_key(char *subkey, char *full_key_name, int arch)
{
    WCHAR *wsubkey = os_winreg_utf8_to_wide(subkey ? subkey : "");

    if (wsubkey == NULL) {
        if (arch == ARCH_64BIT) {
            merror(SK_REG_OPEN64, ARGV0, subkey ? subkey : "");
        } else {
            merror(SK_REG_OPEN, ARGV0, subkey ? subkey : "");
        }
        return;
    }

    os_winreg_open_subkey(sub_tree, wsubkey, subkey, full_key_name, arch, 0);
    free(wsubkey);
}

/* Main function to read the registry */
void os_winreg_check()
{
    int i = 0;
    char *rk;

    /* Debug entries */
    debug1("%s: DEBUG: Starting os_winreg_check", ARGV0);

    /* Zero ig_count before checking */
    ig_count = 1;

    /* Check if the registry fp is open (binary, as key names may hold a
     * Ctrl-Z too and the entries after it would never be read back).
     * ANT-2026-QL3RS46Y. Prefer r+b so prior runs survive process restart
     * and deleted keys can still be reconciled (Antigravity Defect 7).
     */
    if (syscheck.reg_fp == NULL) {
        syscheck.reg_fp = fopen(SYS_WIN_REG, "r+b");
        if (!syscheck.reg_fp) {
            syscheck.reg_fp = fopen(SYS_WIN_REG, "w+b");
        }
        if (!syscheck.reg_fp) {
            merror(FOPEN_ERROR, ARGV0, SYS_WIN_REG, errno, strerror(errno));
            return;
        }
    }

    os_winreg_seen_begin();

    /* Get sub class and a valid registry entry */
    while (syscheck.registry[i] != NULL) {
        int arch;

        sub_tree = NULL;
        rk = NULL;

        /* Ignored entries are zeroed */
        if (*syscheck.registry[i] == '\0') {
            i++;
            continue;
        }

        arch = (syscheck.registry_arch &&
                syscheck.registry_arch[i] == ARCH_64BIT)
               ? ARCH_64BIT : ARCH_32BIT;

        /* No native 64-bit view on a 32-bit OS */
        if (arch == ARCH_64BIT && !os_winreg_os_is_64bit()) {
            debug1("%s: DEBUG: Skipping 64bit registry view on 32-bit OS: %s",
                   ARGV0, syscheck.registry[i]);
            i++;
            continue;
        }

        /* Read syscheck registry entry */
        debug1("%s: DEBUG: Attempt to read: %s (%s)", ARGV0,
               syscheck.registry[i],
               (arch == ARCH_64BIT) ? "64bit" : "32bit");

        rk = os_winreg_sethkey(syscheck.registry[i]);
        if (sub_tree == NULL) {
            merror(SK_INV_REG, ARGV0, syscheck.registry[i]);
            *syscheck.registry[i] = '\0';
            i++;
            continue;
        }

        os_winreg_open_key(rk, syscheck.registry[i], arch);
        i++;
        sleep(syscheck.tsleep * 5);
    }

    /* Report monitored keys that vanished since the last complete walk. */
    os_winreg_reconcile_missing();

    /* Notify of db completed */
    if (run_count > 1) {
        sleep(syscheck.tsleep * 5);
        notify_registry(HC_SK_DB_COMPLETED, 1);
    }

    run_count++;
    return;
}
#endif /* WIN32 */
