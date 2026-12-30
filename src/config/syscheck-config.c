/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "shared.h"
#include "syscheck-config.h"
#include "config.h"

int dump_syscheck_entry(syscheck_config *syscheck, const char *entry, int vals, int reg, const char *restrictfile)
{
    unsigned int pl = 0;

    if (reg == 1) {
#ifdef WIN32
        /* vals holds ARCH_32BIT or ARCH_64BIT for registry entries */
        if (syscheck->registry == NULL) {
            os_calloc(2, sizeof(char *), syscheck->registry);
            syscheck->registry[pl + 1] = NULL;
            os_strdup(entry, syscheck->registry[pl]);

            os_calloc(2, sizeof(int), syscheck->registry_arch);
            syscheck->registry_arch[pl + 1] = 0;
            syscheck->registry_arch[pl] = vals;
        } else {
            while (syscheck->registry[pl] != NULL) {
                pl++;
            }
            os_realloc(syscheck->registry, (pl + 2) * sizeof(char *),
                       syscheck->registry);
            syscheck->registry[pl + 1] = NULL;
            os_strdup(entry, syscheck->registry[pl]);

            os_realloc(syscheck->registry_arch, (pl + 2) * sizeof(int),
                       syscheck->registry_arch);
            syscheck->registry_arch[pl + 1] = 0;
            syscheck->registry_arch[pl] = vals;
        }
#endif
    }

    else {
#ifdef WIN32
        char *utf8_entry = os_win_ensure_utf8(entry);
        const char *store_entry = utf8_entry ? utf8_entry : entry;
#else
        const char *store_entry = entry;
#endif
        if (syscheck->dir == NULL) {
            os_calloc(2, sizeof(char *), syscheck->dir);
            syscheck->dir[pl + 1] = NULL;
            os_strdup(store_entry, syscheck->dir[pl]);

            os_calloc(2, sizeof(size_t), syscheck->dir_literal);
            syscheck->dir_literal[pl] = strlen(store_entry);
            syscheck->dir_literal[pl + 1] = 0;

            os_calloc(2, sizeof(int), syscheck->opts);
            syscheck->opts[pl + 1] = 0;
            syscheck->opts[pl] = vals;

            os_calloc(2, sizeof(OSMatch *), syscheck->filerestrict);
            syscheck->filerestrict[pl] = NULL;
            syscheck->filerestrict[pl + 1] = NULL;
        } else {
            while (syscheck->dir[pl] != NULL) {
                pl++;
            }
            os_realloc(syscheck->dir, (pl + 2) * sizeof(char *),
                       syscheck->dir);
            syscheck->dir[pl + 1] = NULL;
            os_strdup(store_entry, syscheck->dir[pl]);

            os_realloc(syscheck->dir_literal, (pl + 2) * sizeof(size_t),
                       syscheck->dir_literal);
            syscheck->dir_literal[pl] = strlen(store_entry);
            syscheck->dir_literal[pl + 1] = 0;

            os_realloc(syscheck->opts, (pl + 2) * sizeof(int),
                       syscheck->opts);
            syscheck->opts[pl + 1] = 0;
            syscheck->opts[pl] = vals;

            os_realloc(syscheck->filerestrict, (pl + 2) * sizeof(OSMatch *),
                       syscheck->filerestrict);
            syscheck->filerestrict[pl] = NULL;
            syscheck->filerestrict[pl + 1] = NULL;
        }
#ifdef WIN32
        free(utf8_entry);
#endif
        if (restrictfile) {
#ifdef WIN32
            char *utf8_restrict = os_win_ensure_utf8(restrictfile);
            const char *compile_restrict = utf8_restrict ? utf8_restrict : restrictfile;
#else
            const char *compile_restrict = restrictfile;
#endif
            os_calloc(1, sizeof(OSMatch), syscheck->filerestrict[pl]);
            if (!OSMatch_Compile(compile_restrict, syscheck->filerestrict[pl], 0)) {
                OSMatch *ptm;

                ptm = syscheck->filerestrict[pl];

                merror(REGEX_COMPILE, __local_name, compile_restrict,
                       ptm->error);
                free(syscheck->filerestrict[pl]);
                syscheck->filerestrict[pl] = NULL;
            }
#ifdef WIN32
            free(utf8_restrict);
#endif
        }
    }

    return (1);
}

#ifdef WIN32
/* Read Windows registry configuration (arch is ARCH_32BIT or ARCH_64BIT). */
int read_reg(syscheck_config *syscheck, char *entries, int arch)
{
    int i;
    int is_dup;
    char **entry;
    char **entry_org;
    char *tmp_str;

    /* Get each entry separately */
    entry = OS_StrBreak(',', entries, MAX_DIR_SIZE); /* Max number */

    if (entry == NULL) {
        return (0);
    }
    entry_org = entry;

    while (*entry) {
        char *tmp_entry;

        tmp_entry = *entry;

        /* Remove spaces at the beginning */
        while (*tmp_entry == ' ') {
            tmp_entry++;
        }

        /* Remove spaces at the end */
        tmp_str = strchr(tmp_entry, ' ');
        if (tmp_str) {
            tmp_str++;

            /* Check if it is really at the end */
            if ((*tmp_str == '\0') || (*tmp_str == ' ')) {
                tmp_str--;
                *tmp_str = '\0';
            }
        }

        /* Duplicate = same path and same arch; skip only this entry */
        is_dup = 0;
        i = 0;
        while (syscheck->registry && syscheck->registry[i]) {
            if (strcasecmp(syscheck->registry[i], tmp_entry) == 0 &&
                    syscheck->registry_arch &&
                    syscheck->registry_arch[i] == arch) {
                merror(SK_DUP, __local_name, tmp_entry);
                is_dup = 1;
                break;
            }
            i++;
        }
        if (!is_dup) {
            dump_syscheck_entry(syscheck, tmp_entry, arch, 1, NULL);
        }

        /* Next entry */
        entry++;
    }

    i = 0;
    while (entry_org[i]) {
        free(entry_org[i++]);
    }
    free(entry_org);

    return (1);
}
#endif /* WIN32 */

#ifndef __MINGW32__
/* Return length of the literal directory prefix before the first wildcard
 * component in pattern (ANT-2026-JT5K9E27). */
static size_t glob_literal_len(const char *pattern)
{
    const char *p = pattern;
    const char *last_slash = NULL;

    while (*p != '\0') {
        if (*p == '/') {
            last_slash = p;
        } else if (*p == '*' || *p == '?' || *p == '[') {
            break;
        }
        p++;
    }
    if (last_slash == NULL) {
        return (0);
    }
    if (last_slash == pattern) {
        return (1);
    }
    return ((size_t)(last_slash - pattern));
}

/* Check whether match traverses a symlink in any component after lit_len.
 * Returns 1 if an intermediate component is a symlink (skip match),
 * 2 if the final component itself is a symlink to a directory (warn),
 * 0 otherwise. */
static int glob_check_symlinks(const char *match, size_t lit_len)
{
    char buf[PATH_MAX + 1];
    size_t len = strlen(match);
    size_t pos;
    struct stat lst;
    struct stat st;

    if (len >= sizeof(buf)) {
        return (0);
    }
    memcpy(buf, match, len + 1);

    pos = lit_len;
    while (pos < len) {
        while (pos < len && buf[pos] == '/') {
            pos++;
        }
        if (pos >= len) {
            break;
        }
        while (pos < len && buf[pos] != '/') {
            pos++;
        }
        if (pos < len) {
            char saved = buf[pos];
            buf[pos] = '\0';
            if (lstat(buf, &lst) == 0 && S_ISLNK(lst.st_mode)) {
                return (1);
            }
            buf[pos] = saved;
        } else {
            if (lstat(buf, &lst) == 0 && S_ISLNK(lst.st_mode)) {
                if (stat(buf, &st) == 0 && S_ISDIR(st.st_mode)) {
                    return (2);
                }
            }
        }
    }
    return (0);
}
#endif

/* Read directories attributes */
static int read_attr(syscheck_config *syscheck, const char *dirs, char **g_attrs, char **g_values)
{
    const char *xml_check_all = "check_all";
    const char *xml_check_sum = "check_sum";
    const char *xml_check_sha1sum = "check_sha1sum";
    const char *xml_check_sha256sum = "check_sha256sum";
    const char *xml_check_md5sum = "check_md5sum";
    const char *xml_check_size = "check_size";
    const char *xml_check_owner = "check_owner";
    const char *xml_check_group = "check_group";
    const char *xml_check_perm = "check_perm";
    const char *xml_check_attrs = "check_attrs";
    const char *xml_check_acl = "check_acl";
    const char *xml_check_mtime = "check_mtime";
    const char *xml_check_inode = "check_inode";
    const char *xml_real_time = "realtime";
    const char *xml_report_changes = "report_changes";
    const char *xml_restrict = "restrict";
    const char *xml_no_recurse = "no_recurse";

    char *restrictfile = NULL;
    char **dir;
    char *tmp_str;
    dir = OS_StrBreak(',', dirs, MAX_DIR_SIZE); /* Max number */
    char **dir_org = dir;

    int ret = 0, i;

    /* Dir can not be null */
    if (dir == NULL) {
        return (0);
    }

    while (*dir) {
        int j = 0;
        int opts = CHECK_SHA256SUM;
        char *tmp_dir;

        char **attrs = NULL;
        char **values = NULL;

        tmp_dir = *dir;
        restrictfile = NULL;

        /* Remove spaces at the beginning */
        while (*tmp_dir == ' ') {
            tmp_dir++;
        }

        /* Remove spaces at the end */
        tmp_str = strchr(tmp_dir, ' ');
        if (tmp_str) {
            tmp_str++;

            /* Check if it is really at the end */
            if ((*tmp_str == '\0') || (*tmp_str == ' ')) {
                tmp_str--;
                *tmp_str = '\0';
            }
        }

#ifdef WIN32
        /* Canonicalize so realtime and scheduled scans share one path form. */
        os_normalize_path(tmp_dir);
        /* Skip the directory. Opening it would authenticate the service
         * account to a UNC path or mapped drive.
         */
        if (os_win_network_path(tmp_dir)) {
            merror(WIN_NETPATH, __local_name, tmp_dir);
            dir++;
            continue;
        }
#endif

        /* Get the options */
        if (!g_attrs || !g_values) {
            merror(SYSCHECK_NO_OPT, __local_name, dirs);
            ret = 0;
            goto out_free;
        }

        attrs = g_attrs;
        values = g_values;

        while (*attrs && *values) {
            /* Check all */
            if (strcmp(*attrs, xml_check_all) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_MD5SUM;
                    opts |= CHECK_SHA1SUM;
                    opts |= CHECK_SHA256SUM;
                    opts |= CHECK_PERM;
                    opts |= CHECK_SIZE;
                    opts |= CHECK_OWNER;
                    opts |= CHECK_GROUP;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ ( CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM | CHECK_PERM
		       | CHECK_SIZE | CHECK_OWNER | CHECK_GROUP );
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            }
            /* Check sum */
            else if (strcmp(*attrs, xml_check_sum) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_MD5SUM;
                    opts |= CHECK_SHA1SUM;
                    opts |= CHECK_SHA256SUM;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ ( CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM );
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            }
            /* Check md5sum */
            else if (strcmp(*attrs, xml_check_md5sum) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_MD5SUM;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ CHECK_MD5SUM;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            }
            /* Check sha1sum */
            else if (strcmp(*attrs, xml_check_sha1sum) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_SHA1SUM;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ CHECK_SHA1SUM;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            }
            /* Check sha256sum */
            else if (strcmp(*attrs, xml_check_sha256sum) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_SHA256SUM;
                } else if (strcmp(*values, "no") == 0) {
                    opts &= ~ CHECK_SHA256SUM;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            }
            /* Check permission */
            else if (strcmp(*attrs, xml_check_perm) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_PERM;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ CHECK_PERM;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            }
            /* Check size */
            else if (strcmp(*attrs, xml_check_size) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_SIZE;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ CHECK_SIZE;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            }
            /* Check owner */
            else if (strcmp(*attrs, xml_check_owner) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_OWNER;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ CHECK_OWNER;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            }
            /* Check group */
            else if (strcmp(*attrs, xml_check_group) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_GROUP;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ CHECK_GROUP;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            } else if (strcmp(*attrs, xml_real_time) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_REALTIME;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ CHECK_REALTIME;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            } else if (strcmp(*attrs, xml_report_changes) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_SEECHANGES;
                } else if (strcmp(*values, "no") == 0) {
		    opts &= ~ CHECK_SEECHANGES;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            } else if (strcmp(*attrs, xml_restrict) == 0) {
                if (restrictfile) {
                    free(restrictfile);
                    restrictfile = NULL;
                }
                os_strdup(*values, restrictfile);
            } else if (strcmp(*attrs, xml_no_recurse) == 0) {
                if(strcmp(*values, "yes") == 0) {
                    opts |= CHECK_NORECURSE;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            } else if (strcmp(*attrs, xml_check_attrs) == 0) {
                /* Windows file attributes (Hidden/System/...). Ignored on
                 * non-Windows agents; accepted so shared agent.conf is portable. */
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_ATTRS;
                } else if (strcmp(*values, "no") == 0) {
                    opts &= ~CHECK_ATTRS;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            } else if (strcmp(*attrs, xml_check_acl) == 0) {
                /* Windows NTFS DACL/ACE matrix. Ignored on non-Windows. */
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_ACL;
                } else if (strcmp(*values, "no") == 0) {
                    opts &= ~CHECK_ACL;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            } else if (strcmp(*attrs, xml_check_mtime) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_MTIME;
                } else if (strcmp(*values, "no") == 0) {
                    opts &= ~CHECK_MTIME;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            } else if (strcmp(*attrs, xml_check_inode) == 0) {
                if (strcmp(*values, "yes") == 0) {
                    opts |= CHECK_INODE;
                } else if (strcmp(*values, "no") == 0) {
                    opts &= ~CHECK_INODE;
                } else {
                    merror(SK_INV_OPT, __local_name, *values, *attrs);
                    ret = 0;
                    goto out_free;
                }
            } else {
                merror(SK_INV_ATTR, __local_name, *attrs);
                ret = 0;
                goto out_free;
            }
            attrs++;
            values++;
        }

        /* You must have something set */
        if (opts == 0) {
            merror(SYSCHECK_NO_OPT, __local_name, dirs);
            ret = 0;
            goto out_free;
        }

        /* Add directory - look for the last available */
        {
#ifdef WIN32
            char *utf8_dir = os_win_ensure_utf8(tmp_dir);
            const char *norm_dir = utf8_dir ? utf8_dir : tmp_dir;
#else
            const char *norm_dir = tmp_dir;
#endif
            j = 0;
            while (syscheck->dir && syscheck->dir[j]) {
                /* Duplicate entry; skip only this entry (ANT-2026-VPQYX6G9) */
                if (strcmp(syscheck->dir[j], norm_dir) == 0) {
                    merror(SK_DUP, __local_name, norm_dir);
#ifdef WIN32
                    free(utf8_dir);
#endif
                    goto next_entry;
                }

                j++;
            }

            /* Check for glob */
            /* The mingw32 builder used by travis.ci can't find glob.h
             * Yet glob must work on actual win32.
             */
#ifndef __MINGW32__
            if (strchr(norm_dir, '*') ||
                    strchr(norm_dir, '?') ||
                    strchr(norm_dir, '[')) {
                int gindex = 0;
                glob_t g;
                size_t lit_len = glob_literal_len(norm_dir);

                /* A pattern without a match drops only itself, not the
                 * directories listed after it (ANT-2026-VPQYX6G9). */
                if (glob(norm_dir, 0, NULL, &g) != 0) {
                    merror(GLOB_ERROR, __local_name, norm_dir);
#ifdef WIN32
                    free(utf8_dir);
#endif
                    goto next_entry;
                }

                if (g.gl_pathv[0] == NULL) {
                    merror(GLOB_NFOUND, __local_name, norm_dir);
                    globfree(&g);
#ifdef WIN32
                    free(utf8_dir);
#endif
                    goto next_entry;
                }

                while (g.gl_pathv[gindex]) {
                    const char *match = g.gl_pathv[gindex];
                    int link_kind = glob_check_symlinks(match, lit_len);

                    if (link_kind == 1) {
                        merror("%s: WARN: Skipping wildcard match '%s': "
                               "traverses a symbolic link after '%.*s'.",
                               __local_name, match, (int)lit_len, norm_dir);
                    } else {
                        unsigned int idx = 0;
                        if (link_kind == 2) {
                            merror("%s: WARN: Wildcard match '%s' is a symbolic "
                                   "link to a directory; it will not be traversed.",
                                   __local_name, match);
                        }
                        dump_syscheck_entry(syscheck, match, opts, 0, restrictfile);
                        while (syscheck->dir && syscheck->dir[idx] != NULL) {
                            idx++;
                        }
                        if (idx > 0 && syscheck->dir_literal != NULL) {
                            syscheck->dir_literal[idx - 1] = lit_len;
                        }
                    }
                    gindex++;
                }

                globfree(&g);
            } else {
                dump_syscheck_entry(syscheck, norm_dir, opts, 0, restrictfile);
            }
#else
            dump_syscheck_entry(syscheck, norm_dir, opts, 0, restrictfile);
#endif
#ifdef WIN32
            free(utf8_dir);
#endif
        }

next_entry:
        if (restrictfile) {
            free(restrictfile);
            restrictfile = NULL;
        }

        /* Next entry */
        dir++;
    }

    ret = 1;

out_free:

    i = 0;
    while (dir_org[i]) {
        free(dir_org[i++]);
    }

    free(dir_org);
    free(restrictfile);

    return ret;
}

int Read_Syscheck(XML_NODE node, void *configp, __attribute__((unused)) void *mailp)
{
    int i = 0;

    /* XML Definitions */
    const char *xml_directories = "directories";
    const char *xml_registry = "windows_registry";
    const char *xml_time = "frequency";
    const char *xml_scanday = "scan_day";
    const char *xml_scantime = "scan_time";
    const char *xml_ignore = "ignore";
    const char *xml_registry_ignore = "registry_ignore";
    const char *xml_auto_ignore = "auto_ignore";
    const char *xml_alert_new_files = "alert_new_files";
    const char *xml_report_new_as_changed = "report_new_files_as_changed";
    const char *xml_disabled = "disabled";
    const char *xml_scan_on_start = "scan_on_start";
    const char *xml_prefilter_cmd = "prefilter_cmd";
    const char *xml_skip_nfs = "skip_nfs";
    const char *xml_nodiff = "nodiff";

    /* Configuration example
    <directories check_all="yes">/etc,/usr/bin</directories>
    <directories check_owner="yes" check_group="yes" check_perm="yes"
    check_sum="yes">/var/log</directories>
    */

    syscheck_config *syscheck;
    syscheck = (syscheck_config *)configp;

    while (node[i]) {
        if (!node[i]->element) {
            merror(XML_ELEMNULL, __local_name);
            return (OS_INVALID);
        } else if (!node[i]->content) {
            merror(XML_VALUENULL, __local_name, node[i]->element);
            return (OS_INVALID);
        }

        /* Get directories */
        else if (strcmp(node[i]->element, xml_directories) == 0) {
            char dirs[OS_MAXSTR];

#ifdef WIN32
            if (os_win_expand_env_utf8(node[i]->content, dirs, sizeof(dirs)) != 0) {
                char *utf8_raw = os_win_ensure_utf8(node[i]->content);
                const char *src_raw = utf8_raw ? utf8_raw : node[i]->content;
                strncpy(dirs, src_raw, sizeof(dirs) - 1);
                dirs[sizeof(dirs) - 1] = '\0';
                free(utf8_raw);
            }
            os_normalize_path(dirs);
            /* 32-bit agents on 64-bit Windows redirect System32 to SysWOW64.
             * Remap to Sysnative so configured System32 paths watch native
             * 64-bit binaries (Antigravity Defect 9). Explicit Sysnative /
             * SysWOW64 entries are left alone. */
            if (os_win_is_wow64()) {
                char remapped[OS_MAXSTR];

                if (os_win_sysnative_rewrite(dirs, remapped, sizeof(remapped))) {
                    merror("%s: INFO: WoW64 agent remapping syscheck path "
                           "'%s' -> '%s' (native System32 via Sysnative).",
                           __local_name, dirs, remapped);
                    strncpy(dirs, remapped, sizeof(dirs) - 1);
                    dirs[sizeof(dirs) - 1] = '\0';
                }
            }
#else
            strncpy(dirs, node[i]->content, sizeof(dirs) - 1);
#endif

            if (!read_attr(syscheck,
                           dirs,
                           node[i]->attributes,
                           node[i]->values)) {
                return (OS_INVALID);
            }
        }
        /* Get Windows registry */
        else if (strcmp(node[i]->element, xml_registry) == 0) {
#ifdef WIN32
            int arch = ARCH_32BIT;
            int j;

            /* Optional arch="32bit|64bit|both" (default 32bit) */
            if (node[i]->attributes && node[i]->values) {
                for (j = 0; node[i]->attributes[j]; j++) {
                    if (!node[i]->values[j]) {
                        merror(XML_VALUEERR, __local_name,
                               node[i]->element, node[i]->attributes[j]);
                        return (OS_INVALID);
                    }
                    if (strcmp(node[i]->attributes[j], "arch") == 0) {
                        if (strcmp(node[i]->values[j], "32bit") == 0) {
                            arch = ARCH_32BIT;
                        } else if (strcmp(node[i]->values[j], "64bit") == 0) {
                            arch = ARCH_64BIT;
                        } else if (strcmp(node[i]->values[j], "both") == 0) {
                            arch = ARCH_BOTH;
                        } else {
                            merror(XML_VALUEERR, __local_name,
                                   node[i]->element, node[i]->values[j]);
                            return (OS_INVALID);
                        }
                    } else {
                        merror(XML_INVATTR, __local_name,
                               node[i]->attributes[j], node[i]->element);
                        return (OS_INVALID);
                    }
                }
            }

            if (arch == ARCH_BOTH) {
                if (!read_reg(syscheck, node[i]->content, ARCH_64BIT) ||
                        !read_reg(syscheck, node[i]->content, ARCH_32BIT)) {
                    return (OS_INVALID);
                }
            } else if (!read_reg(syscheck, node[i]->content, arch)) {
                return (OS_INVALID);
            }
#endif
        }
        /* Get frequency */
        else if (strcmp(node[i]->element, xml_time) == 0) {
            if (!OS_StrIsNum(node[i]->content)) {
                merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                return (OS_INVALID);
            }

            syscheck->time = atoi(node[i]->content);
        }
        /* Get scan time */
        else if (strcmp(node[i]->element, xml_scantime) == 0) {
            syscheck->scan_time = OS_IsValidUniqueTime(node[i]->content);
            if (!syscheck->scan_time) {
                merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                return (OS_INVALID);
            }
        }

        /* Get scan day */
        else if (strcmp(node[i]->element, xml_scanday) == 0) {
            syscheck->scan_day = OS_IsValidDay(node[i]->content);
            if (!syscheck->scan_day) {
                merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                return (OS_INVALID);
            }
        }

        /* Get if xml_scan_on_start */
        else if (strcmp(node[i]->element, xml_scan_on_start) == 0) {
            if (strcmp(node[i]->content, "yes") == 0) {
                syscheck->scan_on_start = 1;
            } else if (strcmp(node[i]->content, "no") == 0) {
                syscheck->scan_on_start = 0;
            } else {
                merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                return (OS_INVALID);
            }
        }

        /* Get if disabled */
        else if (strcmp(node[i]->element, xml_disabled) == 0) {
            if (strcmp(node[i]->content, "yes") == 0) {
                syscheck->disabled = 1;
            } else if (strcmp(node[i]->content, "no") == 0) {
                syscheck->disabled = 0;
            } else {
                merror(XML_VALUEERR, __local_name, node[i]->element, node[i]->content);
                return (OS_INVALID);
            }
        }

        /* Getting if skip_nfs. */
        else if (strcmp(node[i]->element,xml_skip_nfs) == 0)
        {
            if(strcmp(node[i]->content, "yes") == 0)
                syscheck->skip_nfs = 1;
            else if(strcmp(node[i]->content, "no") == 0)
                syscheck->skip_nfs = 0;
            else
            {
                merror(XML_VALUEERR,__local_name,node[i]->element,node[i]->content);
                return(OS_INVALID);
            }
        }

        /* Getting file/dir ignore */
        else if (strcmp(node[i]->element,xml_ignore) == 0)
        {
            unsigned int ign_size = 0;

#ifdef WIN32
            /* For Windows, we attempt to expand environment variables */
            char *new_ig = NULL;
            os_calloc(2048, sizeof(char), new_ig);

            ExpandEnvironmentStrings(node[i]->content, new_ig, 2047);
            os_normalize_path(new_ig);

            free(node[i]->content);
            node[i]->content = new_ig;
#endif
            /* Add if regex */
            if (node[i]->attributes && node[i]->values) {
                if (node[i]->attributes[0] && node[i]->values[0] &&
                        (strcmp(node[i]->attributes[0], "type") == 0) &&
                        (strcmp(node[i]->values[0], "sregex") == 0)) {
                    OSMatch *mt_pt;

                    if (!syscheck->ignore_regex) {
                        os_calloc(2, sizeof(OSMatch *), syscheck->ignore_regex);
                        syscheck->ignore_regex[0] = NULL;
                        syscheck->ignore_regex[1] = NULL;
                    } else {
                        while (syscheck->ignore_regex[ign_size] != NULL) {
                            ign_size++;
                        }

                        os_realloc(syscheck->ignore_regex,
                                   sizeof(OSMatch *) * (ign_size + 2),
                                   syscheck->ignore_regex);
                        syscheck->ignore_regex[ign_size + 1] = NULL;
                    }
                    os_calloc(1, sizeof(OSMatch),
                              syscheck->ignore_regex[ign_size]);

                    {
#ifdef WIN32
                        char *utf8_re = os_win_ensure_utf8(node[i]->content);
                        const char *compile_re = utf8_re ? utf8_re : node[i]->content;
#else
                        const char *compile_re = node[i]->content;
#endif
                        if (!OSMatch_Compile(compile_re,
                                             syscheck->ignore_regex[ign_size], 0)) {
                            mt_pt = (OSMatch *)syscheck->ignore_regex[ign_size];
                            merror(REGEX_COMPILE, __local_name, compile_re,
                                   mt_pt->error);
                            free(syscheck->ignore_regex[ign_size]);
                            syscheck->ignore_regex[ign_size] = NULL;
#ifdef WIN32
                            free(utf8_re);
#endif
                            return (OS_INVALID);
                        }
#ifdef WIN32
                        free(utf8_re);
#endif
                    }
                } else {
                    if (node[i]->attributes[0] != NULL) {
                        merror(SK_INV_ATTR, __local_name, node[i]->attributes[0]);
                    }
                    return (OS_INVALID);
                }
            }

            /* Add if simple entry -- check for duplicates */
            else {
#ifdef WIN32
                char *utf8_ign = os_win_ensure_utf8(node[i]->content);
                const char *store_ign = utf8_ign ? utf8_ign : node[i]->content;
#else
                const char *store_ign = node[i]->content;
#endif
                if (!os_IsStrOnArray(store_ign, syscheck->ignore)) {
                    if (!syscheck->ignore) {
                        os_calloc(2, sizeof(char *), syscheck->ignore);
                        syscheck->ignore[0] = NULL;
                        syscheck->ignore[1] = NULL;
                    } else {
                        while (syscheck->ignore[ign_size] != NULL) {
                            ign_size++;
                        }

                        os_realloc(syscheck->ignore,
                                   sizeof(char *) * (ign_size + 2),
                                   syscheck->ignore);
                        syscheck->ignore[ign_size + 1] = NULL;
                    }
                    os_strdup(store_ign, syscheck->ignore[ign_size]);
                }
#ifdef WIN32
                free(utf8_ign);
#endif
            }
        }

        /* Get registry ignore list */
        else if (strcmp(node[i]->element, xml_registry_ignore) == 0) {
#ifdef WIN32
            int ign_size = 0;

            /* Add if regex */
            if (node[i]->attributes && node[i]->values) {
                if (node[i]->attributes[0] && node[i]->values[0] &&
                        (strcmp(node[i]->attributes[0], "type") == 0) &&
                        (strcmp(node[i]->values[0], "sregex") == 0)) {
                    OSMatch *mt_pt;

                    if (!syscheck->registry_ignore_regex) {
                        os_calloc(2, sizeof(OSMatch *),
                                  syscheck->registry_ignore_regex);
                        syscheck->registry_ignore_regex[0] = NULL;
                        syscheck->registry_ignore_regex[1] = NULL;
                    } else {
                        while (syscheck->registry_ignore_regex[ign_size] != NULL) {
                            ign_size++;
                        }

                        os_realloc(syscheck->registry_ignore_regex,
                                   sizeof(OSMatch *) * (ign_size + 2),
                                   syscheck->registry_ignore_regex);
                        syscheck->registry_ignore_regex[ign_size + 1] = NULL;
                    }

                    os_calloc(1, sizeof(OSMatch),
                              syscheck->registry_ignore_regex[ign_size]);

                    if (!OSMatch_Compile(node[i]->content,
                                         syscheck->registry_ignore_regex[ign_size], 0)) {
                        mt_pt = (OSMatch *)
                                syscheck->registry_ignore_regex[ign_size];
                        merror(REGEX_COMPILE, __local_name, node[i]->content,
                               mt_pt->error);
                        free(syscheck->registry_ignore_regex[ign_size]);
                        syscheck->registry_ignore_regex[ign_size] = NULL;
                        return (OS_INVALID);
                    }
                } else {
                    merror(SK_INV_ATTR, __local_name, node[i]->attributes[0]);
                    return (OS_INVALID);
                }
            }
            /* We do not add duplicated entries */
            else if (!os_IsStrOnArray(node[i]->content,
                                      syscheck->registry_ignore)) {
                if (!syscheck->registry_ignore) {
                    os_calloc(2, sizeof(char *), syscheck->registry_ignore);
                    syscheck->registry_ignore[0] = NULL;
                    syscheck->registry_ignore[1] = NULL;
                } else {
                    while (syscheck->registry_ignore[ign_size] != NULL) {
                        ign_size++;
                    }

                    os_realloc(syscheck->registry_ignore,
                               sizeof(char *) * (ign_size + 2),
                               syscheck->registry_ignore);
                    syscheck->registry_ignore[ign_size + 1] = NULL;
                }
                os_strdup(node[i]->content, syscheck->registry_ignore[ign_size]);
            }
#endif
        /* Getting file/dir nodiff */
        } else if (strcmp(node[i]->element,xml_nodiff) == 0) {
            /* Per-node index, same pattern as ign_size for <ignore>. A
             * function-scope counter shared by nodiff and nodiff_regex left
             * the first entry of one kind at a stale index in a fresh
             * 2-slot array (silent drop or heap OOB; ANT-2026-C186EP5N). */
            unsigned int nodiff_size = 0;

#ifdef WIN32
            /* Expand env vars in UTF-16, then store UTF-8 (same as directories).
             * Narrow ExpandEnvironmentStrings would best-fit / '?'-mangle
             * non-ACP nodiff paths under ACP 1252. */
            {
                char expanded[2048];
                char *new_nodiff = NULL;

                if (os_win_expand_env_utf8(node[i]->content, expanded,
                                           sizeof(expanded)) == 0) {
                    os_strdup(expanded, new_nodiff);
                } else {
                    char *utf8_raw = os_win_ensure_utf8(node[i]->content);
                    if (utf8_raw) {
                        new_nodiff = utf8_raw;
                    } else {
                        os_strdup(node[i]->content, new_nodiff);
                    }
                }
                os_normalize_path(new_nodiff);
                free(node[i]->content);
                node[i]->content = new_nodiff;
            }
#endif
            /* Add if regex */
            if (node[i]->attributes && node[i]->values) {
                if (node[i]->attributes[0] && node[i]->values[0] &&
                        (strcmp(node[i]->attributes[0], "type") == 0) &&
                        (strcmp(node[i]->values[0], "sregex") == 0)) {
                    OSMatch *mt_pt;
                    if (!syscheck->nodiff_regex) {
                        os_calloc(2, sizeof(OSMatch *), syscheck->nodiff_regex);
                        syscheck->nodiff_regex[0] = NULL;
                        syscheck->nodiff_regex[1] = NULL;
                    } else {
                        while (syscheck->nodiff_regex[nodiff_size] != NULL) {
                            nodiff_size++;
                        }

                        os_realloc(syscheck->nodiff_regex,
                                   sizeof(OSMatch *) * (nodiff_size + 2),
                                   syscheck->nodiff_regex);
                        syscheck->nodiff_regex[nodiff_size + 1] = NULL;
                    }
                    os_calloc(1, sizeof(OSMatch),
                              syscheck->nodiff_regex[nodiff_size]);
                    {
#ifdef WIN32
                        char *utf8_re = os_win_ensure_utf8(node[i]->content);
                        const char *compile_re = utf8_re ? utf8_re : node[i]->content;
#else
                        const char *compile_re = node[i]->content;
#endif
                        debug1("Found nodiff regex node %s", compile_re);
                        if (!OSMatch_Compile(compile_re,
                                             syscheck->nodiff_regex[nodiff_size], 0)) {
                            mt_pt = (OSMatch *)syscheck->nodiff_regex[nodiff_size];
                            merror(REGEX_COMPILE, __local_name, compile_re,
                                   mt_pt->error);
                            free(syscheck->nodiff_regex[nodiff_size]);
                            syscheck->nodiff_regex[nodiff_size] = NULL;
#ifdef WIN32
                            free(utf8_re);
#endif
                            return (OS_INVALID);
                        }
#ifdef WIN32
                        free(utf8_re);
#endif
                    }
                    if (node[i]->content != NULL) {
                        debug1("Found nodiff regex node %s OK?", node[i]->content);
                    }
                    debug1("Found nodiff regex size %d", nodiff_size);
                } else {
                    if (node[i]->attributes[0] != NULL) {
                        merror(SK_INV_ATTR, __local_name, node[i]->attributes[0]);
                    }
                    return (OS_INVALID);
                }
            }

            /* Add if simple entry -- check for duplicates */
            else {
#ifdef WIN32
                char *utf8_nd = os_win_ensure_utf8(node[i]->content);
                const char *store_nd = utf8_nd ? utf8_nd : node[i]->content;
#else
                const char *store_nd = node[i]->content;
#endif
                if (!os_IsStrOnArray(store_nd, syscheck->nodiff)) {
                    if (!syscheck->nodiff) {
                        os_calloc(2, sizeof(char *), syscheck->nodiff);
                        syscheck->nodiff[0] = NULL;
                        syscheck->nodiff[1] = NULL;
                    } else {
                        while (syscheck->nodiff[nodiff_size] != NULL) {
                            nodiff_size++;
                        }

                        os_realloc(syscheck->nodiff,
                                   sizeof(char *) * (nodiff_size + 2),
                                   syscheck->nodiff);
                        syscheck->nodiff[nodiff_size + 1] = NULL;
                    }
                    os_strdup(store_nd, syscheck->nodiff[nodiff_size]);
                }
#ifdef WIN32
                free(utf8_nd);
#endif
            }
        } else if (strcmp(node[i]->element, xml_auto_ignore) == 0) {
            /* auto_ignore is not read here */
        } else if (strcmp(node[i]->element, xml_alert_new_files) == 0) {
            /* alert_new_files option is not read here */
        } else if (strcmp(node[i]->element, xml_report_new_as_changed) == 0) {
            /* report_new_files_as_changed is read via Read_GlobalSK */
        } else if (strcmp(node[i]->element, xml_prefilter_cmd) == 0) {
            /* Retired (ANT-2026-3VN001L2): prelink-era hash filter removed.
             * Keep recognising the tag so upgrades do not fail the config;
             * warn and ignore
             * */
            verbose("%s: WARN: The <%s> option is deprecated and no longer "
                    "has any effect.", __local_name, node[i]->element);
        } else {
            merror(XML_INVELEM, __local_name, node[i]->element);
            return (OS_INVALID);
        }
        i++;
    }

    return (0);
}


/* return a text version of the directory check option bits,
 * in a provided string buffer
 */
char *syscheck_opts2str(char *buf, int buflen, int opts) {
    size_t used;
    int i;
    int check_bits[] = {
        CHECK_PERM,
        CHECK_SIZE,
        CHECK_OWNER,
        CHECK_GROUP,
        CHECK_MD5SUM,
        CHECK_SHA1SUM,
        CHECK_SHA256SUM,
        CHECK_REALTIME,
        CHECK_SEECHANGES,
        CHECK_NORECURSE,
        CHECK_ATTRS,
        CHECK_ACL,
        CHECK_MTIME,
        CHECK_INODE,
        0
        };
    char *check_strings[] = {
        "perm",
        "size",
        "owner",
        "group",
        "md5sum",
        "sha1sum",
        "sha256sum",
        "realtime",
        "report_changes",
        "no_recurse",
        "attrs",
        "acl",
        "mtime",
        "inode",
	NULL
	};

    buf[0] = '\0';
    for ( i = 0; check_bits[ i ]; i++ ) {
	if ( opts & check_bits[ i ] ) {
	    /* append at the current end, bounded by the room that is left
	     * (snprintf always leaves space for the terminating NUL)
	     */
	    used = strlen( buf );
	    if (used < (size_t)buflen) {
	        snprintf( buf + used, buflen - used, "%s%s",
		    used ? " | " : "", check_strings[ i ] );
	    }
	}
    }

    return buf;
    }

