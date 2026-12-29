/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Functions to handle operation with files
 */

#include <errno.h>
#include <string.h>
#include <stdbool.h>
#include "shared.h"

#ifndef WIN32
#include <libgen.h>
#else
#include <aclapi.h>
#endif

/* Vista product information */
#ifdef WIN32
int isVista = 0;
#ifndef PRODUCT_UNLICENSED
#define PRODUCT_UNLICENSED 0xABCDABCD
#endif
#ifndef PRODUCT_UNLICENSED_C
#define PRODUCT_UNLICENSED_C "Product Unlicensed "
#endif

#ifndef PRODUCT_BUSINESS
#define PRODUCT_BUSINESS 0x00000006
#endif
#ifndef PRODUCT_BUSINESS_C
#define PRODUCT_BUSINESS_C "Business Edition "
#endif

#ifndef PRODUCT_BUSINESS_N
#define PRODUCT_BUSINESS_N 0x00000010
#endif
#ifndef PRODUCT_BUSINESS_N_C
#define PRODUCT_BUSINESS_N_C "Business Edition "
#endif

#ifndef PRODUCT_CLUSTER_SERVER
#define PRODUCT_CLUSTER_SERVER 0x00000012
#endif
#ifndef PRODUCT_CLUSTER_SERVER_C
#define PRODUCT_CLUSTER_SERVER_C "Cluster Server Edition "
#endif

#ifndef PRODUCT_DATACENTER_SERVER
#define PRODUCT_DATACENTER_SERVER 0x00000008
#endif
#ifndef PRODUCT_DATACENTER_SERVER_C
#define PRODUCT_DATACENTER_SERVER_C "Datacenter Edition (full) "
#endif

#ifndef PRODUCT_DATACENTER_SERVER_CORE
#define PRODUCT_DATACENTER_SERVER_CORE 0x0000000C
#endif
#ifndef PRODUCT_DATACENTER_SERVER_CORE_C
#define PRODUCT_DATACENTER_SERVER_CORE_C "Datacenter Edition (core) "
#endif

#ifndef PRODUCT_DATACENTER_SERVER_CORE_V
#define PRODUCT_DATACENTER_SERVER_CORE_V 0x00000027
#endif
#ifndef PRODUCT_DATACENTER_SERVER_CORE_V_C
#define PRODUCT_DATACENTER_SERVER_CORE_V_C "Datacenter Edition (core) "
#endif

#ifndef PRODUCT_DATACENTER_SERVER_V
#define PRODUCT_DATACENTER_SERVER_V 0x00000025
#endif
#ifndef PRODUCT_DATACENTER_SERVER_V_C
#define PRODUCT_DATACENTER_SERVER_V_C "Datacenter Edition (full) "
#endif

#ifndef PRODUCT_ENTERPRISE
#define PRODUCT_ENTERPRISE 0x00000004
#endif
#ifndef PRODUCT_ENTERPRISE_C
#define PRODUCT_ENTERPRISE_C "Enterprise Edition "
#endif

#ifndef PRODUCT_ENTERPRISE_N
#define PRODUCT_ENTERPRISE_N 0x0000001B
#endif
#ifndef PRODUCT_ENTERPRISE_N_C
#define PRODUCT_ENTERPRISE_N_C "Enterprise Edition "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER
#define PRODUCT_ENTERPRISE_SERVER 0x0000000A
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_C
#define PRODUCT_ENTERPRISE_SERVER_C "Enterprise Edition (full) "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER_CORE
#define PRODUCT_ENTERPRISE_SERVER_CORE 0x0000000E
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_CORE_C
#define PRODUCT_ENTERPRISE_SERVER_CORE_C "Enterprise Edition (core) "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER_CORE_V
#define PRODUCT_ENTERPRISE_SERVER_CORE_V 0x00000029
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_CORE_V_C
#define PRODUCT_ENTERPRISE_SERVER_CORE_V_C "Enterprise Edition (core) "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER_IA64
#define PRODUCT_ENTERPRISE_SERVER_IA64 0x0000000F
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_IA64_C
#define PRODUCT_ENTERPRISE_SERVER_IA64_C "Enterprise Edition for Itanium-based Systems "
#endif

#ifndef PRODUCT_ENTERPRISE_SERVER_V
#define PRODUCT_ENTERPRISE_SERVER_V 0x00000026
#endif
#ifndef PRODUCT_ENTERPRISE_SERVER_V_C
#define PRODUCT_ENTERPRISE_SERVER_V_C "Enterprise Edition (full) "
#endif

#ifndef PRODUCT_HOME_BASIC
#define PRODUCT_HOME_BASIC 0x00000002
#endif
#ifndef PRODUCT_HOME_BASIC_C
#define PRODUCT_HOME_BASIC_C "Home Basic Edition "
#endif

#ifndef PRODUCT_HOME_BASIC_N
#define PRODUCT_HOME_BASIC_N 0x00000005
#endif
#ifndef PRODUCT_HOME_BASIC_N_C
#define PRODUCT_HOME_BASIC_N_C "Home Basic Edition "
#endif

#ifndef PRODUCT_HOME_PREMIUM
#define PRODUCT_HOME_PREMIUM 0x00000003
#endif
#ifndef PRODUCT_HOME_PREMIUM_C
#define PRODUCT_HOME_PREMIUM_C "Home Premium Edition "
#endif

#ifndef PRODUCT_HOME_PREMIUM_N
#define PRODUCT_HOME_PREMIUM_N 0x0000001A
#endif
#ifndef PRODUCT_HOME_PREMIUM_N_C
#define PRODUCT_HOME_PREMIUM_N_C "Home Premium Edition "
#endif

#ifndef PRODUCT_HOME_SERVER
#define PRODUCT_HOME_SERVER 0x00000013
#endif
#ifndef PRODUCT_HOME_SERVER_C
#define PRODUCT_HOME_SERVER_C "Home Server Edition "
#endif

#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT
#define PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT 0x0000001E
#endif
#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT_C
#define PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT_C "Essential Business Server Management Server "
#endif

#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING
#define PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING 0x00000020
#endif
#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING_C
#define PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING_C "Essential Business Server Messaging Server "
#endif

#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY
#define PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY 0x0000001F
#endif
#ifndef PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY_C
#define PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY_C "Essential Business Server Security Server "
#endif

#ifndef PRODUCT_SERVER_FOR_SMALLBUSINESS
#define PRODUCT_SERVER_FOR_SMALLBUSINESS 0x00000018
#endif
#ifndef PRODUCT_SERVER_FOR_SMALLBUSINESS_C
#define PRODUCT_SERVER_FOR_SMALLBUSINESS_C "Small Business Edition "
#endif

#ifndef PRODUCT_SMALLBUSINESS_SERVER
#define PRODUCT_SMALLBUSINESS_SERVER 0x00000009
#endif
#ifndef PRODUCT_SMALLBUSINESS_SERVER_C
#define PRODUCT_SMALLBUSINESS_SERVER_C "Small Business Server "
#endif

#ifndef PRODUCT_SMALLBUSINESS_SERVER_PREMIUM
#define PRODUCT_SMALLBUSINESS_SERVER_PREMIUM 0x00000019
#endif
#ifndef PRODUCT_SMALLBUSINESS_SERVER_PREMIUM_C
#define PRODUCT_SMALLBUSINESS_SERVER_PREMIUM_C "Small Business Server Premium Edition "
#endif

#ifndef PRODUCT_STANDARD_SERVER
#define PRODUCT_STANDARD_SERVER 0x00000007
#endif
#ifndef PRODUCT_STANDARD_SERVER_C
#define PRODUCT_STANDARD_SERVER_C "Standard Edition "
#endif

#ifndef PRODUCT_STANDARD_SERVER_CORE
#define PRODUCT_STANDARD_SERVER_CORE 0x0000000D
#endif
#ifndef PRODUCT_STANDARD_SERVER_CORE_C
#define PRODUCT_STANDARD_SERVER_CORE_C "Standard Edition (core) "
#endif

#ifndef PRODUCT_STANDARD_SERVER_CORE_V
#define PRODUCT_STANDARD_SERVER_CORE_V 0x00000028
#endif
#ifndef PRODUCT_STANDARD_SERVER_CORE_V_C
#define PRODUCT_STANDARD_SERVER_CORE_V_C "Standard Edition "
#endif

#ifndef PRODUCT_STANDARD_SERVER_V
#define PRODUCT_STANDARD_SERVER_V 0x00000024
#endif
#ifndef PRODUCT_STANDARD_SERVER_V_C
#define PRODUCT_STANDARD_SERVER_V_C "Standard Edition "
#endif

#ifndef PRODUCT_STARTER
#define PRODUCT_STARTER 0x0000000B
#endif
#ifndef PRODUCT_STARTER_C
#define PRODUCT_STARTER_C "Starter Edition "
#endif

#ifndef PRODUCT_STORAGE_ENTERPRISE_SERVER
#define PRODUCT_STORAGE_ENTERPRISE_SERVER 0x00000017
#endif
#ifndef PRODUCT_STORAGE_ENTERPRISE_SERVER_C
#define PRODUCT_STORAGE_ENTERPRISE_SERVER_C "Storage Server Enterprise Edition "
#endif

#ifndef PRODUCT_STORAGE_EXPRESS_SERVER
#define PRODUCT_STORAGE_EXPRESS_SERVER 0x00000014
#endif
#ifndef PRODUCT_STORAGE_EXPRESS_SERVER_C
#define PRODUCT_STORAGE_EXPRESS_SERVER_C "Storage Server Express Edition "
#endif

#ifndef PRODUCT_STORAGE_STANDARD_SERVER
#define PRODUCT_STORAGE_STANDARD_SERVER 0x00000015
#endif
#ifndef PRODUCT_STORAGE_STANDARD_SERVER_C
#define PRODUCT_STORAGE_STANDARD_SERVER_C "Storage Server Standard Edition "
#endif

#ifndef PRODUCT_STORAGE_WORKGROUP_SERVER
#define PRODUCT_STORAGE_WORKGROUP_SERVER 0x00000016
#endif
#ifndef PRODUCT_STORAGE_WORKGROUP_SERVER_C
#define PRODUCT_STORAGE_WORKGROUP_SERVER_C "Storage Server Workgroup Edition "
#endif

#ifndef PRODUCT_ULTIMATE
#define PRODUCT_ULTIMATE 0x00000001
#endif
#ifndef PRODUCT_ULTIMATE_C
#define PRODUCT_ULTIMATE_C "Ultimate Edition "
#endif

#ifndef PRODUCT_ULTIMATE_N
#define PRODUCT_ULTIMATE_N 0x0000001C
#endif
#ifndef PRODUCT_ULTIMATE_N_C
#define PRODUCT_ULTIMATE_N_C "Ultimate Edition "
#endif

#ifndef PRODUCT_WEB_SERVER
#define PRODUCT_WEB_SERVER 0x00000011
#endif
#ifndef PRODUCT_WEB_SERVER_C
#define PRODUCT_WEB_SERVER_C "Web Server Edition "
#endif

#ifndef PRODUCT_WEB_SERVER_CORE
#define PRODUCT_WEB_SERVER_CORE 0x0000001D
#endif
#ifndef PRODUCT_WEB_SERVER_CORE_C
#define PRODUCT_WEB_SERVER_CORE_C "Web Server Edition "
#endif

#ifndef PRODUCT_EDUCATION
#define PRODUCT_EDUCATION 0x00000079
#endif
#ifndef PRODUCT_EDUCATION_C
#define PRODUCT_EDUCATION_C "Education Edition "
#endif

#ifndef PRODUCT_EDUCATION_N
#define PRODUCT_EDUCATION_N 0x0000007A
#endif
#ifndef PRODUCT_EDUCATION_N_C
#define PRODUCT_EDUCATION_N_C "Education Edition "
#endif

#ifndef PRODUCT_ENTERPRISE_S
#define PRODUCT_ENTERPRISE_S 0x0000007D
#endif
#ifndef PRODUCT_ENTERPRISE_S_C
#define PRODUCT_ENTERPRISE_S_C "Enterprise S Edition "
#endif

#ifndef PRODUCT_ENTERPRISE_S_N
#define PRODUCT_ENTERPRISE_S_N 0x0000007E
#endif
#ifndef PRODUCT_ENTERPRISE_S_N_C
#define PRODUCT_ENTERPRISE_S_N_C "Enterprise S Edition "
#endif

#ifndef PRODUCT_PROFESSIONAL
#define PRODUCT_PROFESSIONAL 0x00000030
#endif
#ifndef PRODUCT_PROFESSIONAL_C
#define PRODUCT_PROFESSIONAL_C "Professional Edition "
#endif

#ifndef PRODUCT_PROFESSIONAL_N
#define PRODUCT_PROFESSIONAL_N 0x00000031
#endif
#ifndef PRODUCT_PROFESSIONAL_N_C
#define PRODUCT_PROFESSIONAL_N_C "Professional Edition "
#endif

#ifndef PRODUCT_PROFESSIONAL_WMC
#define PRODUCT_PROFESSIONAL_WMC 0x00000067
#endif
#ifndef PRODUCT_PROFESSIONAL_WMC_C
#define PRODUCT_PROFESSIONAL_WMC_C "Professional with Media Center Edition "
#endif

#ifndef PRODUCT_CORE
#define PRODUCT_CORE 0x00000065
#endif
#ifndef PRODUCT_CORE_C
#define PRODUCT_CORE_C "Home Edition "
#endif

#ifndef PRODUCT_CORE_N
#define PRODUCT_CORE_N 0x00000062
#endif
#ifndef PRODUCT_CORE_N_C
#define PRODUCT_CORE_N_C "Home Edition "
#endif

#ifndef PRODUCT_CORE_COUNTRYSPECIFIC
#define PRODUCT_CORE_COUNTRYSPECIFIC 0x00000063
#endif
#ifndef PRODUCT_CORE_COUNTRYSPECIFIC_C
#define PRODUCT_CORE_COUNTRYSPECIFIC_C "Home Edition "
#endif

#ifndef PRODUCT_CORE_SINGLELANGUAGE
#define PRODUCT_CORE_SINGLELANGUAGE 0x00000064
#endif
#ifndef PRODUCT_CORE_SINGLELANGUAGE_C
#define PRODUCT_CORE_SINGLELANGUAGE_C "Home Edition "
#endif

#ifndef PRODUCT_DATACENTER_A_SERVER_CORE
#define PRODUCT_DATACENTER_A_SERVER_CORE 0x00000091
#endif
#ifndef PRODUCT_DATACENTER_A_SERVER_CORE_C
#define PRODUCT_DATACENTER_A_SERVER_CORE_C "Datacenter A Edition (core) "
#endif

#ifndef PRODUCT_PRO_WORKSTATION
#define PRODUCT_PRO_WORKSTATION 0x000000A1
#endif
#ifndef PRODUCT_PRO_WORKSTATION_C
#define PRODUCT_PRO_WORKSTATION_C "Pro for Workstations "
#endif

#ifndef PRODUCT_PRO_WORKSTATION_N
#define PRODUCT_PRO_WORKSTATION_N 0x000000A2
#endif
#ifndef PRODUCT_PRO_WORKSTATION_N_C
#define PRODUCT_PRO_WORKSTATION_N_C "Pro for Workstations "
#endif

#endif /* WIN32 */

#ifdef WIN32
#define mkstemp(x) 0
#endif

const char *__local_name = "unset";

/* Set the name of the starting program */
void OS_SetName(const char *name)
{
    __local_name = name;
    return;
}

time_t File_DateofChange(const char *file)
{
    struct stat file_status;

    if (stat(file, &file_status) < 0) {
        return (-1);
    }

    return (file_status.st_mtime);
}

int IsDir(const char *file)
{
    struct stat file_status;
    if (stat(file, &file_status) < 0) {
        return (-1);
    }
    if (S_ISDIR(file_status.st_mode)) {
        return (0);
    }
    return (-1);
}

/* Same as fgets(), but the NUL bytes found in the file are stored as spaces,
 * so the only NUL in str is the terminator: a log line with a NUL byte in it
 * must not look like a line that is not completely written yet (issue #913)
 */
char *fgets_no_nul(char *str, int size, FILE *fp)
{
    int c;
    char *p = str;

    while (--size > 0 && (c = getc(fp)) != EOF) {
        *p++ = (c == '\0') ? ' ' : (char) c;
        if (c == '\n') {
            break;
        }
    }
    *p = '\0';

    /* Match fgets(): error after a partial read is still a failed call. */
    if (p == str || ferror(fp)) {
        return (NULL);
    }

    return (str);
}

/* Discard through the next newline (or EOF). Used to finish ignoring an
 * over-long line when its remainder arrives on a later poll. */
int fdrain_to_newline(FILE *fp)
{
    char buf[OS_MAXSTR + 1];

    buf[OS_MAXSTR] = '\0';
    while (fgets_no_nul(buf, OS_MAXSTR - OS_LOG_HEADER, fp) != NULL) {
        if (strchr(buf, '\n') != NULL) {
            return (1);
        }
    }
    return (0);
}

int CreatePID(const char *name, int pid)
{
    char file[256];
    FILE *fp;
    int fd;

    if (isChroot()) {
        snprintf(file, 255, "%s/%s-%d.pid", OS_PIDFILE, name, pid);
    } else {
        snprintf(file, 255, "%s%s/%s-%d.pid", DEFAULTDIR,
                 OS_PIDFILE, name, pid);
    }

    /* var/run is group writable, so never write through a name that is
     * already there (it could be a symlink planted by the ossec group).
     * Nothing alive can own a pid file with our pid: drop any leftover
     * and create the file anew. O_EXCL fails instead of following links
     * (ANT-2026-1O4BCXPR). */
    unlink(file);
    {
        int oflags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
        oflags |= O_NOFOLLOW;
#endif
        fd = open(file, oflags, 0640);
    }
    if (fd < 0) {
        return (-1);
    }

    fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        unlink(file);
        return (-1);
    }

    fprintf(fp, "%d\n", pid);

#ifndef WIN32
    /* On the descriptor, not the path, and regardless of umask. */
    if (fchmod(fd, 0640) != 0) {
        fclose(fp);
        unlink(file);
        return (-1);
    }
#endif

    if (fclose(fp) != 0) {
        unlink(file);
        return (-1);
    }

    return (0);
}

char *GetRandomNoise()
{
    FILE *fp;
    char buf[2048 + 1];
    size_t frr = 0;

    /* Reading urandom */
    fp = fopen("/dev/urandom", "r");
    if(!fp)
    {
        return(NULL);
    }

    buf[2048] = '\0';
    frr = fread(buf, 1, 2048, fp);
    if(frr == 0) {
        merror("ERROR: GetRandomNoise() fread() returned 0.");
        fclose(fp);
        return(NULL);
    }
    buf[2048] = '\0';
    fclose(fp);
    return(strdup(buf));
}

int DeletePID(const char *name)
{
    char file[256];

    if (isChroot()) {
        snprintf(file, 255, "%s/%s-%d.pid", OS_PIDFILE, name, (int)getpid());
    } else {
        snprintf(file, 255, "%s%s/%s-%d.pid", DEFAULTDIR,
                 OS_PIDFILE, name, (int)getpid());
    }

    if (File_DateofChange(file) < 0) {
        return (-1);
    }

    if (unlink(file)) {
        log2file(
            DELETE_ERROR,
            __local_name,
            file,
            errno,
            strerror(errno)
        );
    }

    return (0);
}

int UnmergeFiles(const char *finalpath, const char *optdir)
{
    int ret = 1;
    size_t i = 0, n = 0, files_size = 0;
    char *files;
    char final_name[2048 + 1];
    char buf[2048 + 1];
    FILE *fp;
    FILE *finalfp;

    finalfp = fopen(finalpath, "r");
    if (!finalfp) {
        merror("%s: ERROR: Unable to read merged file: '%s'.",
               __local_name, finalpath);
        return (0);
    }

    while (1) {
        /* Read header portion */
        if (fgets(buf, sizeof(buf) - 1, finalfp) == NULL) {
            break;
        }

        /* Initiator */
        if (buf[0] != '!') {
            continue;
        }

        /* Get file size and name */
        files_size = (size_t) atol(buf + 1);

        files = strchr(buf, '\n');
        if (files) {
            *files = '\0';
        }

        files = strchr(buf, ' ');
        if (!files) {
            ret = 0;
            continue;
        }
        files++;

        if (optdir) {
            snprintf(final_name, 2048, "%s/%s", optdir, files);
        } else {
            strncpy(final_name, files, 2048);
            final_name[2048] = '\0';
        }

        /* Reject directory traversal and path separators in merged entry
         * names so a crafted merged.mg cannot write outside optdir or place
         * files such as "..evil.cmd" for an ar.conf path bypass
         * (ANT-2026-1IXHWDKW). Still consume the payload below so later
         * entries stay aligned. */
        if (strchr(files, '/') != NULL || strchr(files, '\\') != NULL ||
                strstr(files, "..") != NULL ||
                w_ref_parent_folder(files) || w_ref_parent_folder(final_name)) {
            merror("%s: ERROR: Unmerging '%s': refusing '%s' (unsafe merged name).",
                   __local_name, finalpath, files);
            ret = 0;
            fp = NULL;
        } else {
            /* Open filename */
            fp = fopen(final_name, "w");
            if (!fp) {
                ret = 0;
                merror("%s: ERROR: Unable to unmerge file '%s': %s",
                       __local_name, final_name, strerror(errno));
            }
        }

        if (files_size < sizeof(buf) - 1) {
            i = files_size;
            files_size = 0;
        } else {
            i = sizeof(buf) - 1;
            files_size -= sizeof(buf) - 1;
        }

        while ((n = fread(buf, 1, i, finalfp)) > 0) {
            buf[n] = '\0';

            if (fp) {
                fwrite(buf, n, 1, fp);
            }

            if (files_size == 0) {
                break;
            } else {
                if (files_size < sizeof(buf) - 1) {
                    i = files_size;
                    files_size = 0;
                } else {
                    i = sizeof(buf) - 1;
                    files_size -= sizeof(buf) - 1;
                }
            }
        }

        if (fp) {
            fclose(fp);
        }
    }

    fclose(finalfp);
    return (ret);
}

/* Basename of a merge source path. On Windows treat '/' and '\\' as
 * separators; on POSIX only '/' (backslash may be a filename byte). */
static const char *merge_entry_basename(const char *files)
{
    const char *slash = strrchr(files, '/');

#ifdef WIN32
    {
        const char *bslash = strrchr(files, '\\');
        const char *tmpfile;

        if (slash && bslash) {
            tmpfile = (slash > bslash) ? slash : bslash;
        } else if (slash) {
            tmpfile = slash;
        } else if (bslash) {
            tmpfile = bslash;
        } else {
            return files;
        }
        return tmpfile + 1;
    }
#else
    if (slash) {
        return slash + 1;
    }
    return files;
#endif
}

/* Entry names UnmergeFiles will refuse: empty, path seps, or ".." anywhere. */
static int merge_entry_name_ok(const char *name)
{
    if (!name || name[0] == '\0') {
        return 0;
    }
    if (strchr(name, '/') != NULL || strchr(name, '\\') != NULL) {
        return 0;
    }
    if (strstr(name, "..") != NULL) {
        return 0;
    }
    return 1;
}

int MergeAppendFile(const char *finalpath, const char *files)
{
    size_t n = 0;
    long files_size = 0;
    char buf[2048 + 1];
    const char *tmpfile;
    FILE *fp;
    FILE *finalfp;

    /* Create a new entry */
    if (files == NULL) {
        finalfp = fopen(finalpath, "w");
        if (!finalfp) {
            merror("%s: ERROR: Unable to create merged file: '%s'.",
                   __local_name, finalpath);
            return (0);
        }
        fclose(finalfp);

        return (1);
    }

    finalfp = fopen(finalpath, "a");
    if (!finalfp) {
        merror("%s: ERROR: Unable to append merged file: '%s'.",
               __local_name, finalpath);
        return (0);
    }

    fp = fopen(files, "r");
    if (!fp) {
        merror("%s: ERROR: Unable to merge file '%s'.", __local_name, files);
        fclose(finalfp);
        return (0);
    }

    fseek(fp, 0, SEEK_END);
    files_size = ftell(fp);

    tmpfile = merge_entry_basename(files);
    if (!merge_entry_name_ok(tmpfile)) {
        merror("%s: ERROR: Unable to merge file '%s': unsafe entry name '%s'.",
               __local_name, files, tmpfile);
        fclose(fp);
        fclose(finalfp);
        return (0);
    }
    fprintf(finalfp, "!%ld %s\n", files_size, tmpfile);

    fseek(fp, 0, SEEK_SET);

    while ((n = fread(buf, 1, sizeof(buf) - 1, fp)) > 0) {
        buf[n] = '\0';
        fwrite(buf, n, 1, finalfp);
    }

    fclose(fp);

    fclose(finalfp);
    return (1);
}

int MergeFiles(const char *finalpath, char **files)
{
    int i = 0, ret = 1;
    size_t n = 0;
    long files_size = 0;

    const char *tmpfile;
    char buf[2048 + 1];
    FILE *fp;
    FILE *finalfp;

    finalfp = fopen(finalpath, "w");
    if (!finalfp) {
        merror("%s: ERROR: Unable to create merged file: '%s'.",
               __local_name, finalpath);
        return (0);
    }

    while (files[i]) {
        fp = fopen(files[i], "r");
        if (!fp) {
            merror("%s: ERROR: Unable to merge file '%s'.", __local_name, files[i]);
            i++;
            ret = 0;
            continue;
        }

        fseek(fp, 0, SEEK_END);
        files_size = ftell(fp);

        /* Basename only; reject names UnmergeFiles would refuse. */
        tmpfile = merge_entry_basename(files[i]);
        if (!merge_entry_name_ok(tmpfile)) {
            merror("%s: ERROR: Unable to merge file '%s': unsafe entry name '%s'.",
                   __local_name, files[i], tmpfile);
            fclose(fp);
            i++;
            ret = 0;
            continue;
        }

        fprintf(finalfp, "!%ld %s\n", files_size, tmpfile);

        fseek(fp, 0, SEEK_SET);
        while ((n = fread(buf, 1, sizeof(buf) - 1, fp)) > 0) {
            buf[n] = '\0';
            fwrite(buf, n, 1, finalfp);
        }

        fclose(fp);
        i++;
    }

    fclose(finalfp);
    return (ret);
}


#ifndef WIN32
/* Get basename of path */
char *basename_ex(char *path)
{
    return (basename(path));
}

/* Rename file or directory */
int rename_ex(const char *source, const char *destination)
{
    if (rename(source, destination)) {
        log2file(
            RENAME_ERROR,
            __local_name,
            source,
            destination,
            errno,
            strerror(errno)
        );

        return (-1);
    }

    return (0);
}

/* Create a temporary file */
int mkstemp_ex(char *tmp_path)
{
    int fd;

    fd = mkstemp(tmp_path);

    if (fd == -1) {
        log2file(
            MKSTEMP_ERROR,
            __local_name,
            tmp_path,
            errno,
            strerror(errno)
        );

        return (-1);
    }

    /* mkstemp() only implicitly does this in POSIX 2008 */
    if (fchmod(fd, 0600) == -1) {
        close(fd);

        log2file(
            CHMOD_ERROR,
            __local_name,
            tmp_path,
            errno,
            strerror(errno)
        );

        if (unlink(tmp_path)) {
            log2file(
                DELETE_ERROR,
                __local_name,
                tmp_path,
                errno,
                strerror(errno)
            );
        }

        return (-1);
    }

    close(fd);
    return (0);
}


/* Get uname. Memory must be freed after use */
char *getuname()
{
    struct utsname uts_buf;

    if (uname(&uts_buf) >= 0) {
        char *ret;

        ret = (char *) calloc(512, sizeof(char));
        if (ret == NULL) {
            return (NULL);
        }

        snprintf(ret, 511, "%s %s %s %s %s - %s %s",
                 uts_buf.sysname,
                 uts_buf.nodename,
                 uts_buf.release,
                 uts_buf.version,
                 uts_buf.machine,
                 __ossec_name, __ossec_version);

        return (ret);
    } else {
        char *ret;
        ret = (char *) calloc(512, sizeof(char));
        if (ret == NULL) {
            return (NULL);
        }

        snprintf(ret, 511, "No system info available -  %s %s",
                 __ossec_name, __ossec_version);

        return (ret);
    }

    return (NULL);
}

/* Daemonize a process without closing stdin/stdout/stderr */
void goDaemonLight()
{
    pid_t pid;

    pid = fork();

    if (pid < 0) {
        merror(FORK_ERROR, __local_name, errno, strerror(errno));
        return;
    } else if (pid) {
        exit(0);
    }

    /* Become session leader */
    if (setsid() < 0) {
        merror(SETSID_ERROR, __local_name, errno, strerror(errno));
        return;
    }

    /* Fork again */
    pid = fork();
    if (pid < 0) {
        merror(FORK_ERROR, __local_name, errno, strerror(errno));
        return;
    } else if (pid) {
        exit(0);
    }

    dup2(1, 2);

    /* Go to / */
    if (chdir("/") == -1) {
        merror(CHDIR_ERROR, __local_name, "/", errno, strerror(errno));
    }

    return;
}

/* Daemonize a process */
void goDaemon()
{
    int fd;
    pid_t pid;

    pid = fork();
    if (pid < 0) {
        merror(FORK_ERROR, __local_name, errno, strerror(errno));
        return;
    } else if (pid) {
        exit(0);
    }

    /* Become session leader */
    if (setsid() < 0) {
        merror(SETSID_ERROR, __local_name, errno, strerror(errno));
        return;
    }

    /* Fork again */
    pid = fork();
    if (pid < 0) {
        merror(FORK_ERROR, __local_name, errno, strerror(errno));
        return;
    } else if (pid) {
        exit(0);
    }

    /* Dup stdin, stdout and stderr to /dev/null */
    if ((fd = open("/dev/null", O_RDWR)) >= 0) {
        dup2(fd, 0);
        dup2(fd, 1);
        dup2(fd, 2);

        close(fd);
    }

    /* Go to / */
    if (chdir("/") == -1) {
        merror(CHDIR_ERROR, __local_name, "/", errno, strerror(errno));
    }

    return;
}

#else /* WIN32 */

int checkVista()
{
    char *m_uname;
    isVista = 0;

    m_uname = getuname();
    if (!m_uname) {
        merror(MEM_ERROR, __local_name, errno, strerror(errno));
        return (0);
    }

    /* Check if the system is Vista (must be called during the startup) */
    if (strstr(m_uname, "Windows Server 2008") ||
            strstr(m_uname, "Vista") ||
            strstr(m_uname, "Windows 7") ||
            strstr(m_uname, "Windows 8") ||
            strstr(m_uname, "Windows Server 2012") ||
            strstr(m_uname, "Windows 1") ||    /* Windows 10 and 11 */
            strstr(m_uname, "Windows Server 20")) { /* Windows Server 2016, 2019, 2022, 2025 */
        isVista = 1;
        verbose("%s: INFO: System is Vista or newer (%s).",
                __local_name, m_uname);
    } else {
        verbose("%s: INFO: System is older than Vista (%s).",
                __local_name, m_uname);
    }

    free(m_uname);

    return (isVista);
}

/* Get basename of path */
char *basename_ex(char *path)
{
    return (PathFindFileNameA(path));
}

/* Rename file or directory */
int rename_ex(const char *source, const char *destination)
{
    if (!MoveFileEx(source, destination, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        log2file(
            "%s: ERROR: Could not move (%s) to (%s) which returned (%lu)",
            __local_name,
            source,
            destination,
            GetLastError()
        );

        return (-1);
    }

    return (0);
}

/* Create a temporary file */
int mkstemp_ex(char *tmp_path)
{
    DWORD dwResult;
    int result;
    int status = -1;

    HANDLE h = NULL;
    PACL pACL = NULL;
    PSECURITY_DESCRIPTOR pSD = NULL;
    EXPLICIT_ACCESS ea[2];
    SECURITY_ATTRIBUTES sa;

    PSID pAdminGroupSID = NULL;
    PSID pSystemGroupSID = NULL;
    SID_IDENTIFIER_AUTHORITY SIDAuthNT = {SECURITY_NT_AUTHORITY};

#if defined(_MSC_VER) && _MSC_VER >= 1500
    result = _mktemp_s(tmp_path, strlen(tmp_path) + 1);

    if (result != 0) {
        log2file(
            "%s: ERROR: Could not create temporary file (%s) which returned (%d)",
            __local_name,
            tmp_path,
            result
        );

        return (-1);
    }
#else
    if (_mktemp(tmp_path) == NULL) {
        log2file(
            "%s: ERROR: Could not create temporary file (%s) which returned [(%d)-(%s)]",
            __local_name,
            tmp_path,
            errno,
            strerror(errno)
        );

        return (-1);
    }
#endif

    /* Create SID for the BUILTIN\Administrators group */
    result = AllocateAndInitializeSid(
                 &SIDAuthNT,
                 2,
                 SECURITY_BUILTIN_DOMAIN_RID,
                 DOMAIN_ALIAS_RID_ADMINS,
                 0, 0, 0, 0, 0, 0,
                 &pAdminGroupSID
             );

    if (!result) {
        log2file(
            "%s: ERROR: Could not create BUILTIN\\Administrators group SID which returned (%lu)",
            __local_name,
            GetLastError()
        );

        goto cleanup;
    }

    /* Create SID for the SYSTEM group */
    result = AllocateAndInitializeSid(
                 &SIDAuthNT,
                 1,
                 SECURITY_LOCAL_SYSTEM_RID,
                 0, 0, 0, 0, 0, 0, 0,
                 &pSystemGroupSID
             );

    if (!result) {
        log2file(
            "%s: ERROR: Could not create SYSTEM group SID which returned (%lu)",
            __local_name,
            GetLastError()
        );

        goto cleanup;
    }

    /* Initialize an EXPLICIT_ACCESS structure for an ACE */
    ZeroMemory(&ea, 2 * sizeof(EXPLICIT_ACCESS));

    /* Add Administrators group */
    ea[0].grfAccessPermissions = GENERIC_ALL;
    ea[0].grfAccessMode = SET_ACCESS;
    ea[0].grfInheritance = NO_INHERITANCE;
    ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[0].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[0].Trustee.ptstrName = (LPTSTR)pAdminGroupSID;

    /* Add SYSTEM group */
    ea[1].grfAccessPermissions = GENERIC_ALL;
    ea[1].grfAccessMode = SET_ACCESS;
    ea[1].grfInheritance = NO_INHERITANCE;
    ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    ea[1].Trustee.ptstrName = (LPTSTR)pSystemGroupSID;

    /* Set entries in ACL */
    dwResult = SetEntriesInAcl(2, ea, NULL, &pACL);

    if (dwResult != ERROR_SUCCESS) {
        log2file(
            "%s: ERROR: Could not set ACL entries which returned (%lu)",
            __local_name,
            dwResult
        );

        goto cleanup;
    }

    /* Initialize security descriptor */
    pSD = (PSECURITY_DESCRIPTOR)LocalAlloc(
              LPTR,
              SECURITY_DESCRIPTOR_MIN_LENGTH
          );

    if (pSD == NULL) {
        log2file(
            "%s: ERROR: Could not initialize SECURITY_DESCRIPTOR because of a LocalAlloc() failure which returned (%lu)",
            __local_name,
            GetLastError()
        );

        goto cleanup;
    }

    if (!InitializeSecurityDescriptor(pSD, SECURITY_DESCRIPTOR_REVISION)) {
        log2file(
            "%s: ERROR: Could not initialize SECURITY_DESCRIPTOR because of an InitializeSecurityDescriptor() failure which returned (%lu)",
            __local_name,
            GetLastError()
        );

        goto cleanup;
    }

    /* Set owner */
    if (!SetSecurityDescriptorOwner(pSD, NULL, FALSE)) {
        log2file(
            "%s: ERROR: Could not set owner which returned (%lu)",
            __local_name,
            GetLastError()
        );

        goto cleanup;
    }

    /* Set group owner */
    if (!SetSecurityDescriptorGroup(pSD, NULL, FALSE)) {
        log2file(
            "%s: ERROR: Could not set group owner which returned (%lu)",
            __local_name,
            GetLastError()
        );

        goto cleanup;
    }

    /* Add ACL to security descriptor */
    if (!SetSecurityDescriptorDacl(pSD, TRUE, pACL, FALSE)) {
        log2file(
            "%s: ERROR: Could not set SECURITY_DESCRIPTOR DACL which returned (%lu)",
            __local_name,
            GetLastError()
        );

        goto cleanup;
    }

    /* Initialize security attributes structure */
    sa.nLength = sizeof (SECURITY_ATTRIBUTES);
    sa.lpSecurityDescriptor = pSD;
    sa.bInheritHandle = FALSE;

    h = CreateFileA(
            tmp_path,
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            NULL
        );

    if (h == INVALID_HANDLE_VALUE) {
        log2file(
            "%s: ERROR: Could not create temporary file (%s) which returned (%lu)",
            __local_name,
            tmp_path,
            GetLastError()
        );

        goto cleanup;
    }

    if (!CloseHandle(h)) {
        log2file(
            "%s: ERROR: Could not close file handle to (%s) which returned (%lu)",
            __local_name,
            tmp_path,
            GetLastError()
        );

        goto cleanup;
    }

    /* Success */
    status = 0;

cleanup:
    if (pAdminGroupSID) {
        FreeSid(pAdminGroupSID);
    }

    if (pSystemGroupSID) {
        FreeSid(pSystemGroupSID);
    }

    if (pACL) {
        LocalFree(pACL);
    }

    if (pSD) {
        LocalFree(pSD);
    }

    return (status);
}

/* Get uname for Windows */
char *getuname()
{
    int ret_size = OS_SIZE_1024 - 2;
    char *ret = NULL;
    char os_v[128 + 1];

    typedef void (WINAPI * PGNSI)(LPSYSTEM_INFO);
    typedef BOOL (WINAPI * PGPI)(DWORD, DWORD, DWORD, DWORD, PDWORD);

    /* See http://msdn.microsoft.com/en-us/library/windows/desktop/ms724429%28v=vs.85%29.aspx */
    OSVERSIONINFOEX osvi;
    SYSTEM_INFO si;
    PGNSI pGNSI;
    PGPI pGPI;
    BOOL bOsVersionInfoEx = FALSE;
    DWORD dwType;

    ZeroMemory(&osvi, sizeof(OSVERSIONINFOEX));
    osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFOEX);

    /* Try to use RtlGetVersion from ntdll.dll */
    HMODULE hMod = GetModuleHandleA("ntdll.dll");
    if (hMod) {
        typedef LONG (WINAPI *tRtlGetVersion)(void *);
        tRtlGetVersion pRtlGetVersion = (tRtlGetVersion)GetProcAddress(hMod, "RtlGetVersion");
        if (pRtlGetVersion) {
            OSVERSIONINFOEXW osviW;
            ZeroMemory(&osviW, sizeof(osviW));
            osviW.dwOSVersionInfoSize = sizeof(osviW);
            
            if (pRtlGetVersion(&osviW) == 0) {
                osvi.dwMajorVersion = osviW.dwMajorVersion;
                osvi.dwMinorVersion = osviW.dwMinorVersion;
                osvi.dwBuildNumber = osviW.dwBuildNumber;
                osvi.dwPlatformId = osviW.dwPlatformId;
                osvi.wProductType = osviW.wProductType;
                osvi.wSuiteMask = osviW.wSuiteMask;
                
                WideCharToMultiByte(CP_ACP, 0, osviW.szCSDVersion, -1, 
                                  osvi.szCSDVersion, sizeof(osvi.szCSDVersion), NULL, NULL);
                                  
                bOsVersionInfoEx = TRUE;
            }
        }
    }

    if (!bOsVersionInfoEx && !(bOsVersionInfoEx = GetVersionEx ((OSVERSIONINFO *) &osvi))) {
        osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFO);
        if (!GetVersionEx((OSVERSIONINFO *)&osvi)) {
            return (NULL);
        }
    }

    /* Allocate memory */
    os_calloc(OS_SIZE_1024 + 1, sizeof(char), ret);
    ret[OS_SIZE_1024] = '\0';

    switch (osvi.dwPlatformId) {
        /* Test for the Windows NT product family */
        case VER_PLATFORM_WIN32_NT:
            if (osvi.dwMajorVersion == 10) {
                if (osvi.wProductType == VER_NT_WORKSTATION) {
                    if (osvi.dwBuildNumber >= 22000) {
                        strncat(ret, "Microsoft Windows 11 ", ret_size - 1);
                    } else {
                        strncat(ret, "Microsoft Windows 10 ", ret_size - 1);
                    }
                } else {
                    if (osvi.dwBuildNumber >= 26040) {
                        strncat(ret, "Microsoft Windows Server 2025 ", ret_size - 1);
                    } else if (osvi.dwBuildNumber >= 20348) {
                        strncat(ret, "Microsoft Windows Server 2022 ", ret_size - 1);
                    } else if (osvi.dwBuildNumber >= 17763) {
                        strncat(ret, "Microsoft Windows Server 2019 ", ret_size - 1);
                    } else {
                        strncat(ret, "Microsoft Windows Server 2016 ", ret_size - 1);
                    }
                }
            } else if (osvi.dwMajorVersion == 6) {
                if (osvi.dwMinorVersion == 0) {
                    if (osvi.wProductType == VER_NT_WORKSTATION ) {
                        strncat(ret, "Microsoft Windows Vista ", ret_size - 1);
                    } else {
                        strncat(ret, "Microsoft Windows Server 2008 ", ret_size - 1);
                    }
                } else if (osvi.dwMinorVersion == 1) {
                    if (osvi.wProductType == VER_NT_WORKSTATION ) {
                        strncat(ret, "Microsoft Windows 7 ", ret_size - 1);
                    } else {
                        strncat(ret, "Microsoft Windows Server 2008 R2 ", ret_size - 1);
                    }
                } else if (osvi.dwMinorVersion == 2) {
                    if (osvi.wProductType == VER_NT_WORKSTATION ) {
                        strncat(ret, "Microsoft Windows 8 ", ret_size - 1);
                    } else {
                        strncat(ret, "Microsoft Windows Server 2012 ", ret_size - 1);
                    }
                } else if (osvi.dwMinorVersion == 3) {
                    if (osvi.wProductType == VER_NT_WORKSTATION ) {
                        strncat(ret, "Microsoft Windows 8.1 ", ret_size - 1);
                    } else {
                        strncat(ret, "Microsoft Windows Server 2012 R2 ", ret_size - 1);
                    }
                }
            }

            if (osvi.dwMajorVersion == 10 || osvi.dwMajorVersion == 6) {
                ret_size -= strlen(ret) + 1;


                /* Get product version */
                pGPI = (PGPI) GetProcAddress(
                           GetModuleHandle(TEXT("kernel32.dll")),
                           "GetProductInfo");

                int have_product_info = 0;
                if (pGPI) {
                    pGPI( osvi.dwMajorVersion, osvi.dwMinorVersion, 0, 0, &dwType);
                    have_product_info = 1;
                }

                if (have_product_info) {
                    switch (dwType) {
                        case PRODUCT_UNLICENSED:
                            strncat(ret, PRODUCT_UNLICENSED_C, ret_size - 1);
                            break;
                    case PRODUCT_BUSINESS:
                        strncat(ret, PRODUCT_BUSINESS_C, ret_size - 1);
                        break;
                    case PRODUCT_BUSINESS_N:
                        strncat(ret, PRODUCT_BUSINESS_N_C, ret_size - 1);
                        break;
                    case PRODUCT_CLUSTER_SERVER:
                        strncat(ret, PRODUCT_CLUSTER_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_SERVER:
                        strncat(ret, PRODUCT_DATACENTER_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_SERVER_CORE:
                        strncat(ret, PRODUCT_DATACENTER_SERVER_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_SERVER_CORE_V:
                        strncat(ret, PRODUCT_DATACENTER_SERVER_CORE_V_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_SERVER_V:
                        strncat(ret, PRODUCT_DATACENTER_SERVER_V_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE:
                        strncat(ret, PRODUCT_ENTERPRISE_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_N:
                        strncat(ret, PRODUCT_ENTERPRISE_N_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER_CORE:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER_CORE_V:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_CORE_V_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER_IA64:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_IA64_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_SERVER_V:
                        strncat(ret, PRODUCT_ENTERPRISE_SERVER_V_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_BASIC:
                        strncat(ret, PRODUCT_HOME_BASIC_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_BASIC_N:
                        strncat(ret, PRODUCT_HOME_BASIC_N_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_PREMIUM:
                        strncat(ret, PRODUCT_HOME_PREMIUM_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_PREMIUM_N:
                        strncat(ret, PRODUCT_HOME_PREMIUM_N_C, ret_size - 1);
                        break;
                    case PRODUCT_HOME_SERVER:
                        strncat(ret, PRODUCT_HOME_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT:
                        strncat(ret, PRODUCT_MEDIUMBUSINESS_SERVER_MANAGEMENT_C, ret_size - 1);
                        break;
                    case PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING:
                        strncat(ret, PRODUCT_MEDIUMBUSINESS_SERVER_MESSAGING_C, ret_size - 1);
                        break;
                    case PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY:
                        strncat(ret, PRODUCT_MEDIUMBUSINESS_SERVER_SECURITY_C, ret_size - 1);
                        break;
                    case PRODUCT_SERVER_FOR_SMALLBUSINESS:
                        strncat(ret, PRODUCT_SERVER_FOR_SMALLBUSINESS_C, ret_size - 1);
                        break;
                    case PRODUCT_SMALLBUSINESS_SERVER:
                        strncat(ret, PRODUCT_SMALLBUSINESS_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_SMALLBUSINESS_SERVER_PREMIUM:
                        strncat(ret, PRODUCT_SMALLBUSINESS_SERVER_PREMIUM_C, ret_size - 1);
                        break;
                    case PRODUCT_STANDARD_SERVER:
                        strncat(ret, PRODUCT_STANDARD_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_STANDARD_SERVER_CORE:
                        strncat(ret, PRODUCT_STANDARD_SERVER_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_STANDARD_SERVER_CORE_V:
                        strncat(ret, PRODUCT_STANDARD_SERVER_CORE_V_C, ret_size - 1);
                        break;
                    case PRODUCT_STANDARD_SERVER_V:
                        strncat(ret, PRODUCT_STANDARD_SERVER_V_C, ret_size - 1);
                        break;
                    case PRODUCT_STARTER:
                        strncat(ret, PRODUCT_STARTER_C, ret_size - 1);
                        break;
                    case PRODUCT_STORAGE_ENTERPRISE_SERVER:
                        strncat(ret, PRODUCT_STORAGE_ENTERPRISE_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_STORAGE_EXPRESS_SERVER:
                        strncat(ret, PRODUCT_STORAGE_EXPRESS_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_STORAGE_STANDARD_SERVER:
                        strncat(ret, PRODUCT_STORAGE_STANDARD_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_STORAGE_WORKGROUP_SERVER:
                        strncat(ret, PRODUCT_STORAGE_WORKGROUP_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_ULTIMATE:
                        strncat(ret, PRODUCT_ULTIMATE_C, ret_size - 1);
                        break;
                    case PRODUCT_ULTIMATE_N:
                        strncat(ret, PRODUCT_ULTIMATE_N_C, ret_size - 1);
                        break;
                    case PRODUCT_WEB_SERVER:
                        strncat(ret, PRODUCT_WEB_SERVER_C, ret_size - 1);
                        break;
                    case PRODUCT_WEB_SERVER_CORE:
                        strncat(ret, PRODUCT_WEB_SERVER_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_EDUCATION:
                        strncat(ret, PRODUCT_EDUCATION_C, ret_size - 1);
                        break;
                    case PRODUCT_EDUCATION_N:
                        strncat(ret, PRODUCT_EDUCATION_N_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_S:
                        strncat(ret, PRODUCT_ENTERPRISE_S_C, ret_size - 1);
                        break;
                    case PRODUCT_ENTERPRISE_S_N:
                        strncat(ret, PRODUCT_ENTERPRISE_S_N_C, ret_size - 1);
                        break;
                    case PRODUCT_PROFESSIONAL:
                        strncat(ret, PRODUCT_PROFESSIONAL_C, ret_size - 1);
                        break;
                    case PRODUCT_PROFESSIONAL_N:
                        strncat(ret, PRODUCT_PROFESSIONAL_N_C, ret_size - 1);
                        break;
                    case PRODUCT_PROFESSIONAL_WMC:
                        strncat(ret, PRODUCT_PROFESSIONAL_WMC_C, ret_size - 1);
                        break;
                    case PRODUCT_CORE:
                        strncat(ret, PRODUCT_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_CORE_N:
                        strncat(ret, PRODUCT_CORE_N_C, ret_size - 1);
                        break;
                    case PRODUCT_CORE_COUNTRYSPECIFIC:
                        strncat(ret, PRODUCT_CORE_COUNTRYSPECIFIC_C, ret_size - 1);
                        break;
                    case PRODUCT_CORE_SINGLELANGUAGE:
                        strncat(ret, PRODUCT_CORE_SINGLELANGUAGE_C, ret_size - 1);
                        break;
                    case PRODUCT_DATACENTER_A_SERVER_CORE:
                        strncat(ret, PRODUCT_DATACENTER_A_SERVER_CORE_C, ret_size - 1);
                        break;
                    case PRODUCT_PRO_WORKSTATION:
                        strncat(ret, PRODUCT_PRO_WORKSTATION_C, ret_size - 1);
                        break;
                    case PRODUCT_PRO_WORKSTATION_N:
                        strncat(ret, PRODUCT_PRO_WORKSTATION_N_C, ret_size - 1);
                        break;
                }
                }

                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 2) {
                pGNSI = (PGNSI) GetProcAddress(
                            GetModuleHandle("kernel32.dll"),
                            "GetNativeSystemInfo");
                if (NULL != pGNSI) {
                    pGNSI(&si);
                }

                if ( GetSystemMetrics(89) )
                    strncat(ret, "Microsoft Windows Server 2003 R2 ",
                            ret_size - 1);
                else if (osvi.wProductType == VER_NT_WORKSTATION &&
                         si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) {
                    strncat(ret,
                            "Microsoft Windows XP Professional x64 Edition ",
                            ret_size - 1 );
                } else {
                    strncat(ret, "Microsoft Windows Server 2003, ", ret_size - 1);
                }

                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 1) {
                strncat(ret, "Microsoft Windows XP ", ret_size - 1);

                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 0) {
                strncat(ret, "Microsoft Windows 2000 ", ret_size - 1);

                ret_size -= strlen(ret) + 1;
            } else if (osvi.dwMajorVersion <= 4) {
                strncat(ret, "Microsoft Windows NT ", ret_size - 1);

                ret_size -= strlen(ret) + 1;
            } else {
                strncat(ret, "Microsoft Windows Unknown ", ret_size - 1);

                ret_size -= strlen(ret) + 1;
            }

            /* Test for specific product on Windows NT 4.0 SP6 and later */
            if (bOsVersionInfoEx) {
                /* Test for the workstation type */
                if (osvi.wProductType == VER_NT_WORKSTATION &&
                        si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64) {
                    if ( osvi.dwMajorVersion == 4 ) {
                        strncat(ret, "Workstation 4.0 ", ret_size - 1);
                    } else if ( osvi.wSuiteMask & VER_SUITE_PERSONAL ) {
                        strncat(ret, "Home Edition ", ret_size - 1);
                    } else {
                        strncat(ret, "Professional ", ret_size - 1);
                    }

                    /* Fix size */
                    ret_size -= strlen(ret) + 1;
                }

                /* Test for the server type */
                else if ( osvi.wProductType == VER_NT_SERVER ||
                          osvi.wProductType == VER_NT_DOMAIN_CONTROLLER ) {
                    if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 2) {
                        if (si.wProcessorArchitecture ==
                                PROCESSOR_ARCHITECTURE_IA64 ) {
                            if ( osvi.wSuiteMask & VER_SUITE_DATACENTER )
                                strncat(ret,
                                        "Datacenter Edition for Itanium-based Systems ",
                                        ret_size - 1);
                            else if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE )
                                strncat(ret,
                                        "Enterprise Edition for Itanium-based Systems ",
                                        ret_size - 1);

                            ret_size -= strlen(ret) + 1;
                        } else if ( si.wProcessorArchitecture ==
                                    PROCESSOR_ARCHITECTURE_AMD64 ) {
                            if ( osvi.wSuiteMask & VER_SUITE_DATACENTER )
                                strncat(ret, "Datacenter x64 Edition ",
                                        ret_size - 1 );
                            else if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE )
                                strncat(ret, "Enterprise x64 Edition ",
                                        ret_size - 1 );
                            else
                                strncat(ret, "Standard x64 Edition ",
                                        ret_size - 1 );

                            ret_size -= strlen(ret) + 1;
                        } else {
                            if ( osvi.wSuiteMask & VER_SUITE_DATACENTER )
                                strncat(ret, "Datacenter Edition ",
                                        ret_size - 1 );
                            else if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE ) {
                                strncat(ret, "Enterprise Edition ", ret_size - 1);
                            } else if ( osvi.wSuiteMask == VER_SUITE_BLADE ) {
                                strncat(ret, "Web Edition ", ret_size - 1 );
                            } else {
                                strncat(ret, "Standard Edition ", ret_size - 1);
                            }

                            ret_size -= strlen(ret) + 1;
                        }
                    } else if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 0) {
                        if ( osvi.wSuiteMask & VER_SUITE_DATACENTER ) {
                            strncat(ret, "Datacenter Server ", ret_size - 1);
                        } else if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE ) {
                            strncat(ret, "Advanced Server ", ret_size - 1 );
                        } else {
                            strncat(ret, "Server ", ret_size - 1);
                        }

                        ret_size -= strlen(ret) + 1;
                    } else if (osvi.dwMajorVersion <= 4) { /* Windows NT 4.0 */
                        if ( osvi.wSuiteMask & VER_SUITE_ENTERPRISE )
                            strncat(ret, "Server 4.0, Enterprise Edition ",
                                    ret_size - 1 );
                        else {
                            strncat(ret, "Server 4.0 ", ret_size - 1);
                        }

                        ret_size -= strlen(ret) + 1;
                    }
                }
            }
            /* Test for specific product on Windows NT 4.0 SP5 and earlier */
            else {
                HKEY hKey;
                char szProductType[81];
                DWORD dwBufLen = 80;
                LONG lRet;

                lRet = RegOpenKeyEx( HKEY_LOCAL_MACHINE,
                                     "SYSTEM\\CurrentControlSet\\Control\\ProductOptions",
                                     0, KEY_QUERY_VALUE, &hKey );
                if (lRet == ERROR_SUCCESS) {
                    char __wv[32];

                    lRet = RegQueryValueEx( hKey, "ProductType", NULL, NULL,
                                            (LPBYTE) szProductType, &dwBufLen);
                    RegCloseKey( hKey );

                    if ((lRet == ERROR_SUCCESS) && (dwBufLen < 80) ) {
                        if (lstrcmpi( "WINNT", szProductType) == 0 ) {
                            strncat(ret, "Workstation ", ret_size - 1);
                        } else if (lstrcmpi( "LANMANNT", szProductType) == 0 ) {
                            strncat(ret, "Server ", ret_size - 1);
                        } else if (lstrcmpi( "SERVERNT", szProductType) == 0 ) {
                            strncat(ret, "Advanced Server " , ret_size - 1);
                        }

                        ret_size -= strlen(ret) + 1;

                        memset(__wv, '\0', 32);
                        snprintf(__wv, 31,
                                 "%d.%d ",
                                 (int)osvi.dwMajorVersion,
                                 (int)osvi.dwMinorVersion);

                        strncat(ret, __wv, ret_size - 1);
                        ret_size -= strlen(__wv) + 1;
                    }
                }
            }

            /* Display service pack (if any) and build number */
            if ( osvi.dwMajorVersion == 4 &&
                    lstrcmpi( osvi.szCSDVersion, "Service Pack 6" ) == 0 ) {
                HKEY hKey;
                LONG lRet;
                char __wp[64];

                memset(__wp, '\0', 64);
                /* Test for SP6 versus SP6a */
                lRet = RegOpenKeyEx( HKEY_LOCAL_MACHINE,
                                     "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Hotfix\\Q246009",
                                     0, KEY_QUERY_VALUE, &hKey );
                if ( lRet == ERROR_SUCCESS )
                    snprintf(__wp, 63, "Service Pack 6a (Build %d)",
                             (int)osvi.dwBuildNumber & 0xFFFF );
                else { /* Windows NT 4.0 prior to SP6a */
                    snprintf(__wp, 63, "%s (Build %d)",
                             osvi.szCSDVersion,
                             (int)osvi.dwBuildNumber & 0xFFFF);
                }

                strncat(ret, __wp, ret_size - 1);
                ret_size -= strlen(__wp) + 1;
                RegCloseKey( hKey );
            } else {
                char __wp[64];

                memset(__wp, '\0', 64);

                snprintf(__wp, 63, "%s (Build %d)",
                         osvi.szCSDVersion,
                         (int)osvi.dwBuildNumber & 0xFFFF);

                strncat(ret, __wp, ret_size - 1);
                ret_size -= strlen(__wp) + 1;
            }
            break;

        /* Test for Windows Me/98/95 */
        case VER_PLATFORM_WIN32_WINDOWS:
            if (osvi.dwMajorVersion == 4 && osvi.dwMinorVersion == 0) {
                strncat(ret, "Microsoft Windows 95 ", ret_size - 1);
                ret_size -= strlen(ret) + 1;
            }

            if (osvi.dwMajorVersion == 4 && osvi.dwMinorVersion == 10) {
                strncat(ret, "Microsoft Windows 98 ", ret_size - 1);
                ret_size -= strlen(ret) + 1;
            }

            if (osvi.dwMajorVersion == 4 && osvi.dwMinorVersion == 90) {
                strncat(ret, "Microsoft Windows Millennium Edition",
                        ret_size - 1);

                ret_size -= strlen(ret) + 1;
            }
            break;

        case VER_PLATFORM_WIN32s:
            strncat(ret, "Microsoft Win32s", ret_size - 1);
            ret_size -= strlen(ret) + 1;
            break;
    }

    /* Add OSSEC-HIDS version */
    snprintf(os_v, 128, " - %s %s", __ossec_name, __ossec_version);
    strncat(ret, os_v, ret_size - 1);

    return (ret);

}

#endif /* WIN32 */


#ifdef WIN32
void os_normalize_path(char *path)
{
    char *p;

    if (path == NULL) {
        return;
    }

    for (p = path; *p != '\0'; p++) {
        if (*p == '\\') {
            *p = '/';
        }
    }
}
#endif /* WIN32 */

int w_ref_parent_folder_ex(const char *path, int win_seps)
{
    const char *str;
    const char *ptr;

    if (!path) {
        return 0;
    }

    switch (path[0]) {
    case '\0':
        return 0;

    case '.':
        switch (path[1]) {
        case '\0':
            return 0;

        case '.':
            switch (path[2]) {
            case '\0':
                return 1;

            case '/':
                return 1;

            case '\\':
                if (win_seps) {
                    return 1;
                }
                break;
            }
        }
    }

    if (win_seps) {
        /* Walk every separator in order: searching "/.." before "\.." lets a
         * trailing "/..name" hide any "\..\" that precedes it
         * (ANT-2026-1IXHWDKW / CVE-2018-19666 bypass). */
        for (str = path; (ptr = strpbrk(str, "/\\")) != NULL; str = ptr + 1) {
            if (ptr[1] == '.' && ptr[2] == '.' &&
                    (ptr[3] == '\0' || ptr[3] == '/' || ptr[3] == '\\')) {
                return 1;
            }
        }
    } else {
        for (str = path; (ptr = strstr(str, "/..")) != NULL; str = ptr + 3) {
            if (ptr[3] == '\0' || ptr[3] == '/') {
                return 1;
            }
        }
    }

    return 0;
}

int w_ref_parent_folder(const char *path)
{
#ifdef WIN32
    return w_ref_parent_folder_ex(path, 1);
#else
    return w_ref_parent_folder_ex(path, 0);
#endif
}

void w_clean_filename_ex(char *name, int win_seps)
{
    char *ptr;

    if (!name) {
        return;
    }

    /* On Windows '\\' separates directories as well, and ':' selects a
     * drive or an alternate data stream.
     */
    while ((ptr = strpbrk(name, win_seps ? "/\\:" : "/")) != NULL) {
        *ptr = '-';
    }

    if (name[0] == '.') {
        name[0] = '-';
    }
}

void w_clean_filename(char *name)
{
#ifdef WIN32
    w_clean_filename_ex(name, 1);
#else
    w_clean_filename_ex(name, 0);
#endif
}

bool is_control_character(char c) {
    unsigned char uc = (unsigned char)c;

    /* C0 controls and DEL. '\n' is included (uc == 10). */
    return (uc <= 31) || (uc == 127);
}

int OS_IsSyscheckLocation(const char *location)
{
    const char *mod;
    const char *p;
    const char *arrow = NULL;

    if (!location || *location == '\0') {
        return (0);
    }

    /* Agent locations are "(name) ip->module". Use the last "->" so a
     * crafted name containing "->" cannot select the wrong component. */
    for (p = location; (p = strstr(p, "->")) != NULL; p += 2) {
        arrow = p;
    }

    mod = arrow ? arrow + 2 : location;
    if (strcmp(mod, SYSCHECK) == 0 || strcmp(mod, SYSCHECK_REG) == 0) {
        return (1);
    }

    return (0);
}

void remove_control_characters_ex(char *str, int keep) {
    int len;
    int i, j;

    if (!str) {
        return;
    }

    len = (int)strlen(str);

    for (i = 0, j = 0; i < len; i++) {
        char c = str[i];

        /* A tab cannot split a line of alerts.log, archives.log or the FTS
         * queue, and tab-separated formats (Snare MSWinEventLog, MySQL,
         * TSV) need it to decode. '\n' is kept only for syscheck
         * report_changes / Windows ACL framing (#2359). */
        if ((c == '\t' && (keep & RCC_KEEP_TAB)) ||
                (c == '\n' && (keep & RCC_KEEP_NL))) {
            str[j++] = c;
            continue;
        }

        if (!is_control_character(c)) {
            str[j++] = c;
        } else {
            DEBUG_MSG("%s:DEBUG: control character removed: %d", ARGV0, (unsigned char)c);
        }
    }

    str[j] = '\0';
}

void remove_control_characters(char *str) {
    remove_control_characters_ex(str, 0);
}

void replace_control_characters(char *str, char replacement) {
    char rep;
    char *p;

    if (!str) {
        return;
    }

    rep = is_control_character(replacement) ? '_' : replacement;
    for (p = str; *p != '\0'; p++) {
        if (is_control_character(*p)) {
            DEBUG_MSG("%s:DEBUG: control character replaced: %d",
                      ARGV0, (unsigned char)*p);
            *p = rep;
        }
    }
}

/* Return 1 if path is the configured entry itself or lies below it.
 * A bare prefix match would also cover siblings that only start with the
 * same characters ("/var/log/cache" must not match "/var/log/cache.php"
 * or "/var/log/cache2/"). Case is folded on Windows only, as in
 * syscheck_opts_for_path(); entries and paths are already '/' separated
 * there (os_normalize_path()).
 */
int syscheck_path_under(const char *path, const char *entry)
{
    size_t len;

    if (path == NULL || entry == NULL) {
        return (0);
    }

    len = strlen(entry);
    /* Normalize trailing separators, but keep a lone "/" */
    while (len > 1 && entry[len - 1] == '/') {
        len--;
    }
    if (len == 0) {
        return (0);
    }
#ifdef WIN32
    if (strncasecmp(path, entry, len) != 0) {
        return (0);
    }
#else
    if (strncmp(path, entry, len) != 0) {
        return (0);
    }
#endif
    return (entry[len - 1] == '/' || path[len] == '\0' || path[len] == '/');
}

#if defined(WIN32) || defined(WIN32_WILDCARD_HOST_TEST)
#ifndef WIN32
/* Host regression supplies the ANSI find API. The real agent includes
 * windows.h and calls FindFirstFileA. */
#include <stdint.h>
typedef void *HANDLE;
typedef struct {
    char cFileName[260];
    unsigned int dwFileAttributes;
} WIN32_FIND_DATA;
#define FILE_ATTRIBUTE_DIRECTORY 0x00000010u
#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
HANDLE FindFirstFile(const char *pattern, WIN32_FIND_DATA *data);
int FindNextFile(HANDLE handle, WIN32_FIND_DATA *data);
int FindClose(HANDLE handle);
#endif
/* Skip the \\?\ (or //?/) extended-length prefix; its '?' is not a wildcard. */
static size_t win_skip_ext_prefix(const char *path)
{
    if (path[0] && path[1] && path[2] && path[3] &&
            (path[0] == '\\' || path[0] == '/') &&
            (path[1] == '\\' || path[1] == '/') &&
            path[2] == '?' &&
            (path[3] == '\\' || path[3] == '/')) {
        return (4);
    }
    return (0);
}

/* Offset of the first * or ? that is a real wildcard (after \\?\ if present). */
static size_t win_wildcard_pos(const char *path)
{
    size_t skip = win_skip_ext_prefix(path);

    return (skip + strcspn(path + skip, "*?"));
}

/* Append name (and optional remaining suffix) onto *dest (dirname / prefix).
 * Preserves rooted ("\") and drive-relative ("C:") join semantics.
 */
static void win_path_append(char **dest, const char *name, const char *suffix)
{
    size_t need;
    size_t dlen;
    char *out;
    int rooted = 0;
    int drive_only = 0;

    dlen = strlen(*dest);
    if (dlen == 1 && ((*dest)[0] == '\\' || (*dest)[0] == '/')) {
        rooted = 1;
    } else if (dlen == 2 && (*dest)[1] == ':' &&
               (((*dest)[0] >= 'A' && (*dest)[0] <= 'Z') ||
                ((*dest)[0] >= 'a' && (*dest)[0] <= 'z'))) {
        drive_only = 1;
    }

    need = dlen + 1 + strlen(name) + 1;
    if (suffix) {
        need += 1 + strlen(suffix);
    }
    os_calloc(need, sizeof(char), out);

    if (dlen == 0) {
        snprintf(out, need, "%s", name);
    } else if (rooted || drive_only) {
        snprintf(out, need, "%s%s", *dest, name);
    } else {
        snprintf(out, need, "%s\\%s", *dest, name);
    }
    if (suffix && *suffix) {
        size_t used = strlen(out);
        snprintf(out + used, need - used, "\\%s", suffix);
    }
    free(*dest);
    *dest = out;
}

/* Expand * / ? one directory component at a time. FindFirstFile cannot
 * resolve wildcards across more than one path segment by itself.
 */
char **expand_win32_wildcards(const char *path)
{
    WIN32_FIND_DATA find_data;
    HANDLE hfind;
    char **pending = NULL;
    char **expanded = NULL;
    char *pattern;
    char *next_glob;
    char *parent;
    char *dirsep;
    int pi;
    int ei;
    size_t glob_pos;

    if (!path || !path[0]) {
        return (NULL);
    }

    os_calloc(2, sizeof(char *), pending);
    os_strdup(path, pending[0]);
    pending[1] = NULL;

    while (1) {
        pattern = pending[0];
        if (!pattern) {
            free(pending);
            return (NULL);
        }

        glob_pos = win_wildcard_pos(pattern);
        if (glob_pos == strlen(pattern)) {
            /* No wildcards left — pending is the final result */
            return (pending);
        }

        os_calloc(2, sizeof(char *), expanded);
        ei = 0;

        for (pi = 0; pending[pi] != NULL; pi++) {
            pattern = pending[pi];
            next_glob = NULL;

            glob_pos = win_wildcard_pos(pattern);
            /* Truncate at the next separator after this wildcard component */
            dirsep = strpbrk(pattern + glob_pos, "\\/");
            if (dirsep) {
                *dirsep = '\0';
                next_glob = dirsep + 1;
            }

            os_strdup(pattern, parent);
            {
                char *look_back = strrchr(parent, '\\');
                char *look_back_fwd = strrchr(parent, '/');

                if (look_back_fwd && (!look_back || look_back_fwd > look_back)) {
                    look_back = look_back_fwd;
                }
                if (look_back == parent) {
                    /* Rooted: "\*.log" → keep "\" */
                    look_back[1] = '\0';
                } else if (look_back) {
                    *look_back = '\0';
                } else if (((parent[0] >= 'A' && parent[0] <= 'Z') ||
                            (parent[0] >= 'a' && parent[0] <= 'z')) &&
                           parent[1] == ':') {
                    /* Drive-relative: "C:*.log" → keep "C:" */
                    parent[2] = '\0';
                } else {
                    parent[0] = '\0';
                }
            }

            hfind = FindFirstFile(pattern, &find_data);
            if (hfind == INVALID_HANDLE_VALUE) {
                free(pattern);
                free(parent);
                continue;
            }

            do {
                if (strcmp(find_data.cFileName, ".") == 0 ||
                        strcmp(find_data.cFileName, "..") == 0) {
                    continue;
                }
                /* The agent is built without UNICODE, so FindFirstFileA
                 * returns '?' for a character the code page cannot hold.
                 * Windows file names cannot contain '*' or '?'. Putting such
                 * a name back on the pending list makes it a pattern that
                 * matches itself on every round. The expanded path is a
                 * char* opened with the ANSI API, so a wide-character
                 * enumeration would still be unable to open the file.
                 * The '?' in a \\?\ prefix is not part of cFileName;
                 * win_wildcard_pos() already ignores that prefix.
                 */
                if (strpbrk(find_data.cFileName, "*?")) {
                    merror("%s: WARN: Ignoring '%s' found by pattern '%s': name "
                           "not representable in the ANSI code page.",
                           __local_name, find_data.cFileName, pattern);
                    continue;
                }
                /* Need a directory if more path remains after this component */
                if (next_glob &&
                        !(find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    continue;
                }

                os_strdup(parent, expanded[ei]);
                win_path_append(&expanded[ei], find_data.cFileName, next_glob);

                ei++;
                os_realloc(expanded, (ei + 2) * sizeof(char *), expanded);
                expanded[ei] = NULL;
            } while (FindNextFile(hfind, &find_data));

            FindClose(hfind);
            free(pattern);
            free(parent);
        }

        free(pending);
        pending = expanded;
        expanded = NULL;

        if (!pending[0]) {
            free(pending);
            return (NULL);
        }
    }
}
#endif /* WIN32 || WIN32_WILDCARD_HOST_TEST */
