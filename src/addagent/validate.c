/* Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include <time.h>
#include "manage_agents.h"
#include "os_crypto/md5/md5_op.h"
#include "os_net/os_net.h"

/* Global variables */
fpos_t fp_pos;

/*Number bit of int type*/
#define INT_BIT_SIZE          (sizeof(int)*CHAR_BIT)
/*Enable bit at a position*/
#define SetBit(Array,pos)     ( Array[(pos/INT_BIT_SIZE)] |= (1 << (pos%INT_BIT_SIZE)) )
/*Check state of bit at a */
#define TestBit(Array,pos)    ( Array[(pos/INT_BIT_SIZE)] & (1 << (pos%INT_BIT_SIZE)) )

int *MapIDToBitArray()
{
    FILE *fp;
    char line_read[FILE_SIZE + 1];
    line_read[FILE_SIZE] = '\0';
    int *arrayID;
    int max = MAX_AGENTS + AUTHD_FIRST_ID;
    if (isChroot()) {
        fp = fopen(AUTH_FILE, "r");
    } else {
        fp = fopen(KEYSFILE_PATH, "r");
    }

    if (!fp) {
        return (NULL);
    }

    os_calloc(MAX_AGENTS/INT_BIT_SIZE + 1, sizeof(int), arrayID);

    while (fgets(line_read, FILE_SIZE - 1, fp) != NULL) {
        char *name;

        if (line_read[0] == '#') {
            continue;
        }

        name = strchr(line_read, ' ');
        if (name) {
            *name = '\0';
            int name_num=atoi(line_read);
            /*Enable bit at ID already allocated*/
            if (name_num >= AUTHD_FIRST_ID && name_num < max) {
                SetBit(arrayID, (name_num-AUTHD_FIRST_ID));
            }
        }

    }
    fclose(fp);
    return arrayID;
}

/* Number of entries OS_ReadKeys() loads from the keys file */
static int CountAgents(void)
{
    FILE *fp;
    char line_read[OS_BUFFER_SIZE + 1];
    line_read[OS_BUFFER_SIZE] = '\0';
    int count = 0;

    if (isChroot()) {
        fp = fopen(AUTH_FILE, "r");
    } else {
        fp = fopen(KEYSFILE_PATH, "r");
    }

    if (!fp) {
        return (0);
    }

    /* Match OS_ReadKeys() buffer size and field walk (id name ip key).
     * After the third space the key may be empty — OS_ReadKeys still loads it.
     */
    while (fgets(line_read, OS_BUFFER_SIZE, fp) != NULL) {
        char *tmp_str;

        if (line_read[0] == '#' || line_read[0] == ' ') {
            continue;
        }

        tmp_str = strchr(line_read, ' ');
        if (!tmp_str) {
            continue;
        }
        tmp_str++;

        /* Removed entry */
        if (*tmp_str == '#') {
            continue;
        }

        /* name */
        tmp_str = strchr(tmp_str, ' ');
        if (!tmp_str) {
            continue;
        }
        tmp_str++;

        /* ip — once the third separator exists, OS_ReadKeys counts the line */
        tmp_str = strchr(tmp_str, ' ');
        if (!tmp_str) {
            continue;
        }

        count++;
    }

    fclose(fp);
    return (count);
}

/* Append one complete line to a client.keys file. Checks fprintf, fflush,
 * and fclose; on any failure (e.g. ENOSPC), truncates the file back to its
 * previous size after fclose so no partial entry corrupts client.keys
 * (ANT-2026-SMTULW5O). Returns 0 on success, -1 on error (errno preserved). */
int OS_WriteKeyEntry(const char *path, const char *line)
{
    FILE *fp;
    int dup_fd = -1;
    struct stat st;
    off_t orig_size = 0;
    int have_size = 0;
    int failed = 0;
    int saved_errno = 0;

    if (!path || !line) {
        errno = EINVAL;
        return (-1);
    }

    fp = fopen(path, "a");
    if (!fp) {
        return (-1);
    }

    if (fstat(fileno(fp), &st) == 0) {
        orig_size = st.st_size;
        have_size = 1;
        dup_fd = dup(fileno(fp));
    }

    if (fprintf(fp, "%s\n", line) < 0) {
        saved_errno = errno;
        failed = 1;
    }
    if (!failed && fflush(fp) != 0) {
        saved_errno = errno;
        failed = 1;
    }
    if (fclose(fp) != 0) {
        if (!failed) {
            saved_errno = errno;
        }
        failed = 1;
    }

    if (failed) {
        if (dup_fd >= 0 && have_size) {
            if (ftruncate(dup_fd, orig_size) != 0) {
                /* Best-effort rollback */
            }
        }
        if (dup_fd >= 0) {
            close(dup_fd);
        }
        errno = saved_errno ? saved_errno : EIO;
        return (-1);
    }

    if (dup_fd >= 0) {
        close(dup_fd);
    }
    return (0);
}

char *OS_AddNewAgent(const char *name, const char *ip, const char *id)
{
    os_md5 md1;
    os_md5 md2;
    char str1[STR_SIZE + 1];
    char str2[STR_SIZE + 1];
    char *finals;
    char nid[9] = { '\0' };
    unsigned char random_data[64];
    char rand_hex[129];
    int i;

    /* OS_ReadKeys() exits once the file holds MAX_AGENTS - 2 entries,
     * so never write the entry that would take it there.
     */
    if (CountAgents() >= MAX_AGENTS - 3) {
        merror(AG_MAX_ERROR, __local_name, MAX_AGENTS - 2);
        return (NULL);
    }

    /* Resolve id before deriving the key so the first MD5 half can include
     * it the same way manage_agents / k_bulkload do.
     */
    if (id == NULL) {
        int *arrayID;
        arrayID = (int *)MapIDToBitArray();
        if (arrayID != NULL) {
            /* Find first item in bit array which is not marked as allocated */
            for (i = 0; i < MAX_AGENTS; i++) {
                if (!TestBit(arrayID, i)) {
                    snprintf(nid, 8, "%d", (i + AUTHD_FIRST_ID));
                    break;
                }
            }
            os_free(arrayID);

            if (i == MAX_AGENTS) {
                return (NULL);
            }
        } else {
            return (NULL);
        }

        id = nid;
    }

    /* Generate the key the same way manage_agents does: all secret material
     * comes from cryptographically secure random bytes (randombytes_try reads
     * the /dev/urandom FD opened by srandom_init before chroot). The previous
     * construction hashed time/uname with two random() values seeded by a
     * 32-bit srandom() seed, which an attacker can search exhaustively.
     */
    if (!randombytes_try(random_data, sizeof(random_data))) {
        merror("Failed to generate secure random data for agent key");
        return (NULL);
    }

    for (i = 0; i < 64; i++) {
        sprintf(&rand_hex[i * 2], "%02x", random_data[i]);
    }

    /* First key component: name + ID + random data */
    snprintf(str1, STR_SIZE, "%s%s%s", name, id, rand_hex);
    OS_MD5_Str(str1, md1);

    /* Second key component: IP + name + random data (offset) */
    snprintf(str2, STR_SIZE, "%s%s%s", ip ? ip : "any", name, rand_hex + 64);
    OS_MD5_Str(str2, md2);

    memset_secure(random_data, 0, sizeof(random_data));
    memset_secure(rand_hex, 0, sizeof(rand_hex));

    char authentication_file[2048 + 1];
    snprintf(authentication_file, 2048, "%s", AUTH_FILE);

    os_calloc(2048, sizeof(char), finals);
    if (ip == NULL) {
        snprintf(finals, 2048, "%s %s any %s%s", id, name, md1, md2);
    } else {
        snprintf(finals, 2048, "%s %s %s %s%s", id, name, ip, md1, md2);
    }

    if (OS_WriteKeyEntry(authentication_file, finals) < 0) {
        merror("%s: ERROR: Unable to write key entry to '%s': %s",
               ARGV0, authentication_file, strerror(errno));
        memset_secure(finals, 0, 2048);
        free(finals);
        return (NULL);
    }

    return (finals);
}

int OS_RemoveAgent(const char *u_id) {
    FILE *fp;
    int id_exist;
    char *full_name;

    id_exist = IDExist(u_id);

    if (!id_exist)
        return 0;

    fp = fopen(isChroot() ? AUTH_FILE : KEYSFILE_PATH, "r+");

    if (!fp)
        return 0;

#ifndef WIN32
    if((chmod(AUTH_FILE, 0440)) < 0) {
        merror("addagent: ERROR: Cannot chmod %s: %s", AUTH_FILE, strerror(errno));
    }
#endif

    /* Capture name-ip before blanking the keys entry (#244) */
    full_name = getFullnameById(u_id);

#ifdef REUSE_ID
    long fp_seek;
    size_t fp_read;
    char *buffer;
    char buf_discard[OS_BUFFER_SIZE];
    struct stat fp_stat;

    if (stat(AUTH_FILE, &fp_stat) < 0) {
        fclose(fp);
        free(full_name);
        return 0;
    }

    buffer = malloc(fp_stat.st_size);
    if (!buffer) {
        fclose(fp);
        free(full_name);
        return 0;
    }

    fsetpos(fp, &fp_pos);
    fp_seek = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    fp_read = fread(buffer, sizeof(char), fp_seek, fp);
    fgets(buf_discard, OS_BUFFER_SIZE - 1, fp);

    if (!feof(fp))
        fp_read += fread(buffer + fp_read, sizeof(char), fp_stat.st_size, fp);

    fclose(fp);
    fp = fopen(AUTH_FILE, "w");

    if (!fp) {
        free(buffer);
        free(full_name);
        return 0;
    }

    fwrite(buffer, sizeof(char), fp_read, fp);
    free(buffer);

#else
    /* Remove the agent, but keep the id */
    fsetpos(fp, &fp_pos);
    fprintf(fp, "%s #*#*#*#*#*#*#*#*#*#*#", u_id);
#endif
    fclose(fp);

    if (full_name) {
        delete_agentinfo(full_name);
        free(full_name);
    }

    /* Remove counter for ID */
    OS_RemoveCounter(u_id);
    return 1;
}

int OS_IsValidID(const char *id)
{
    size_t id_len, i;

    /* ID must not be null */
    if (!id) {
        return (0);
    }

    id_len = strlen(id);

    /* Check ID length, it should contain max. 8 characters */
    if (id_len > 8) {
        return (0);
    }

    /* Check ID if it contains only numeric characters [0-9] */
    for (i = 0; i < id_len; i++) {
        if (!(isdigit((int)id[i]))) {
            return (0);
        }
    }

    return (1);
}

/* Get full agent name (name + IP) of ID */
char *getFullnameById(const char *id)
{
    FILE *fp;
    char line_read[FILE_SIZE + 1];
    line_read[FILE_SIZE] = '\0';

    /* ID must not be null */
    if (!id) {
        return (NULL);
    }

    fp = fopen(AUTH_FILE, "r");
    if (!fp) {
        return (NULL);
    }

    while (fgets(line_read, FILE_SIZE - 1, fp) != NULL) {
        char *name;
        char *ip;
        char *tmp_str;

        if (line_read[0] == '#') {
            continue;
        }

        name = strchr(line_read, ' ');
        if (name) {
            *name = '\0';
            /* Didn't match */
            if (strcmp(line_read, id) != 0) {
                continue;
            }

            name++;

            /* Removed entry */
            if (*name == '#') {
                continue;
            }

            ip = strchr(name, ' ');
            if (ip) {
                *ip = '\0';
                ip++;

                /* Clean up IP */
                tmp_str = strchr(ip, ' ');
                if (tmp_str) {
                    char *final_str;
                    *tmp_str = '\0';
                    tmp_str = strchr(ip, '/');
                    if (tmp_str) {
                        *tmp_str = '\0';
                    }

                    /* If we reached here, we found the IP and name */
                    os_calloc(1, FILE_SIZE, final_str);
                    snprintf(final_str, FILE_SIZE - 1, "%s-%s", name, ip);

                    fclose(fp);
                    return (final_str);
                }
            }
        }
    }

    fclose(fp);
    return (NULL);
}

/* ID Search (is valid ID) */
int IDExist(const char *id)
{
    FILE *fp;
    char line_read[FILE_SIZE + 1];
    line_read[FILE_SIZE] = '\0';

    /* ID must not be null */
    if (!id) {
        return (0);
    }

    if (isChroot()) {
        fp = fopen(AUTH_FILE, "r");
    } else {
        fp = fopen(KEYSFILE_PATH, "r");
    }

    if (!fp) {
        return (0);
    }

    fseek(fp, 0, SEEK_SET);
    fgetpos(fp, &fp_pos);

    while (fgets(line_read, FILE_SIZE - 1, fp) != NULL) {
        char *name;

        if (line_read[0] == '#') {
            fgetpos(fp, &fp_pos);
            continue;
        }

        name = strchr(line_read, ' ');
        if (name) {
            *name = '\0';
            name++;

            if (strcmp(line_read, id) == 0) {
                fclose(fp);
                return (1); /*(fp_pos);*/
            }
        }

        fgetpos(fp, &fp_pos);
    }

    fclose(fp);
    return (0);
}

/* Validate agent name */
int OS_IsValidName(const char *u_name)
{
    size_t i, uname_length;

    if (u_name == NULL) {
        return (0);
    }

    uname_length = strlen(u_name);

    /* We must have something in the name */
    if (uname_length < 2 || uname_length > 128) {
        return (0);
    }

    /* Reject path-style / hidden names (GHSA-573w-mqw4-jvmr). A leading
     * '.' or embedded ".." can escape into parent paths when the name is
     * used under queue/ or etc/. Dots inside a normal name (host.domain)
     * remain allowed. */
    if (u_name[0] == '.' || strstr(u_name, "..") != NULL) {
        return (0);
    }

    /* Agent names must not look like addresses; IPs are validated separately. */
    for (i = 0; i < uname_length; i++) {
        if (!isalnum((int)u_name[i]) && (u_name[i] != '-') &&
                (u_name[i] != '_') && (u_name[i] != '.')) {
            return (0);
        }
    }

    return (1);
}

/* Validate the authentication hash portion of an agent key line. */
static int OS_IsValidAgentKeyHash(const char *hash)
{
    size_t i;
    size_t len;

    if (!hash) {
        return (0);
    }

    len = strlen(hash);
    if (len != 64) {
        return (0);
    }

    for (i = 0; i < len; i++) {
        if (!isxdigit((int)hash[i])) {
            return (0);
        }
    }

    return (1);
}

/* Validate a full agent key line received from ossec-authd. */
int OS_IsValidAgentKey(const char *key)
{
    char *copy = NULL;
    char *name;
    char *ip;
    char *hash;
    int rc = 0;

    if (!key || !*key) {
        return (0);
    }

    os_strdup(key, copy);
    if (!copy) {
        return (0);
    }

    name = strchr(copy, ' ');
    if (!name) {
        goto cleanup;
    }
    *name++ = '\0';
    while (*name == ' ') {
        name++;
    }

    ip = strchr(name, ' ');
    if (!ip) {
        goto cleanup;
    }
    *ip++ = '\0';
    while (*ip == ' ') {
        ip++;
    }

    hash = strchr(ip, ' ');
    if (!hash) {
        goto cleanup;
    }
    *hash++ = '\0';
    while (*hash == ' ') {
        hash++;
    }

    if (*hash == '\0' || strchr(hash, ' ') != NULL) {
        goto cleanup;
    }

    if (!OS_IsValidID(copy) || !OS_IsValidName(name)) {
        goto cleanup;
    }

    if (strcmp(ip, "any") != 0 && OS_IsValidIP(ip, NULL) != 1) {
        goto cleanup;
    }

    if (!OS_IsValidAgentKeyHash(hash)) {
        goto cleanup;
    }

    rc = 1;

cleanup:
    free(copy);
    return (rc);
}

int NameExist(const char *u_name)
{
    FILE *fp;
    char line_read[FILE_SIZE + 1];
    line_read[FILE_SIZE] = '\0';

    if ((!u_name) ||
            (*u_name == '\0') ||
            (*u_name == '\r') ||
            (*u_name == '\n')) {
        return (0);
    }

    if (isChroot()) {
        fp = fopen(AUTH_FILE, "r");
    } else {
        fp = fopen(KEYSFILE_PATH, "r");
    }

    if (!fp) {
        return (0);
    }

    fseek(fp, 0, SEEK_SET);
    fgetpos(fp, &fp_pos);

    while (fgets(line_read, FILE_SIZE - 1, fp) != NULL) {
        char *name;

        if (line_read[0] == '#') {
            continue;
        }

        name = strchr(line_read, ' ');
        if (name) {
            char *ip;
            name++;

            if (*name == '#') {
                continue;
            }

            ip = strchr(name, ' ');
            if (ip) {
                *ip = '\0';
                if (strcmp(u_name, name) == 0) {
                    fclose(fp);
                    return (1);
                }
            }
        }
        fgetpos(fp, &fp_pos);
    }

    fclose(fp);
    return (0);
}

/* Returns the ID of an agent, or NULL if not found */
char *IPExist(const char *u_ip)
{
    FILE *fp;
    char *name, *ip, *pass;
    char line_read[FILE_SIZE + 1];
    line_read[FILE_SIZE] = '\0';

    if (!(u_ip && strncmp(u_ip, "any", 3)) || strchr(u_ip, '/'))
        return NULL;

    if (isChroot())
        fp = fopen(AUTH_FILE, "r");
    else
        fp = fopen(KEYSFILE_PATH, "r");

    if (!fp)
        return NULL;

    fseek(fp, 0, SEEK_SET);
    fgetpos(fp, &fp_pos);

    while (fgets(line_read, FILE_SIZE - 1, fp) != NULL) {
        if (line_read[0] == '#') {
            continue;
        }

        name = strchr(line_read, ' ');
        if (name) {
            name++;

            if (*name == '#') {
                continue;
            }

            ip = strchr(name, ' ');
            if (ip) {
                ip++;

                pass = strchr(ip, ' ');
                if (pass) {
                    *pass = '\0';
                    if (strcmp(u_ip, ip) == 0) {
                        fclose(fp);
                        name[-1] = '\0';
                        return strdup(line_read);
                    }
                }
            }
        }

        fgetpos(fp, &fp_pos);
    }

    fclose(fp);
    return NULL;
}

/* Returns the number of seconds since last agent connection, or -1 if error. */
double OS_AgentAntiquity(const char *id)
{
    struct stat file_stat;
    char file_name[OS_FLSIZE];
    char *full_name = getFullnameById(id);

    if (!full_name) {
        return -1;
    }

    snprintf(file_name, OS_FLSIZE - 1, "%s/%s", AGENTINFO_DIR, full_name);

    if (stat(file_name, &file_stat) < 0) {
        if(full_name) {
            free(full_name);
        }
        return -1;
    }

    free(full_name);

    return difftime(time(NULL), file_stat.st_mtime);
}

#ifndef WIN32
/* Build a path relative to chroot or under DEFAULTDIR when not chrooted. */
static void ossec_relpath(char *out, size_t outlen, const char *rel, const char *suffix)
{
    if (isChroot()) {
        if (suffix && *suffix) {
            snprintf(out, outlen, "%s/%s", rel, suffix);
        } else {
            snprintf(out, outlen, "%s", rel);
        }
    } else if (suffix && *suffix) {
        snprintf(out, outlen, "%s%s/%s", DEFAULTDIR, rel, suffix);
    } else {
        snprintf(out, outlen, "%s%s", DEFAULTDIR, rel);
    }
}

/* Link src as 'name' inside the backup directory held open as dirfd. */
static void backup_link(const char *src, int dirfd, const char *name)
{
    if (linkat(AT_FDCWD, src, dirfd, name, 0) < 0) {
        debug1("%s: DEBUG: Unable to backup '%s' -> '%s': %s",
               ARGV0, src, name, strerror(errno));
    }
}

/* Backup agent-info / syscheck / rootcheck before removing an agent. */
void OS_BackupAgentInfo(const char *id)
{
    char path_backup[OS_SIZE_2048];
    char path_src[OS_SIZE_2048];
    char base[OS_SIZE_1024];
    char timestamp[32];
    char *full_name;
    char *name_copy;
    char *ip;
    const char *syscheck_dir;
    const char *rootcheck_dir;
    time_t timer = time(NULL);
    struct tm *tm_info;
    struct stat st;
    int backup_fd;

    full_name = getFullnameById(id);
    if (!full_name) {
        merror("%s: ERROR: Agent id '%s' not found for backup.", ARGV0, id);
        return;
    }

    name_copy = strdup(full_name);
    if (!name_copy) {
        free(full_name);
        return;
    }

    ip = strrchr(name_copy, '-');
    if (!ip || !*(ip + 1)) {
        free(name_copy);
        free(full_name);
        return;
    }
    *ip = '\0';
    ip++;

    tm_info = localtime(&timer);
    if (!tm_info) {
        free(name_copy);
        free(full_name);
        return;
    }
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d-%H%M%S", tm_info);

    ossec_relpath(base, sizeof(base), AGNBACKUP_DIR, NULL);
    mkdir(base, 0750);

    snprintf(path_backup, sizeof(path_backup), "%s/%s-%s-%s",
             base, name_copy, ip, timestamp);
    if (mkdir(path_backup, 0750) < 0) {
        merror("%s: ERROR: Couldn't create backup directory '%s': %s",
               ARGV0, path_backup, strerror(errno));
        free(name_copy);
        free(full_name);
        return;
    }

    /* backup/agents is writable by the ossec user, so by now the name may
     * be a symlink or another directory. Hold the directory made above and
     * link into it, never through its name again.
     */
    backup_fd = open(path_backup, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (backup_fd < 0 || fstat(backup_fd, &st) < 0 || st.st_uid != geteuid()) {
        merror("%s: ERROR: Couldn't open backup directory '%s'.",
               ARGV0, path_backup);
        if (backup_fd >= 0) {
            close(backup_fd);
        }
        free(name_copy);
        free(full_name);
        return;
    }

    syscheck_dir = isChroot() ? SYSCHECK_DIR : DEFAULTDIR SYSCHECK_DIR;
    rootcheck_dir = isChroot() ? ROOTCHECK_DIR : DEFAULTDIR ROOTCHECK_DIR;

    ossec_relpath(path_src, sizeof(path_src), AGENTINFO_DIR, full_name);
    backup_link(path_src, backup_fd, "agent-info");

    snprintf(path_src, sizeof(path_src), "%s/(%s) %s->syscheck",
             syscheck_dir, name_copy, ip);
    backup_link(path_src, backup_fd, "syscheck");

    snprintf(path_src, sizeof(path_src), "%s/.(%s) %s->syscheck.cpt",
             syscheck_dir, name_copy, ip);
    backup_link(path_src, backup_fd, "syscheck.cpt");

    snprintf(path_src, sizeof(path_src), "%s/(%s) %s->syscheck-registry",
             syscheck_dir, name_copy, ip);
    backup_link(path_src, backup_fd, "syscheck-registry");

    snprintf(path_src, sizeof(path_src), "%s/.(%s) %s->syscheck-registry.cpt",
             syscheck_dir, name_copy, ip);
    backup_link(path_src, backup_fd, "syscheck-registry.cpt");

    snprintf(path_src, sizeof(path_src), "%s/(%s) %s->rootcheck",
             rootcheck_dir, name_copy, ip);
    backup_link(path_src, backup_fd, "rootcheck");

    close(backup_fd);
    free(name_copy);
    free(full_name);
}

/* Best-effort alert when a duplicate agent IP is refused.
 * Skips the long StartMQ wait if analysisd is not running.
 */
void OS_NotifyDuplicatedIP(const char *ip)
{
    int queue;
    char msg[OS_SIZE_256];
    const char *qpath;

    if (!ip || !*ip) {
        return;
    }

    qpath = isChroot() ? DEFAULTQUEUE : DEFAULTQPATH;
    if (File_DateofChange(qpath) < 0) {
        return;
    }

    queue = OS_ConnectUnixDomain(qpath, OS_MAXSTR + 256);
    if (queue < 0) {
        return;
    }

    snprintf(msg, sizeof(msg), "ossec: Duplicated IP %s", ip);
    if (SendMSG(queue, msg, "manage_agents", LOCALFILE_MQ) < 0) {
        merror("%s: ERROR: Unable to send duplicated IP alert.", ARGV0);
    }
    close(queue);
}
#else
void OS_BackupAgentInfo(__attribute__((unused)) const char *id) {}
void OS_NotifyDuplicatedIP(__attribute__((unused)) const char *ip) {}
#endif

/* Print available agents */
int print_agents(int print_status, int active_only, int csv_output, cJSON *json_output)
{
    int total = 0;
    FILE *fp;
    char line_read[FILE_SIZE + 1];
    line_read[FILE_SIZE] = '\0';

    fp = fopen(AUTH_FILE, "r");
    if (!fp) {
        return (0);
    }

    fseek(fp, 0, SEEK_SET);

    memset(line_read, '\0', FILE_SIZE);

    while (fgets(line_read, FILE_SIZE - 1, fp) != NULL) {
        char *name;

        if (line_read[0] == '#') {
            continue;
        }

        name = strchr(line_read, ' ');
        if (name) {
            char *ip;
            *name = '\0';
            name++;

            /* Removed agent */
            if (*name == '#') {
                continue;
            }

            ip = strchr(name, ' ');
            if (ip) {
                char *key;
                *ip = '\0';
                ip++;
                key = strchr(ip, ' ');
                if (key) {
                    *key = '\0';
                    if (!total && !print_status) {
                        printf(PRINT_AVAILABLE);
                    }
                    total++;

                    if (print_status) {
                        int agt_status = get_agent_status(name, ip);
                        if (active_only && (agt_status != GA_STATUS_ACTIVE)) {
                            continue;
                        }

                        if (csv_output) {
                            syscheck_maint_info mi;
                            const char *mtag = "";
                            if (syscheck_maint_get(name, ip, &mi)) {
                                mtag = syscheck_maint_list_tag(&mi);
                            }
                            printf("%s,%s,%s,%s,%s\n", line_read, name, ip,
                                   print_agent_status(agt_status), mtag);
                        } else if (json_output) {
                            cJSON *json_agent = cJSON_CreateObject();
                            syscheck_maint_info mi;
                          
                            if (!json_agent)
                                return 0;
                            
                            cJSON_AddStringToObject(json_agent, "id", line_read);
                            cJSON_AddStringToObject(json_agent, "name", name);
                            cJSON_AddStringToObject(json_agent, "ip", ip);
                            cJSON_AddStringToObject(json_agent, "status", print_agent_status(agt_status));
                            if (syscheck_maint_get(name, ip, &mi)) {
                                cJSON_AddStringToObject(json_agent, "fimMaintenance",
                                                        syscheck_maint_list_tag(&mi));
                            }
                            cJSON_AddItemToArray(json_output, json_agent);
                        } else {
                            syscheck_maint_info mi;
                            const char *mtag = "";
                            if (syscheck_maint_get(name, ip, &mi)) {
                                mtag = syscheck_maint_list_tag(&mi);
                            }
                            if (mtag[0]) {
                                printf("   ID: %s, Name: %s, IP: %s, %s, %s\n",
                                       line_read, name, ip,
                                       print_agent_status(agt_status), mtag);
                            } else {
                                printf(PRINT_AGENT_STATUS, line_read, name, ip,
                                       print_agent_status(agt_status));
                            }
                        }
                    } else {
                        printf(PRINT_AGENT, line_read, name, ip);
                    }
                }
            }
        }
    }

    /* Only print agentless for non-active only searches */
    if (!active_only && print_status) {
        const char *aip = NULL;
        DIR *dirp;
        struct dirent *dp;

        if (!csv_output && !json_output) {
            printf("\nList of agentless devices:\n");
        }

        dirp = opendir(AGENTLESS_ENTRYDIR);
        if (dirp) {
            while ((dp = readdir(dirp)) != NULL) {
                if (strncmp(dp->d_name, ".", 1) == 0) {
                    continue;
                }

                aip = strchr(dp->d_name, '@');
                if (aip) {
                    aip++;
                } else {
                    aip = "<na>";
                }

                if (csv_output) {
                    printf("na,%s,%s,agentless,\n", dp->d_name, aip);
                } else {
                    printf("   ID: na, Name: %s, IP: %s, agentless\n",
                           dp->d_name, aip);
                }
            }
            closedir(dirp);
        }
    }

    fclose(fp);
    if (total) {
        return (1);
    }

    return (0);
}

void FormatID(char *id) {
    int number;
    char *end;

    if (id && *id) {
        number = strtol(id, &end, 10);

        if (!*end) {
            sprintf(id, "%03d", number);
        }
    }
}
